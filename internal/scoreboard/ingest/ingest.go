// Package ingest handles the falcosidekick customWebhook intake path.
//
//	POST /falco/events
//
// Filters events to the `ctf-<username>/workspace` namespace+pod pair,
// records the rule fire (presentational feed only), then hands the rule off
// to scoring.Grader.OnRuleFire — the SOLE entry point (ADR-0003 A4) that
// taints the participant's current evade mission if it forbids this rule
// (App-H2 + ADR-0003 attempt-scope persistent dirty flag) and marks any
// matching trigger-type challenge solved, in that order.
package ingest

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/identity"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/httpx"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/identityobs"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/metrics"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/oapi"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ratelimit"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// SharedSecretHeader is the header falcosidekick's customHeaders config
// attaches to every /falco/events POST (ADR-WS-0006 Layer 2, second
// defense-in-depth layer behind the ADR-WS-0005 NetworkPolicy). The literal
// string is a cross-repo contract with falco-ctf-platform's falco values
// (customHeaders) — it must match EXACTLY; do not rename without a
// coordinated two-repo PR.
const SharedSecretHeader = "X-Falco-Shared-Secret"

// SecretMode selects how receive() treats SharedSecretHeader (ADR-WS-0006).
// The zero value behaves exactly like SecretModeOff (see receive()) so test
// fixtures that never opt in stay on today's behaviour.
type SecretMode string

const (
	// SecretModeOff performs no header check at all — today's behaviour,
	// and the wire default (cmd/scoreboard/main.go) so this feature ships
	// harmlessly ahead of/independent of the paired platform PR that starts
	// sending the header.
	SecretModeOff SecretMode = "off"
	// SecretModeWarn verifies the header, bumps metrics.FalcoEventsSecretMismatch
	// on a mismatch, and processes the request exactly as before (fail-open,
	// observability-only) — the ADR-WS-0006 rollout step before enforce.
	SecretModeWarn SecretMode = "warn"
	// SecretModeEnforce verifies the header and rejects a mismatch (missing
	// header included) with 401 before the request body is even decoded —
	// store.RecordRuleFire and everything downstream of it is never reached
	// (fail-closed).
	SecretModeEnforce SecretMode = "enforce"
)

// ParseSecretMode validates a WEBHOOK_SECRET_MODE env value. cmd/scoreboard's
// main treats a non-nil error as a boot-time fatal (ADR-WS-0006's "implementation
// handoff" note) rather than silently falling back to off — an operator typo
// must not look like enforce is active when it is not.
func ParseSecretMode(raw string) (SecretMode, error) {
	switch SecretMode(raw) {
	case SecretModeOff, SecretModeWarn, SecretModeEnforce:
		return SecretMode(raw), nil
	default:
		return "", fmt.Errorf("invalid WEBHOOK_SECRET_MODE %q: want one of %q, %q, %q", raw, SecretModeOff, SecretModeWarn, SecretModeEnforce)
	}
}

// Stable, non-leaking response-body text (Issue #113 — mirrors
// internal/scoreboard/api's errMsgInvalidBody family; package-local because
// unexported constants don't cross package boundaries). Never put err.Error()
// from a JSON decode or a store call into a response body — the decoder can
// name internal struct fields and the store can surface driver text, schema
// names, or file paths. Log the real err via h.logger next to the WriteJSON
// call; the body always gets one of these constants instead.
const (
	errMsgInvalidBody    = "invalid request body"
	errMsgRecordRuleFire = "could not record rule fire"
	errMsgForbidden      = "forbidden"
	errMsgNotJSON        = "content type must be application/json"
)

// Per-participant (namespace) rate limits, app#359. The key is the
// participant, NEVER the sender: every event arrives from the single
// falcosidekick IP, so a per-IP bucket is one bucket for the whole event and
// one participant's flood starved everyone else's forbidden-rule fires — which
// falcosidekick does not retry, so an evade read as clean (ADR-0003).
//
//   - observation: rules in no challenge's forbidden/expected rules. They feed
//     only the presentational recent_rule_fires list, so over the bucket they
//     are dropped with 429 (counted + audit-logged).
//   - scoring: rules some challenge forbids or expects. These are NEVER
//     dropped: over the bucket the normal taint predicate is still applied
//     (scoring.Grader.TaintOnOverflow: current evade mission forbids the rule
//     -> taint with the real rule, fail-closed) and the request is answered
//     200. The bucket is sized far above anything a human
//     plausibly fires, so a participant only reaches it by flooding — and then
//     only they are affected.
const (
	observationRate  = 20  // req/s per participant
	observationBurst = 100 //
	scoringRate      = 100 // req/s per participant
	scoringBurst     = 400 //
)

// RateLimitDescription is the x-ctf-rate-limit string for POST /falco/events;
// docs/openapi-scoreboard.yaml must carry the same text (StringExtParity).
const RateLimitDescription = "per-participant (ns) bucket - observation rules 20 req/s burst 100 then 429, scoring rules 100 req/s burst 400 then fail-closed taint if forbidden (never 429)"

// ruleFireGrader is the part of *scoring.Grader that receive uses. It is an
// interface only so a test can make the Grader's second seat gate answer
// ErrInvalidUser for a namespace the first gate accepted (app#479): over real
// HTTP that branch is unreachable, so without this seam it would be untested.
type ruleFireGrader interface {
	AffectsScoring(rule string) bool
	OnRuleFire(user, rule string) (scoring.RuleFireOutcome, error)
	TaintOnOverflow(user, rule string) (tainted string, err error)
}

// fireLane is where one attributed event goes (ADR-0057 D4, S7a): the ranked lane
// (rankedFires: the ranked Grader and Store, as before the lane existed), or the
// unranked lane of a participant whose unranked lane is open (unrankedFires). receive
// picks one per event (laneFor) and runs the same steps on it; an event never reaches
// both.
type fireLane interface {
	AffectsScoring(rule string) bool
	RecordRuleFire(user, rule string, atUnix float64) (int, error)
	OnRuleFire(user, rule string) (scoring.RuleFireOutcome, error)
	TaintOnOverflow(user, rule string) (tainted string, err error)
	// countSolve counts a newly recorded trigger solve in the lane's own family.
	countSolve(cid string)
}

// rankedFires is the ranked lane: h.grader and h.store, with the ranked solve family.
type rankedFires struct {
	ruleFireGrader
	st *store.Store
}

func (l rankedFires) RecordRuleFire(user, rule string, atUnix float64) (int, error) {
	return l.st.RecordRuleFire(user, rule, atUnix)
}

func (rankedFires) countSolve(cid string) { metrics.SolvesTotal.WithLabelValues(cid, "trigger").Inc() }

// unrankedFires is the unranked lane (its entries refuse a closed lane themselves), with
// its own solve family: no ranked family moves for it.
type unrankedFires struct{ *scoring.Unranked }

func (unrankedFires) countSolve(cid string) { metrics.UnrankedSolvesTotal.WithLabelValues(cid).Inc() }

type Handler struct {
	store  *store.Store
	grader ruleFireGrader
	logger *slog.Logger
	now    func() time.Time
	// observeLimiter / scoringLimiter are keyed by participant (ns without the
	// "ctf-" prefix); see the const block above. auditLimiter throttles the
	// audit log line to ~1 per 10s per (class, participant) so a flood cannot
	// also flood the log.
	observeLimiter *ratelimit.Limiter
	scoringLimiter *ratelimit.Limiter
	auditLimiter   *ratelimit.Limiter
	// sharedSecret / secretMode are ADR-WS-0006's Layer 2 shared-secret
	// verification config. See SecretMode's doc for the 3 states.
	sharedSecret string
	secretMode   SecretMode
	// unranked is the story's unranked lane (ADR-0057 D4), nil when the story has none.
	// laneFor hands it an event only when the lane is open for the event's participant;
	// while it is closed the event is the ranked lane's, as if the lane did not exist.
	unranked *scoring.Unranked
}

func New(grader *scoring.Grader, s *store.Store, logger *slog.Logger, now func() time.Time, sharedSecret string, secretMode SecretMode) *Handler {
	// Intentionally fixed: sized for a single-cluster CTF (a few hundred
	// participants x low syscall-event rate). falcosidekick is the only
	// legitimate caller and there is deliberately NO per-sender-IP limiter any
	// more (app#359): it would be a single shared bucket, and any 429 from it
	// can drop a forbidden-rule fire. Cost of unattributed (ignored) events is
	// bounded by the 64KiB body cap and the sender being NetworkPolicy +
	// shared-secret gated (ADR-WS-0005/0006).
	return (&Handler{
		store:        s,
		grader:       grader,
		logger:       logger,
		now:          now,
		sharedSecret: sharedSecret,
		secretMode:   secretMode,
	}).WithLimits(observationRate, observationBurst, scoringRate, scoringBurst)
}

// WithUnranked hands the handler the story's unranked lane (ADR-0057 D4). nil (a story
// without one) leaves every event the ranked lane's.
func (h *Handler) WithUnranked(u *scoring.Unranked) *Handler {
	h.unranked = u
	return h
}

// laneFor is the one place that says which lane an event of user goes to: the
// unranked lane when it is open for user (every ranked challenge solved), else the
// ranked lane. So while the lane is closed nothing reaches it (no taint of an unranked
// evade challenge before the lane opens), and once it is open nothing of user's reaches
// the ranked Store (which can no longer move).
func (h *Handler) laneFor(user string) fireLane {
	if h.unranked != nil && h.unranked.IsOpen(user) {
		return unrankedFires{h.unranked}
	}
	return h.rankedLane()
}

// rankedLane is the ranked lane: laneFor's answer while the unranked lane is closed, and
// where an event goes when the unranked lane closed after laneFor picked it (fix B-L2).
func (h *Handler) rankedLane() fireLane {
	return rankedFires{ruleFireGrader: h.grader, st: h.store}
}

// fireResult is what fireOn did with one event: the lane it went to, the Grader's outcome,
// and the error of the record (nothing was graded) or of the Grader.
type fireResult struct {
	lane      fireLane
	res       scoring.RuleFireOutcome
	recordErr error
	gradeErr  error
}

// fireOn records the fire of rule for user at ts on lane and then grades it there
// (OnRuleFire is the Grader's single public entry point, ADR-0003 A4: it resolves the
// participant's current mission, taints it if this rule is forbidden for it (App-H2 +
// attempt-scope persistent dirty flag), and THEN evaluates any trigger solve — that exact
// order is what makes the twin-mission pairs (02→03, 04→05) work; see scoring package doc).
//
// Fix B-L2: the unranked lane can close between laneFor and its entries (an admin reset
// empties the ranked Store, so the lane is no longer open for anyone). Its entries then
// refuse with ErrUnrankedClosed and write nothing. The event is the ranked lane's, as
// laneFor would now say, so it is recorded and graded there, once, instead of being lost to
// a 500: when the record is refused, and when the Grader is (the fire the lane recorded
// before it closed is the reset's to wipe: its second pass). Any other error is returned as
// it is, on the lane it came from.
func (h *Handler) fireOn(lane fireLane, user, rule string, ts float64) fireResult {
	_, err := lane.RecordRuleFire(user, rule, ts)
	if errors.Is(err, scoring.ErrUnrankedClosed) {
		lane = h.rankedLane()
		_, err = lane.RecordRuleFire(user, rule, ts)
	}
	if err != nil {
		return fireResult{lane: lane, recordErr: err}
	}
	res, err := lane.OnRuleFire(user, rule)
	if errors.Is(err, scoring.ErrUnrankedClosed) {
		lane = h.rankedLane()
		if _, rerr := lane.RecordRuleFire(user, rule, ts); rerr != nil {
			return fireResult{lane: lane, recordErr: rerr}
		}
		res, err = lane.OnRuleFire(user, rule)
	}
	return fireResult{lane: lane, res: res, gradeErr: err}
}

// WithLimits replaces the per-participant buckets (tests use tiny ones). Not
// for production tuning — see the const block.
func (h *Handler) WithLimits(observeRate, observeBurst, scoreRate, scoreBurst float64) *Handler {
	h.observeLimiter = ratelimit.New(observeRate, observeBurst).WithNow(h.now)
	h.scoringLimiter = ratelimit.New(scoreRate, scoreBurst).WithNow(h.now)
	h.auditLimiter = ratelimit.New(0.1, 1).WithNow(h.now)
	return h
}

// audit logs a rate-limit event (sampled per class+participant, see
// auditLimiter). The metric is the exact count; this is the who/what trail.
// tainted is the mission id a scoring overflow tainted ("" = none).
func (h *Handler) audit(class, ns, rule, tainted string) {
	if h.auditLimiter.Allow(class + "/" + ns) {
		h.logger.Warn("falco events rate limited", "class", class, "ns", ns, "rule", rule, "tainted_mission", tainted)
	}
}

// Routes returns the ingest package's declarative route table (ADR-0005
// V2) — the single artifact apispec.NewMux loops over AND what the parity
// tests (internal/scoreboard's *_test.go) compare against
// docs/openapi-scoreboard.yaml.
//
// This package deliberately has no Register(mux)/NewMux method of its own
// (final review round, requirement 6.1: one used to exist here, calling
// apispec.Register(mux, h.Routes()) directly — the ONLY place in the
// repository other than scoreboard.Handler's NewHandler that called
// apispec.Register in production terms, but it was never actually reached
// in production: scoreboard.Handler's NewHandler always collects every
// sub-package's Routes() into one table and calls apispec.NewMux exactly
// once). Its sole caller was this package's own test file, which now calls
// apispec.NewMux(h.Routes()) directly instead — the same call every other
// package's test/production wiring uses. Keeping a second, only-called-
// from-tests mux-building method around also worked against Requirement 3's
// "at most one apispec.NewMux call per mux-owning package" invariant
// (internal/apispec/register_singlecall_test.go): declaring a
// `*http.ServeMux` field/parameter made ingest look mux-owning to the
// mechanical detector even though it never itself holds one.
func (h *Handler) Routes() []apispec.Route {
	return []apispec.Route{
		{
			Method:           "POST",
			Pattern:          "/falco/events",
			Audience:         apispec.AudienceInternal,
			Authz:            apispec.AuthzInternalClaimedIdentity,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        RateLimitDescription,
			Handler:          http.HandlerFunc(h.receive),
		},
	}
}

func (h *Handler) receive(w http.ResponseWriter, r *http.Request) {
	// Internal-only route: the sole legitimate caller (falcosidekick, admitted
	// by NetworkPolicy) never sets X-Auth-Request-*. The admin ingress
	// catch-all, however, also routes /falco/events here for an admin BROWSER,
	// where oauth2-proxy always stamps the header — so any such header means the
	// browser path and is refused 403 BEFORE the secret check, the body decode
	// or anything that could record a fire or touch scoring. Without this a
	// cross-site (SameSite=None) POST from an admin session could forge events
	// (webhookSecretMode=warn lets a secret-less request through).
	if httpx.HasProxyIdentityHeader(r) {
		h.logger.Warn("falco webhook denied: browser/proxy path not accepted", "remote_addr", r.RemoteAddr)
		metrics.FalcoEventsReceived.WithLabelValues("forbidden").Inc()
		httpx.WriteJSON(w, http.StatusForbidden, map[string]any{"error": errMsgForbidden})
		return
	}

	// ADR-WS-0006 Layer 2: shared-secret verification runs right after the 403
	// browser-path gate above (the first check on a request that can only come
	// from the internal path) — before the body is even read/decoded — so an
	// enforce-mode mismatch never reaches
	// store.RecordRuleFire or scoring.Grader.OnRuleFire (fail-closed: no
	// scoring-integrity table is touched by a forged request). off (the
	// zero value AND the wire default) skips this block entirely, so a
	// fixture/test that never opts in reproduces today's behaviour exactly.
	if h.secretMode == SecretModeWarn || h.secretMode == SecretModeEnforce {
		// Both sides must be non-empty to count as a match: comparing two
		// empty strings with subtle.ConstantTimeCompare returns 1 (equal
		// length, equal — trivially empty — contents), which would let an
		// operator's empty-secret misconfiguration in enforce mode pass
		// every request that simply omits the header. h.sharedSecret == ""
		// is exactly the I7 "no real secret has been provisioned yet"
		// default, and that must fail closed, not fail open.
		got := r.Header.Get(SharedSecretHeader)
		matched := h.sharedSecret != "" && got != "" &&
			subtle.ConstantTimeCompare([]byte(got), []byte(h.sharedSecret)) == 1
		if !matched {
			// Deliberately a metric distinct from FalcoEventsReceived, not a
			// new outcome label on it (see that metric's "one outcome label
			// per request" exclusivity doc): an enforce-mode mismatch never
			// reaches ANY of FalcoEventsReceived's existing outcome branches
			// below (it returns here), and a warn-mode mismatch falls
			// through into one of those branches too — bumping this AND a
			// FalcoEventsReceived label for the same request would be
			// correct for warn but impossible to express as "the" single
			// outcome label for enforce.
			metrics.FalcoEventsSecretMismatch.WithLabelValues(string(h.secretMode)).Inc()
			if h.secretMode == SecretModeEnforce {
				h.logger.Warn("falco webhook shared secret mismatch, rejecting", "mode", string(h.secretMode))
				httpx.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or missing shared secret"})
				return
			}
			h.logger.Warn("falco webhook shared secret mismatch, continuing (warn mode)", "mode", string(h.secretMode))
		}
	}

	// falcosidekick posts "application/json; charset=utf-8" (its client's
	// DefaultContentType; customHeaders here only adds the shared secret).
	// Anything else — notably what a cross-site no-cors POST can send (text/plain,
	// form-urlencoded, multipart) — is refused before the body is decoded.
	if !httpx.IsJSONContentType(r) {
		h.logger.Warn("falco webhook: unsupported content type", "content_type", r.Header.Get("Content-Type"))
		metrics.FalcoEventsReceived.WithLabelValues("unsupported_media_type").Inc()
		httpx.WriteJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": errMsgNotJSON})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	// oapi.FalcoEvent is the OpenAPI-generated contract (docs/openapi-scoreboard.yaml,
	// shared with falco-ctf-platform's falcosidekick config).
	var ev oapi.FalcoEvent
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		h.logger.Warn("falco webhook: invalid body", "err", err)
		metrics.FalcoEventsReceived.WithLabelValues("decode_error").Inc()
		httpx.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": errMsgInvalidBody})
		return
	}

	var ns, pod string
	if ev.OutputFields.K8sNsName != nil {
		ns = *ev.OutputFields.K8sNsName
	}
	if ev.OutputFields.K8sPodName != nil {
		pod = *ev.OutputFields.K8sPodName
	}

	// The ns is sender-supplied JSON; it becomes a limiter key, a store key and a
	// metric label, so it must be `ctf-<seat>` with <seat> inside the seat
	// grammar (identity.SeatPattern); anything else is "ignored" like any
	// non-workspace event.
	if !strings.HasPrefix(ns, "ctf-") || !identity.ValidSeat(strings.TrimPrefix(ns, "ctf-")) || pod != "workspace" {
		metrics.FalcoEventsReceived.WithLabelValues("ignored").Inc()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ignored": true, "reason": "not a ctf workspace event"})
		return
	}

	// Defense-in-depth alongside the cluster-internal NetworkPolicy on
	// /falco/events: even if a forged request reaches this handler, the
	// container.image.repository field is part of the Falco event Falco itself
	// produces; an attacker would need to set this in the forged JSON, but
	// adding the explicit check makes the contract from AGENTS.md actionable.
	var imageRepo string
	if ev.OutputFields.ContainerImageRepository != nil {
		imageRepo = *ev.OutputFields.ContainerImageRepository
	}
	// Accept both `falco-ctf/challenge` (preferred, e.g. ghcr) and
	// `falco-ctf-challenge` (e.g. ECR cached path after retag) since the
	// substring choice depends on the registry's repo-naming conventions.
	if !strings.Contains(imageRepo, "falco-ctf/challenge") && !strings.Contains(imageRepo, "falco-ctf-challenge") {
		metrics.FalcoEventsReceived.WithLabelValues("ignored").Inc()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ignored": true, "reason": "not a challenge container"})
		return
	}

	// Reject events explicitly tagged below Notice. Unknown / missing priority
	// passes through so older falcosidekick / Falco versions stay compatible.
	if ev.Priority != nil {
		switch strings.ToLower(*ev.Priority) {
		case "debug", "informational", "info":
			metrics.FalcoEventsReceived.WithLabelValues("ignored").Inc()
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"ignored": true, "reason": "below minimum priority"})
			return
		}
	}

	user := strings.TrimPrefix(ns, "ctf-")
	// ADR-0057 D4: the event is the ranked lane's, or (when it is open for user) the
	// unranked lane's, never both. Every step below runs on the lane picked here.
	lane := h.laneFor(user)

	// app#359: per-participant limit, applied only after attribution so the
	// bucket is the participant's, not the (single, shared) sender's. A
	// scoring-relevant event is never answered 429 — see the const block.
	//
	// Gate order is a security invariant (#334): 403 browser-path gate ->
	// shared secret -> 415 Content-Type -> decode -> attribution -> THIS limiter.
	// A limiter must never be moved ahead of the 403 gate: a request carrying
	// X-Auth-Request-* (the browser path) has to be refused before it can touch
	// any bucket, audit entry or taint — otherwise a cross-site POST could drain
	// a participant's bucket or force an overflow taint.
	if lane.AffectsScoring(ev.Rule) {
		if !h.scoringLimiter.Allow(user) {
			h.scoringOverflow(w, r, ns, user, ev.Rule, lane)
			return
		}
	} else if !h.observeLimiter.Allow(user) {
		metrics.FalcoEventsRateLimited.Inc(ns)
		metrics.FalcoEventsReceived.WithLabelValues("rate_limited").Inc()
		h.audit("observation_dropped", ns, ev.Rule, "")
		w.Header().Set("Retry-After", "1")
		httpx.WriteJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
		return
	}

	// Rule-fire timestamp uses server-side now() rather than the
	// attacker-controlled ev.Time. ev.Time is retained as a log field for
	// observability (e.g. measuring Falco→scoreboard delivery latency) but
	// must not drive evade-window decisions: a forged request setting `time`
	// to the distant past could bury a forbidden fire outside the window.
	recvNow := h.now()
	tsUnix := float64(recvNow.UnixNano()) / 1e9

	// Record the fire and grade it (fireOn; fix B-L2: on the ranked lane when the unranked
	// lane closed after laneFor picked it). Every step below runs on the lane it went to.
	fired := h.fireOn(lane, user, ev.Rule, tsUnix)
	lane = fired.lane
	if err := fired.recordErr; err != nil {
		h.logger.Error("record rule fire", "err", err)
		metrics.FalcoEventsReceived.WithLabelValues("store_error").Inc()
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": errMsgRecordRuleFire})
		return
	}
	res, err := fired.res, fired.gradeErr
	if errors.Is(err, scoring.ErrInvalidUser) {
		h.graderRefused(w, r, scoring.EntryOnRuleFire)
		return
	}
	if err != nil {
		// Unreachable today (ErrInvalidUser is the only error OnRuleFire
		// returns); fail closed rather than read a zero outcome as "clean".
		h.logger.Error("on rule fire", "err", err)
		metrics.FalcoEventsReceived.WithLabelValues("store_error").Inc()
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": errMsgRecordRuleFire})
		return
	}

	// app#124 5x review (R1 + R2 converged, R4 finding F4): bump the
	// per-newly-solved trigger metric BEFORE the TaintErr check below, not
	// after. OnRuleFire already ran evaluateTrigger unconditionally (taint
	// first, trigger second — see its own doc), so a trigger solve may have
	// been durably persisted to the store even when the taint write failed.
	// The old ordering returned 500 before this loop ran whenever TaintErr
	// was set, so a solve that WAS recorded in the store never got counted
	// in SolvesTotal — no scoring impact (the store already has it), but a
	// metrics undercount that would mislead anyone debugging via Prometheus
	// rather than the DB.
	for _, r := range res.Results {
		if r.Newly {
			lane.countSolve(r.Challenge)
		}
	}

	// ADR-0003 A5 (fail-closed criticality): a failed taint PERSISTENCE write
	// is NOT a "log and carry on" situation like a trigger-solve error below —
	// MarkDirty already set the in-memory taint (store.MarkDirty is
	// fail-closed), but the on-disk record may be missing, and falcosidekick
	// does not retry a failed webhook. Surface it loudly: bump a dedicated
	// metric and fail the request 5xx rather than hide it behind a 200.
	//
	// Only ONE FalcoEventsReceived outcome label is incremented per request
	// (app#124 5x review, R4 finding F4): "accepted" is bumped at the very
	// end, on the success path only, so a taint-error request contributes
	// solely to "taint_error" — the old code bumped "accepted" unconditionally
	// right after RecordRuleFire and then ALSO bumped "taint_error" here on
	// this path, so the label total exceeded FalcoEventsReceived's actual
	// request count.
	//
	// The response body carries a generic message, not res.TaintErr.Error()
	// (app#124 5x review, R1 finding — the same err.Error()-in-response-body
	// pattern app#113 catalogued elsewhere; internal store/driver error text
	// must not reach an HTTP client). Full detail still goes to the log line
	// above.
	// ADR-0008 (R1 5x review finding): logged BEFORE the TaintErr branch's
	// early return, not after — both writes land in the same SQLite file, so
	// a real disk/DB failure is likely to hit both in the same event. Logging
	// ExpectedFireErr only on the path that falls through past TaintErr would
	// silently hide "the positive-proof write also failed" whenever the two
	// happen together, undermining TaintErr's own "surface loudly" rationale.
	if res.ExpectedFireErr != nil {
		h.logger.Error("record expected rule fire", "err", res.ExpectedFireErr)
	}

	if res.TaintErr != nil {
		h.logger.Error("mark dirty", "err", res.TaintErr)
		metrics.FalcoEventsReceived.WithLabelValues("taint_error").Inc()
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist taint"})
		return
	}

	// Trigger-type solve decision is the Grader's job; this handler is a thin
	// driver that just bumps the solve metric for each newly-recorded solve.
	// (The Grader stamps its own receipt time from the same injected clock.)
	// A trigger-solve store error is continue-on-error, same as before A4:
	// log and carry on — it delays that mission's auto-solve to the next
	// matching fire rather than creating a false-clean gap, so it does not
	// warrant the same 5xx escalation as a taint failure.
	if res.TriggerErr != nil {
		h.logger.Error("mark solved", "err", res.TriggerErr)
	}

	metrics.FalcoEventsReceived.WithLabelValues("accepted").Inc()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"accepted": true, "user": user, "rule": ev.Rule})
}

// graderRefused answers an event the Grader refused as a non-seat user
// (scoring.ErrInvalidUser) exactly as the namespace gate in receive answers the
// same event: 200 ignored, FalcoEventsReceived{ignored}, and NO taint (there is
// no seat to taint, and a 500 / taint_error would read as lost data to the
// runbook). Reaching it means receive's gate was lost, so it also logs one
// fixed-field Warn (identityobs.LogGraderRefused), through auditLimiter under a
// constant key (the refused value is not a key) so it is at most 1 line / 10 s.
//
// What it guarantees is about the four scoring tables: the Grader wrote none of
// them. It does NOT undo what receive did before calling the Grader: when the
// first (ns) gate was lost, store.RecordRuleFire has already put the event in the
// rule_fires feed (and the per-user event count) under the refused user.
func (h *Handler) graderRefused(w http.ResponseWriter, r *http.Request, entry string) {
	if h.auditLimiter.Allow("grader_refused") {
		identityobs.LogGraderRefused(h.logger, r, entry)
	}
	metrics.FalcoEventsReceived.WithLabelValues("ignored").Inc()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ignored": true, "reason": "not a ctf workspace event"})
}

// scoringOverflow handles a scoring-relevant event over the participant's
// scoring bucket (app#359): fail-closed instead of a drop. Grader.TaintOnOverflow
// applies the normal taint predicate (current evade mission forbids this rule)
// with the real rule name; the event is otherwise NOT processed (no feed entry,
// no trigger solve / proof record) — a skipped trigger/proof fire only delays a
// solve the participant can repeat. Always counted in FalcoEventsScoringOverflow
// (an event was not fully processed); the outcome label says whether a mission
// was actually tainted. Answered like an accepted event; a failed taint write is
// the same 500 + taint_error as the normal path.
func (h *Handler) scoringOverflow(w http.ResponseWriter, r *http.Request, ns, user, rule string, lane fireLane) {
	tainted, err := lane.TaintOnOverflow(user, rule)
	if errors.Is(err, scoring.ErrInvalidUser) {
		// Not an overflow of a seat's bucket: nothing is counted or tainted.
		h.graderRefused(w, r, scoring.EntryTaintOnOverflow)
		return
	}
	metrics.FalcoEventsScoringOverflow.Inc(ns)
	if err != nil {
		h.audit("scoring_overflow", ns, rule, tainted)
		h.logger.Error("mark dirty on overflow", "err", err)
		metrics.FalcoEventsReceived.WithLabelValues("taint_error").Inc()
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not persist taint"})
		return
	}
	outcome := "overflow_skipped"
	if tainted != "" {
		outcome = "overflow_tainted"
	}
	h.audit("scoring_overflow", ns, rule, tainted)
	metrics.FalcoEventsReceived.WithLabelValues(outcome).Inc()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"accepted": true, "user": user, "rule": rule})
}
