// Package scoreboard wires the ingest / api / view sub-handlers + /healthz
// + /metrics into a single http.Handler.
//
// The complete, current route set is docs/openapi-scoreboard.yaml (ADR-0005
// canon) — NOT the list that used to live in this comment. That list had
// already drifted (it still named the P19-2b-removed GET /journey page
// route, confusing it with the still-live GET /api/users/{user}/journey API
// route) by the time ADR-0005 audited it, which is exactly the kind of
// hand-maintained-comment drift ADR-0005's machine-checked parity gate
// (internal/apispec, this package's Routes()) exists to replace: a doc
// comment cannot go stale in a way that fails `make test`, but the route
// table can.
package scoreboard

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/board"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/api"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/httpx"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ingest"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/metrics"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/view"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

type Handler struct {
	cat         catalog.Catalog
	store       *store.Store
	logger      *slog.Logger
	mux         *http.ServeMux
	dbPath      string
	now         func() time.Time
	adminEmails []string
	// emailDomain is EXPECTED_EMAIL_DOMAIN (ADR-0034 D5) — see
	// WithExpectedEmailDomain. Empty = no email is ever a participant's own.
	emailDomain string
	// hiddenUsers is the HIDDEN_USERS allowlist (comma-separated scoreboard
	// usernames) threaded through to the api handler — see WithHiddenUsers.
	hiddenUsers []string
	journeys    catalog.Journeys
	falcoRules  catalog.FalcoRuleExcerpts
	order       []string
	docsBaseURL string
	// points is a WIRING-TIME TRANSFER ONLY: WithPoints stashes the operator's
	// policy here so NewHandler can pass it into the single Grader (below). It is
	// never read at request time — the runtime score/penalty are always sourced
	// via grader.Points() (the api handler asks the Grader), so the Grader stays
	// the single owner of the points arithmetic (R4-F8 / #39). nil = the Grader
	// keeps its placeholder DefaultPointsPolicy.
	points         *scoring.PointsPolicy
	sweeper        *scoring.Sweeper
	detect         api.DetectConfig
	allowedOrigins []string
	// boardStore is the QA Board store (app#292 Phase 2 — supersedes P25's
	// qaStore wholesale), threaded through to the api handler unconditionally
	// (see WithBoard's doc — there is no "board disabled" toggle, unlike
	// detect's Runner).
	boardStore *board.Store
	// ttydSuffix (P23-4) feeds the portal Terminal pane's iframe src builder
	// (view.New / portal.ttydURLFor) — see WithTtydSuffix.
	ttydSuffix string
	// webhookSharedSecret / webhookSecretMode are ADR-WS-0006's Layer 2
	// shared-secret verification config, threaded through unchanged to
	// ingest.New — see WithWebhookSecret. Zero values (unset) behave exactly
	// like ingest.SecretModeOff, so a test fixture that never calls this
	// option reproduces today's behaviour.
	webhookSharedSecret string
	webhookSecretMode   ingest.SecretMode
	// editionJudge is the ADR-0056 answers-table Judge (nil = no table) — see
	// WithEditionJudge. A WIRING-TIME TRANSFER ONLY, like points above: NewHandler
	// passes it into the single Grader (scoring.Grader.WithAnswers, A3a); nothing
	// reads it at request time.
	editionJudge *edition.Judge
	// editionRunID is the run id edition.Load returned with that Judge ("" = none) —
	// see WithEditionRunID. A WIRING-TIME TRANSFER ONLY: NewHandler puts it in the
	// gauge scoreboard_edition_loaded_info (ADR-0056 A4f); nothing reads it at
	// request time, and it plays no part in grading.
	editionRunID string
	// unranked / unrankedJourneys / unrankedRules are the story's unranked lane (ADR-0057
	// D4) — see WithUnranked. A WIRING-TIME TRANSFER: NewHandler attaches the lane to the
	// ranked Grader and hands it to the ingest and api handlers. unrankedSweeper is the
	// lane's auto-solve sweeper (nil without a lane).
	unranked         *scoring.Unranked
	unrankedJourneys catalog.Journeys
	unrankedRules    catalog.FalcoRuleExcerpts
	unrankedSweeper  *scoring.Sweeper
	// storyView is GET /api/story's body and the journey rows' story fields (ADR-0057
	// D7) — see WithStoryView. A WIRING-TIME TRANSFER to the api handler.
	storyView *api.StoryView
	// routes is the FULL, flattened route table this binary registers —
	// this package's own /healthz + /metrics rows, plus ingest's, api's and
	// view's Routes() (ADR-0005 V2). Stored so Routes() can return it to the
	// parity tests without re-deriving it or re-wiring a second handler.
	routes []apispec.Route
}

type Option func(*Handler)

func WithNow(f func() time.Time) Option { return func(h *Handler) { h.now = f } }
func WithDBPath(p string) Option        { return func(h *Handler) { h.dbPath = p } }

// WithAdminEmails sets the allowlist for admin-only endpoints (POST
// /api/admin/reset). Empty = nobody (fail-closed).
func WithAdminEmails(e []string) Option { return func(h *Handler) { h.adminEmails = e } }

// WithExpectedEmailDomain sets EXPECTED_EMAIL_DOMAIN (ADR-0034 D5): the domain
// auth-policy spells every participant's canonical identity with
// (`<seat>@<domain>`). The self check is exact equality with that form, and the
// portal's username hint accepts only it. Empty (the default) means NO email is
// a participant's own — every self-or-admin check for a non-admin is false —
// which is the fail-closed choice: a deployment that forgot to supply the value
// locks participants out loudly instead of trusting whatever domain arrives.
func WithExpectedEmailDomain(d string) Option { return func(h *Handler) { h.emailDomain = d } }

// WithHiddenUsers sets the HIDDEN_USERS allowlist (comma-separated scoreboard
// USERNAMES — not emails, unlike WithAdminEmails/WithAllowedOrigins) that the
// api handler's computeLeaderboard excludes from the ranked leaderboard (both
// the operator venue-projection dashboard GET /api/state and the rank/score
// this feeds into every participant's own GET /api/users/{user}/me lookup).
// It is a DISPLAY-ONLY suppression: a hidden user still scores normally
// (webhook ingest / MarkSolved are completely untouched) and can still read
// their own /me. Intended use: a venue-demo account (e.g. "test1") an
// operator drives during the event without its progress leaking onto the
// leaderboard participants see. Empty = nobody hidden (I7: environment-
// agnostic default).
func WithHiddenUsers(u []string) Option { return func(h *Handler) { h.hiddenUsers = u } }

// WithJourneys supplies the /journey UI narrative content (challengeId ->
// Journey). Optional; a missing entry means "no briefing authored yet" and the
// UI degrades gracefully.
func WithJourneys(j catalog.Journeys) Option {
	return func(h *Handler) { h.journeys = j }
}

// WithFalcoRules supplies the Story tab's display-only Falco rule excerpt
// (challengeId -> List/Macro/Rule, from challenges/<NN>-<slug>/rule.yaml —
// P23 Story-as-docs). Optional; a missing entry means "no rule.yaml authored
// for this challenge" and the UI omits the Falco Rule panel for that mission
// (same fail-soft posture as WithJourneys).
func WithFalcoRules(r catalog.FalcoRuleExcerpts) Option {
	return func(h *Handler) { h.falcoRules = r }
}

// WithOrder sets the mission progression order (story order when pinned,
// else catalog sorted ids). Drives sequential unlock in the Journey UI.
func WithOrder(order []string) Option { return func(h *Handler) { h.order = order } }

// WithDocsBaseURL sets the participant docs-site origin used to absolutise each
// mission's relative docsUrl (see api.JourneyConfig.DocsBaseURL). Empty = keep
// the relative path.
func WithDocsBaseURL(u string) Option { return func(h *Handler) { h.docsBaseURL = u } }

// WithDetect supplies the detect-challenge grading config (runner + in-flight
// cap). Omitted / nil runner = /submit-detect returns 503 (feature off, e.g.
// local dev without falco). The runner is the port that shells out to Falco (a
// local-exec docker runner for dev/colima, a K8s-Job runner for prod), so the
// scoreboard image itself stays distroless and falco-free.
func WithDetect(dc api.DetectConfig) Option {
	return func(h *Handler) { h.detect = dc }
}

// WithPoints sets the scoring points policy (base award per solve + per-hint
// reveal penalty, #40). Unset = the placeholder DefaultPointsPolicy. The same
// policy feeds the shared Grader (score computation) and the api handler (which
// surfaces the per-hint penalty to the UI), so both agree on the values.
func WithPoints(p scoring.PointsPolicy) Option {
	return func(h *Handler) { h.points = &p }
}

// WithAllowedOrigins sets the ALLOWED_ORIGINS allowlist (P23-2) the api
// handler's origin guard checks browser-facing state-changing requests
// against (Origin, falling back to Referer's origin). Empty = every guarded
// request is denied (fail-closed) — see cmd/scoreboard/main.go for the
// deploy-time default and rationale.
func WithAllowedOrigins(origins []string) Option {
	return func(h *Handler) { h.allowedOrigins = origins }
}

// WithBoard sets the QA Board store (app#292 Phase 2) the api handler's
// board/admin-board routes read and write. Unlike WithDetect's Runner, this
// has no "feature off" nil-safe path in production — cmd/scoreboard/main.go
// always opens a *board.Store (a file in the same SCOREBOARD_DB PVC
// directory, no new env var). A test fixture that never calls WithBoard
// leaves this nil; that is only safe as long as the fixture also never
// issues a request to a board route.
func WithBoard(store *board.Store) Option {
	return func(h *Handler) { h.boardStore = store }
}

// WithTtydSuffix sets the DNS suffix (PORTAL_TTYD_SUFFIX) the portal
// Terminal pane uses to build each caller's OWN ttyd iframe src:
// `https://<derived-username>.<suffix>` — matching charts/ctf-user's
// `<username>.<dnsSuffix>` per-user Ingress host pattern exactly, so the
// portal's guess always resolves to the SAME workspace `deploy-user.sh`
// already stood up. Empty (default) = the Terminal pane renders its
// fail-safe "not configured" placeholder instead of an iframe (see
// view.renderPortal / portal.ttydURLFor). The real value is P19-dependent
// (single participant-facing origin design) — see cmd/scoreboard/main.go's
// PORTAL_TTYD_SUFFIX doc for the local-vs-prod distinction.
func WithTtydSuffix(suffix string) Option {
	return func(h *Handler) { h.ttydSuffix = suffix }
}

// WithWebhookSecret sets the ADR-WS-0006 Layer 2 shared-secret verification
// config the ingest handler's receive() checks on every POST /falco/events
// (before the body is even decoded). secret is FALCO_WEBHOOK_SHARED_SECRET
// (empty = nothing can ever match, fail-closed if mode is warn/enforce);
// mode is WEBHOOK_SECRET_MODE, validated by ingest.ParseSecretMode at the
// caller (cmd/scoreboard/main.go treats an invalid mode as boot-time fatal,
// not a silent fallback). Bundled into one option (rather than two, unlike
// most other With* setters here) because a secret set without a mode, or a
// mode set without a secret, is never a state anyone should be able to wire
// up by only calling half the pair.
func WithWebhookSecret(secret string, mode ingest.SecretMode) Option {
	return func(h *Handler) {
		h.webhookSharedSecret = secret
		h.webhookSecretMode = mode
	}
}

// WithEditionJudge hands the handler the Judge that edition.Load built from the
// event edition's answers table (ADR-0056 D19 A2b). nil (the default, and every
// environment without an investigate challenge) = no table. The Judge holds HMACs
// of the table values under a per-process key, never a plaintext value. NewHandler
// hands it to the Grader (A3a), the only caller of its comparison; the answer route
// (A3b-1) is the only route that reaches that Grader entry.
func WithEditionJudge(j *edition.Judge) Option {
	return func(h *Handler) { h.editionJudge = j }
}

// WithEditionRunID hands the handler the run id that edition.Load returned with the
// Judge of WithEditionJudge: cmd/scoreboard's startEdition returns the variable its
// `edition loaded` record carries, and main passes that same variable here. It feeds
// only the gauge scoreboard_edition_loaded_info (ADR-0056 A4f, editionLoadedLabel);
// grading never reads it. Unset (every fixture that does not call it) = "".
func WithEditionRunID(runID string) Option {
	return func(h *Handler) { h.editionRunID = runID }
}

// WithUnranked hands the handler the story's unranked lane (ADR-0057 D4, S7a): built by
// cmd/scoreboard from catalog.Scored.UnrankedLane and the lane's own Store file
// (scoring.OpenUnrankedStore), with its challenges' journeys and rule excerpts (what
// catalog.LoadHintInputs read for the lane; the detail of an open lane's challenge shows
// them, S7c). NewHandler attaches it to the one ranked Grader (the open condition is that
// Grader's Finished), gives it the answers-table Judge when there is one, creates its
// metric series at 0, and hands it to the ingest and api handlers. Unset or nil (every
// story without an unranked lane) = the handler is exactly as it was.
func WithUnranked(lane *scoring.Unranked, journeys catalog.Journeys, rules catalog.FalcoRuleExcerpts) Option {
	return func(h *Handler) { h.unranked, h.unrankedJourneys, h.unrankedRules = lane, journeys, rules }
}

// WithStoryView hands the handler GET /api/story's body and the journey rows' card, act and
// chapter (ADR-0057 D7, S7b): built by cmd/scoreboard at start-up (api.NewStoryView, from
// catalog.Scored and the cards), the same for every caller, and read-only. Unset or nil (a
// test's fixture) = GET /api/story answers 503 and a row's card is null.
func WithStoryView(v *api.StoryView) Option {
	return func(h *Handler) { h.storyView = v }
}

// editionLoadedLabel is the run_id of scoreboard_edition_loaded_info (ADR-0056 A4f):
// the run id when a Judge is wired and the run id has the form of one (32 lower-case
// hex digits; the practice edition's is 32 zeros), else metrics.EditionNone. So the
// gauge names a run id only when this handler grades with a Judge, and a run id
// handed over without a Judge, or a Judge without a run id of that form, reads as
// none: platform's reader of an event with an answers table FAILs on none, so a
// wiring mistake is loud at stand-up, never a run id the handler does not grade by.
func editionLoadedLabel(j *edition.Judge, runID string) string {
	if j == nil || !edition.ValidRunID(runID) {
		return metrics.EditionNone
	}
	return runID
}

func NewHandler(cat catalog.Catalog, s *store.Store, logger *slog.Logger, opts ...Option) *Handler {
	h := &Handler{
		cat:    cat,
		store:  s,
		logger: logger,
		now:    time.Now,
	}
	for _, opt := range opts {
		opt(h)
	}

	// Single Grader shared by the ingest handler, the api handler, AND the
	// auto-solve sweeper. One instance = one clock and one MarkSolved caller,
	// preserving the single-writer discipline (conventions I1) across all three
	// entry points (this also resolves the prior double-instantiation, R4).
	//
	// WithOrder(h.order) wires the SAME progression order into the Grader
	// that api.New below receives via JourneyConfig.Order (ADR-0003 A1): the
	// Grader's attempt-scope taint gate and the Journey projection MUST agree
	// on "current" — two different orders would silently reintroduce the "two
	// definitions of current" drift the ADR warns against.
	grader := scoring.New(cat, s, h.now).WithOrder(h.order)
	if h.points != nil {
		grader.WithPoints(*h.points)
	}
	// ADR-0056 D5 (A3a): the answers-table Judge goes into the one Grader. Only a
	// non-nil Judge is passed, so a scoreboard started without a table leaves the
	// Grader unwired and SubmitAnswer refuses (a nil *edition.Judge handed over as
	// the interface would not be nil there). Its one caller is the answer route's
	// adapter (api/answer.go, A3b-1).
	if h.editionJudge != nil {
		grader.WithAnswers(s, h.editionJudge, logger)
	}
	// ADR-0056 A4f (V105): the generation of the answers table this handler grades
	// with, as the gauge scoreboard_edition_loaded_info{run_id}, set here, in the
	// assembly, before any request (ADR-0040's info kind: internal/contractmetrics
	// assembles the scoreboard through this function and finds the family after it).
	// Every assembly replaces the one series (SetEditionLoaded resets first), so the
	// family has exactly one series in any process; production assembles once.
	metrics.SetEditionLoaded(editionLoadedLabel(h.editionJudge, h.editionRunID))
	// The sweeper bumps the same evade solve metric a manual submit would, so an
	// auto-solve is indistinguishable from a manual one on the dashboard.
	h.sweeper = scoring.NewSweeper(grader, scoring.DefaultSweepCadence, logger, func(r scoring.SweepResult) {
		metrics.SolvesTotal.WithLabelValues(r.Challenge, "evade").Inc()
	})

	// ADR-0057 D4 (S7a): the unranked lane, attached to the one ranked Grader above (its
	// Finished is the open condition). A lane that cannot be attached (a wiring error:
	// it shares a challenge with the ranked lane) is not handed on, so every unranked
	// challenge stays a cid outside the scope (fail-closed), and the error is logged.
	lane := h.unranked
	if lane != nil {
		if err := lane.Attach(grader); err != nil {
			logger.Error("unranked lane not attached: its challenges stay closed", "err", err)
			lane = nil
		}
	}
	if lane != nil {
		if h.editionJudge != nil {
			if err := lane.WithAnswers(h.editionJudge, logger); err != nil {
				logger.Error("unranked lane: answers table not wired", "err", err)
			}
		}
		metrics.PrepareUnrankedSolves(lane.IDs())
		h.unrankedSweeper = lane.Sweeper(scoring.DefaultSweepCadence, logger, func(r scoring.SweepResult) {
			metrics.UnrankedSolvesTotal.WithLabelValues(r.Challenge).Inc()
		})
	}

	ih := ingest.New(grader, s, logger, h.now, h.webhookSharedSecret, h.webhookSecretMode).WithUnranked(lane)
	ah := api.New(cat, grader, s, logger, h.now, h.adminEmails, h.allowedOrigins, h.hiddenUsers, api.JourneyConfig{
		Journeys:    h.journeys,
		FalcoRules:  h.falcoRules,
		Order:       h.order,
		DocsBaseURL: h.docsBaseURL,
	}, h.detect, api.BoardConfig{Store: h.boardStore}, api.IdentityConfig{ExpectedEmailDomain: h.emailDomain}).
		WithUnranked(lane, h.unrankedJourneys, h.unrankedRules).
		WithStory(h.storyView)
	// The operator index page (GET /) is admin-gated in the app layer too
	// (P18-1 defense-in-depth) using the same ADMIN_EMAILS rule the api handler
	// enforces. The participant journey/me pages are served ungated as static
	// shells (they carry no data; their per-user API is self-scoped). GET
	// /portal (P23-1) is served to any caller the participant gate admits
	// (auth-policy /check-participant: a roster identity or an ADMIN_EMAILS
	// member) — see
	// view.renderPortal's doc for why that is safe (no admin data is ever
	// embedded; the api.NewAdminGate/api.NewUsernameDeriver results feed only
	// display hints, and every pane's actual data fetch stays gated in api.Handler).
	vh := view.New(api.NewAdminGate(h.adminEmails), api.NewUsernameDeriver(h.emailDomain), h.ttydSuffix, logger)

	// This binary's OWN two routes (liveness + metrics), table-driven like
	// every sub-handler's (ADR-0005 V2) so the static "no direct
	// mux.Handle outside the table" check (internal/apispec) covers this
	// file too, not just the sub-packages.
	//
	// declared is the DESIRED table; apispec.NewMux's second return value
	// (not declared itself) becomes h.routes below, and its FIRST return
	// value becomes h.mux — MEDIUM 1 (5x review): a Route with Handler ==
	// nil is silently skipped by NewMux (never panics, never reaches the
	// mux), so storing `declared` verbatim here would let such a route pass
	// every ADR-0005 V1-V4 check while actually 404ing at runtime. Storing
	// NewMux's installed-subset return value instead means Routes() can only
	// ever report what the mux truly serves. NewMux (task #146) also OWNS
	// mux construction — h.mux is set HERE, not via http.NewServeMux() up in
	// the struct literal above, so there is no separately-constructed mux
	// this call could be handed to add routes to later.
	declared := []apispec.Route{
		{
			Method: "GET", Pattern: "/healthz",
			Audience: apispec.AudienceInfra, Authz: apispec.AuthzNone,
			OriginGuarded: false, CollectorForward: false, RateLimit: "none",
			Handler: http.HandlerFunc(h.healthz),
		},
		{
			Method: "GET", Pattern: "/metrics",
			Audience: apispec.AudienceInfra, Authz: apispec.AuthzNone,
			OriginGuarded: false, CollectorForward: false, RateLimit: "none",
			Handler: promhttp.Handler(),
		},
	}
	declared = append(declared, ih.Routes()...)
	declared = append(declared, ah.Routes()...)
	declared = append(declared, vh.Routes()...)
	h.mux, h.routes = apispec.NewMux(declared)

	return h
}

// Routes returns this binary's FULL, flattened, ACTUALLY-INSTALLED route set
// (this package's own healthz/metrics rows plus ingest's, api's and view's —
// ADR-0005 V2/V1) — exactly apispec.NewMux's second return value from
// NewHandler, not the input table NewMux was given, so a parity test reading this
// back sees what the mux truly serves (MEDIUM 1) rather than a second,
// independently-maintained "what we meant to install" list. Returns a copy
// (MEDIUM 5, 5x review): the ORIGINAL slice header pointed at this Handler's
// own h.routes backing array, so a caller mutating an element in place
// (rather than appending to a fresh slice, as every ADR-0005 mutation test
// already does) would have corrupted this Handler's live route table, not a
// disposable snapshot.
func (h *Handler) Routes() []apispec.Route {
	return append([]apispec.Route(nil), h.routes...)
}

// Sweeper returns the auto-solve sweeper wired to this handler's shared Grader.
// The command layer runs it (Sweeper.Run) in its own goroutine bound to the
// server's lifecycle context, so it stops on shutdown. Always non-nil after
// NewHandler.
func (h *Handler) Sweeper() *scoring.Sweeper { return h.sweeper }

// UnrankedSweeper returns the unranked lane's auto-solve sweeper (ADR-0057 D4), nil when
// the handler has no attached lane. The command layer runs it beside Sweeper.
func (h *Handler) UnrankedSweeper() *scoring.Sweeper { return h.unrankedSweeper }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Reject an empty {user} path segment under /api/users/ explicitly, before
	// ServeMux gets to it. ServeMux would otherwise issue an unclean-path
	// redirect ("/api/users//me" -> "/api/users/me"), whose status is both
	// ambiguous and Go-version-dependent (301 on go1.25, 307 on go1.26). We
	// prefer an explicit 400 over relying on that implicit redirect — the user
	// segment carries identity, so a blank one is a bad request, not something
	// to silently rewrite. Scoped to the /api/users/ display+display-name paths;
	// does not touch ingest scoring or auth-policy.
	if strings.HasPrefix(r.URL.Path, "/api/users//") {
		httpx.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "user required"})
		return
	}

	_, route := h.mux.Handler(r)
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	start := time.Now()
	h.mux.ServeHTTP(sw, r)
	metrics.HTTPRequestDuration.
		WithLabelValues(route, httpx.MethodLabel(route, r.Method), strconv.Itoa(sw.status)).
		Observe(time.Since(start).Seconds())
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (sw *statusWriter) WriteHeader(code int) {
	sw.status = code
	sw.ResponseWriter.WriteHeader(code)
}

func (h *Handler) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"challenges":    h.cat.IDs(),
		"db":            h.dbPath,
		"solved_loaded": h.store.SolvedCount(),
	})
}
