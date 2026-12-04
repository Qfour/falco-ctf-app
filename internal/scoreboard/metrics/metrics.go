// Package metrics defines the Prometheus metrics exposed by scoreboard.
//
// Cardinality discipline:
//   - No per-user labels (CTFs grow, user labels are unbounded). The one
//     exception is the ns label of the two ingest counters below. They are
//     NSCounters: the CounterVec is unexported and the only way to count is
//     Inc(ns), which applies the cap itself (at most maxNSLabels distinct
//     values per counter, then OtherNS), so no caller can bypass it (app#463).
//   - challenge_id is bounded by `challenges/` directory contents plus the single
//     value "_unknown": an id that is not a catalog key (or is outside the {cid}
//     grammar) is folded into it by the API handlers before it is used as a label.
//   - result/outcome labels are small enumerated sets.
package metrics

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// FalcoEventsReceived counts /falco/events POST receipts.
//
//	outcome: "accepted" | "ignored" | "decode_error" | "store_error" |
//	         "taint_error" | "forbidden" | "unsupported_media_type" |
//	         "rate_limited" | "overflow_tainted" | "overflow_skipped"
//
// forbidden / unsupported_media_type are requests refused before any decode:
// the browser path (an X-Auth-Request-* header) and a non-JSON Content-Type.
//
// rate_limited / overflow_tainted (app#359) are the two per-participant
// rate-limit outcomes: an observation-only event answered 429, and a
// scoring-relevant event that exceeded its participant's bucket and was
// converted into a fail-closed taint (overflow_tainted) or, when the normal
// taint predicate did not apply (current mission is not an evade mission
// forbidding that rule), skipped without a taint (overflow_skipped).
//
// taint_error (ADR-0003 A5) is distinct from store_error: it fires when the
// event was otherwise accepted but the persistent evade-dirty taint write
// (scoring.Grader.OnRuleFire's TaintErr) failed. The in-memory taint is still
// set (store.MarkDirty is fail-closed), but this metric being non-zero during
// an event means the on-disk record may be missing — see the ingest handler
// and scoring package doc for the residual risk if the pod restarts before a
// later successful write.
var FalcoEventsReceived = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "scoreboard",
		Subsystem: "ingest",
		Name:      "falco_events_received_total",
		Help:      "Falco webhook events received, labelled by ingest outcome.",
	},
	[]string{"outcome"},
)

// OtherNS is the ns label value an NSCounter uses once its distinct-ns cap is
// reached (or for an ns that can never be a label). It is also the series the
// two ns-labelled ingest counters below start with, at 0.
const OtherNS = "_other"

// maxNSLabels bounds the ns label cardinality of an NSCounter: a forged event
// (shared secret off) could otherwise mint unlimited series.
const maxNSLabels = 1024

// maxNSLength is the longest ns that can be a label (a Kubernetes namespace
// name is at most 63 bytes).
const maxNSLength = 63

// newNSCounterVec registers a counter vec labelled only by ns on reg and
// creates its OtherNS series at 0, so the family is in /metrics from process
// start. A reader that sums the family (a pre-event verify, a teardown gate)
// can then tell "no event was counted" (0) from "the metric does not exist"
// (renamed, or an older image). It adds no cardinality: OtherNS is a value the
// counter can already carry. It takes the Registerer so a test can check this
// on a fresh registry. It returns the raw vec, so only newNSCounterMax may call
// it (nscap_test.go checks the caller by exact name).
func newNSCounterVec(reg prometheus.Registerer, opts prometheus.CounterOpts) *prometheus.CounterVec {
	v := promauto.With(reg).NewCounterVec(opts, []string{"ns"})
	v.WithLabelValues(OtherNS)
	return v
}

// NSCounter is a counter labelled by participant namespace whose label
// cardinality is capped inside the type: the CounterVec is unexported, and
// Inc is the only way to count, so there is no way to hand it an uncapped
// label. The set of ns values already used as a label lives here, with the
// counter it guards (it used to be in ingest.Handler, which only held for one
// Handler per process: app#463).
type NSCounter struct {
	vec  *prometheus.CounterVec
	max  int
	mu   sync.Mutex          // guards seen
	seen map[string]struct{} // ns values that have their own series
}

func newNSCounter(reg prometheus.Registerer, opts prometheus.CounterOpts) *NSCounter {
	return newNSCounterMax(reg, opts, maxNSLabels)
}

// newNSCounterMax is newNSCounter with an explicit cap, for tests.
func newNSCounterMax(reg prometheus.Registerer, opts prometheus.CounterOpts, max int) *NSCounter {
	return &NSCounter{vec: newNSCounterVec(reg, opts), max: max, seen: make(map[string]struct{})}
}

// label is the series ns is counted under: ns itself while there is room (or
// it already has a series), else OtherNS. An ns over maxNSLength bytes, or the
// reserved OtherNS value itself, never takes a slot.
func (c *NSCounter) label(ns string) string {
	if ns == OtherNS || len(ns) > maxNSLength {
		return OtherNS
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[ns]; ok {
		return ns
	}
	if len(c.seen) >= c.max {
		return OtherNS
	}
	c.seen[ns] = struct{}{}
	return ns
}

// Inc counts one event for ns (under OtherNS once the cap is reached).
func (c *NSCounter) Inc(ns string) {
	c.vec.WithLabelValues(c.label(ns)).Inc()
}

// FalcoEventsRateLimited counts POST /falco/events requests answered 429
// because the participant's (ns's) OBSERVATION bucket was empty (app#359).
// Only events that never affect scoring (their rule is in no challenge's
// forbidden/expected rules) are ever dropped; a non-zero value means only that
// presentational feed entries were lost. A preflight/verify that wants "the
// ingest path lost nothing that matters" should require
// FalcoEventsScoringOverflow == 0, not this.
//
//	ns: the participant's namespace (bounded by NSCounter: at most maxNSLabels
//	    distinct values, "_other" past the cap so a forged ns cannot grow the
//	    series set). The "_other" series exists at 0 from process start (see
//	    newNSCounterVec).
var FalcoEventsRateLimited = newNSCounter(prometheus.DefaultRegisterer, prometheus.CounterOpts{
	Namespace: "scoreboard",
	Subsystem: "ingest",
	Name:      "falco_events_rate_limited_total",
	Help:      "POST /falco/events requests answered 429 (observation-only rule over its per-participant bucket), by participant namespace.",
})

// FalcoEventsScoringOverflow counts scoring-relevant events (their rule is in
// some challenge's forbidden or expected rules) that exceeded the
// participant's scoring bucket (app#359). They are never silently dropped: the
// normal taint predicate is applied (current evade mission forbids the rule ->
// taint, fail-closed — "not seen" must not read as "clean", ADR-0003); other
// scoring rules are skipped (overflow_skipped). Non-zero means a participant
// fired scoring rules faster than a human plausibly does; an event-day verify
// should require 0.
//
//	ns: as FalcoEventsRateLimited
var FalcoEventsScoringOverflow = newNSCounter(prometheus.DefaultRegisterer, prometheus.CounterOpts{
	Namespace: "scoreboard",
	Subsystem: "ingest",
	Name:      "falco_events_scoring_overflow_total",
	Help:      "Scoring-relevant /falco/events over the per-participant bucket: tainted if the current evade mission forbids the rule (fail-closed), else skipped; never answered 429. By participant namespace.",
})

// FalcoEventsSecretMismatch counts POST /falco/events requests whose
// X-Falco-Shared-Secret header failed the ADR-WS-0006 Layer 2 constant-time
// comparison against FALCO_WEBHOOK_SHARED_SECRET. Kept as a SEPARATE metric
// from FalcoEventsReceived rather than a new outcome label on it, to
// preserve that metric's "one outcome label per request" exclusivity
// discipline (see its own doc): an enforce-mode mismatch returns 401 before
// any FalcoEventsReceived outcome branch runs, while a warn-mode mismatch
// continues on to bump one of those branches too — the two metrics are not
// meant to sum to the same total.
//
//	mode: "warn" | "enforce" (only ever incremented in these two modes; off
//	      mode skips the check entirely — see internal/scoreboard/ingest)
var FalcoEventsSecretMismatch = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "scoreboard",
		Subsystem: "ingest",
		Name:      "falco_events_secret_mismatch_total",
		Help:      "POST /falco/events requests with a missing/incorrect X-Falco-Shared-Secret header, labelled by WEBHOOK_SECRET_MODE.",
	},
	[]string{"mode"},
)

// SolvesTotal counts solves recorded (trigger, evade, detect or investigate path).
//
//	challenge_id: catalog id, or "_unknown" (never an id that is not a catalog key)
//	kind:         "trigger" | "evade" | "detect" | "investigate"
//
// "investigate" (ADR-0056 D5) is counted once per solve, on the answer whose
// Grader result has Newly set.
var SolvesTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "scoreboard",
		Name:      "solves_total",
		Help:      "Solves recorded since process start.",
	},
	[]string{"challenge_id", "kind"},
)

// UnrankedSolvesTotal counts the solves of the unranked lane (ADR-0057 D4): the
// challenges a story lists under `unranked:`, played after the ranked ones and never
// ranked. It is its own family so that no ranked family moves (or gains a label) when the
// lane is played: SolvesTotal counts the ranked lane only.
//
//	challenge_id: an id of the story's unranked lane (never "_unknown": only the lane's
//	              Grader reports a solve, and it reports its own catalog's ids)
//
// Its series are created at 0 when the scoreboard is assembled with a lane
// (PrepareUnrankedSolves, called by scoreboard.NewHandler: ADR-0040's "exists from the
// start"); a story without an unranked lane has the family and no series. It is not a
// cross-repo contract family (platform does not read it).
var UnrankedSolvesTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "scoreboard",
		Name:      "unranked_solves_total",
		Help:      "Solves of the story's unranked lane (recorded, not ranked) since process start.",
	},
	[]string{"challenge_id"},
)

// PrepareUnrankedSolves creates the UnrankedSolvesTotal series of the lane's challenges,
// at 0 (a series that already exists keeps its value).
func PrepareUnrankedSolves(ids []string) {
	for _, id := range ids {
		UnrankedSolvesTotal.WithLabelValues(id)
	}
}

// SubmissionsTotal counts evade-challenge flag submissions, detect submissions,
// and investigate answers.
//
//	challenge_id: catalog id, or "_unknown" (never an id that is not a catalog key)
//	outcome: "solved" | "wrong_flag" | "not_evaded" | "unknown_challenge" |
//	         "not_evade" | "bad_request" | ...; the answer route's five
//	         (ADR-0056 D5): "answer_correct" | "answer_incorrect" |
//	         "answer_exhausted" | "answer_already_correct" | "answer_store_error".
//	         The spec's /metrics description (docs/openapi-scoreboard.yaml) lists
//	         the full set. The question id and the seat are never a label.
var SubmissionsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "scoreboard",
		Subsystem: "api",
		Name:      "submissions_total",
		Help:      "Flag submission attempts on evade challenges.",
	},
	[]string{"challenge_id", "outcome"},
)

// CSPViolationReports counts POST /csp-report intake (Issue #95 / P23-6
// follow-up), labelled by outcome. Reports are UNAUTHENTICATED and their
// content is attacker-forgeable (any client can POST here, not just a real
// browser reacting to a real CSP violation) — this counter and the
// accompanying log line (internal/scoreboard/view/csp_report.go) are the
// full extent of what this endpoint does with a report: it is never
// persisted to the store, so a flood of forged reports cannot touch
// scoring-integrity tables.
//
//	outcome: "accepted" | "bad_content_type" | "too_large" | "decode_error"
var CSPViolationReports = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "scoreboard",
		Subsystem: "csp",
		Name:      "violation_reports_total",
		Help:      "CSP violation reports received via POST /csp-report, labelled by outcome.",
	},
	[]string{"outcome"},
)

// HTTPRequestDuration measures handler latency per route.
//
//	route:  Go 1.22 ServeMux pattern (e.g. "POST /falco/events")
//	method: the matched route's declared method (plus HEAD on a GET route), else
//	        "other" (httpx.MethodLabel, app#491)
//	status: response status code as string
var HTTPRequestDuration = promauto.NewHistogramVec(
	prometheus.HistogramOpts{
		Namespace: "scoreboard",
		Name:      "http_request_duration_seconds",
		Help:      "HTTP request latency by route, method, and status.",
		Buckets:   prometheus.DefBuckets,
	},
	[]string{"route", "method", "status"},
)
