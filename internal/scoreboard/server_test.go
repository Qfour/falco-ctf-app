package scoreboard_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// fixtureEmailDomain is the EXPECTED_EMAIL_DOMAIN every scoreboard test
// fixture runs under (ADR-0034 D5): participant identities in these tests are
// the canonical "<user>@ctf.local" form auth-policy would have stamped.
const fixtureEmailDomain = "ctf.local"

type fixture struct {
	t   *testing.T
	cat catalog.Catalog
	st  *store.Store
	srv *scoreboard.Handler
}

func newFixture(t *testing.T, now func() time.Time) *fixture {
	t.Helper()
	return newFixtureLogged(t, now, io.Discard)
}

// newFixtureLogged is newFixture with the handler's logger writing to logSink (JSON lines).
func newFixtureLogged(t *testing.T, now func() time.Time, logSink io.Writer) *fixture {
	t.Helper()
	cat := catalog.Catalog{
		"01-read-shadow": catalog.Challenge{
			ID:            "01-read-shadow",
			Type:          "trigger",
			ExpectedRules: []string{"Read sensitive file untrusted"},
		},
		"02-evade": catalog.Challenge{
			ID:             "02-evade",
			Type:           "evade",
			ForbiddenRules: []string{"Read sensitive file untrusted"},
			ExpectedFlag:   "FALCO{ok}",
		},
		"03-exfil": catalog.Challenge{
			ID:             "03-exfil",
			Type:           "evade",
			ForbiddenRules: []string{"Read sensitive file untrusted"},
			ExpectedFlag:   "FALCO{boss}",
			RequireExfil:   true,
		},
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	logger := slog.New(slog.NewJSONHandler(logSink, nil))
	if now == nil {
		now = time.Now
	}
	// P18: /api/state and GET / are admin-gated; wire a known admin so the
	// existing full-view tests can authenticate as the operator via doAdmin.
	// P23-2: wire fixtureOrigin into the allowlist too, and doAs/do send it as
	// Origin on every request (mirroring what a real browser sends on a
	// state-changing fetch/form submit) — this fixture exercises the OTHER
	// gates (P18 self/admin, rate limits, scoring), not the origin guard
	// itself (see origin_guard_test.go for that), so it must not be
	// collaterally denied by the fail-closed default.
	srv := scoreboard.NewHandler(cat, st, logger, scoreboard.WithNow(now),
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{fixtureAdminEmail}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}))
	return &fixture{t: t, cat: cat, st: st, srv: srv}
}

// newFixtureWithHidden is newFixture plus a HIDDEN_USERS allowlist (see
// scoreboard.WithHiddenUsers) — same catalog/store/admin/origin wiring, so
// the HIDDEN_USERS tests below exercise the SAME leaderboard machinery
// (computeLeaderboard) every other Leaderboard/Me test in this file does,
// with only the hidden-set difference isolated.
func newFixtureWithHidden(t *testing.T, now func() time.Time, hidden []string) *fixture {
	t.Helper()
	cat := catalog.Catalog{
		"01-read-shadow": catalog.Challenge{
			ID:            "01-read-shadow",
			Type:          "trigger",
			ExpectedRules: []string{"Read sensitive file untrusted"},
		},
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if now == nil {
		now = time.Now
	}
	srv := scoreboard.NewHandler(cat, st, logger, scoreboard.WithNow(now),
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{fixtureAdminEmail}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}),
		scoreboard.WithHiddenUsers(hidden))
	return &fixture{t: t, cat: cat, st: st, srv: srv}
}

// fixtureAdminEmail is the operator identity the default fixture recognises as
// admin (ADMIN_EMAILS). doAdmin authenticates as this address.
const fixtureAdminEmail = "admin@ctf.local"

// fixtureOrigin is the sole entry in the default fixture's ALLOWED_ORIGINS
// (P23-2). do/doAs/doAdmin/doUser all send it as the request's Origin header
// so pre-existing tests (which predate the origin guard and exercise
// unrelated gates) keep passing without per-test changes.
const fixtureOrigin = "https://scoreboard.ctf.local"

// falcoEventBody builds a minimal valid /falco/events payload. Tests pass
// option funcs to override defaults; image repo + workspace pod are baked in
// so the H2 filter doesn't drop legitimate test events.
func falcoEventBody(rule, user string, opts ...func(map[string]any)) map[string]any {
	body := map[string]any{
		"rule": rule,
		"output_fields": map[string]any{
			"k8s.ns.name":                "ctf-" + user,
			"k8s.pod.name":               "workspace",
			"container.image.repository": "docker.io/falco-ctf/challenge",
		},
	}
	for _, o := range opts {
		o(body)
	}
	return body
}

// withRawNS overrides k8s.ns.name on an event for "ignored" path tests.
func withRawNS(ns string) func(map[string]any) {
	return func(b map[string]any) {
		b["output_fields"].(map[string]any)["k8s.ns.name"] = ns
	}
}

// withRawPod overrides k8s.pod.name on an event for "ignored" path tests.
func withRawPod(pod string) func(map[string]any) {
	return func(b map[string]any) {
		b["output_fields"].(map[string]any)["k8s.pod.name"] = pod
	}
}

// withImageRepo overrides container.image.repository.
func withImageRepo(repo string) func(map[string]any) {
	return func(b map[string]any) {
		b["output_fields"].(map[string]any)["container.image.repository"] = repo
	}
}

// withPriority sets the top-level priority field.
func withPriority(p string) func(map[string]any) {
	return func(b map[string]any) {
		b["priority"] = p
	}
}

// withTime sets the top-level time field (kept for tests covering Falco lag).
func withTime(s string) func(map[string]any) {
	return func(b map[string]any) {
		b["time"] = s
	}
}

func (f *fixture) do(method, target string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.doAs(method, target, "", body)
}

// doAs issues a request carrying X-Auth-Request-Email = email (omitted when
// blank). Used to exercise the P18 self-scope / admin read gates.
func (f *fixture) doAs(method, target, email string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, target, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if email != "" {
		r.Header.Set("X-Auth-Request-Email", email)
	}
	// P23-2: send the allowed fixture Origin so the origin guard (independently
	// covered by origin_guard_test.go) does not collaterally 403 these
	// auth/scoring-focused tests.
	r.Header.Set("Origin", fixtureOrigin)
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	return w
}

// doAdmin issues a request authenticated as the fixture operator (admin).
func (f *fixture) doAdmin(method, target string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.doAs(method, target, fixtureAdminEmail, body)
}

// doUser issues a request authenticated as participant "<user>@ctf.local"
// (self). Mirrors what oauth2-proxy injects on the participant journey host.
func (f *fixture) doUser(method, target, user string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.doAs(method, target, user+"@ctf.local", body)
}

func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode: %v body=%s", err, w.Body.String())
	}
	return m
}

func TestAdminReset(t *testing.T) {
	cat := catalog.Catalog{
		"02-evade": catalog.Challenge{ID: "02-evade", Type: "evade", ExpectedFlag: "FALCO{ok}"},
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.MarkSolved("user1", "02-evade", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := scoreboard.NewHandler(cat, st, logger,
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{"admin@ctf.local"}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}))

	post := func(email string) int {
		r := httptest.NewRequest("POST", "/api/admin/reset", nil)
		if email != "" {
			r.Header.Set("X-Auth-Request-Email", email)
		}
		// P23-2: this test targets the admin-identity gate, not the origin
		// guard (see origin_guard_test.go), so send the allowed Origin.
		r.Header.Set("Origin", fixtureOrigin)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Code
	}

	// No auth header (cluster-internal Service path: workspace/falco) → 403,
	// solve preserved.
	if code := post(""); code != http.StatusForbidden {
		t.Fatalf("no-header reset must 403, got %d", code)
	}
	if st.SolvedCount() != 1 {
		t.Fatal("denied reset must not clear solves")
	}
	// Non-admin authenticated email → 403.
	if code := post("user1@ctf.local"); code != http.StatusForbidden {
		t.Fatalf("non-admin reset must 403, got %d", code)
	}
	// Admin → 200, solves cleared.
	if code := post("admin@ctf.local"); code != http.StatusOK {
		t.Fatalf("admin reset must 200, got %d", code)
	}
	if st.SolvedCount() != 0 {
		t.Fatal("admin reset must clear solves")
	}
}

func TestAdminSetDisplayName(t *testing.T) {
	cat := catalog.Catalog{"01-x": catalog.Challenge{ID: "01-x", Type: "trigger", ExpectedRules: []string{"r"}}}
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := scoreboard.NewHandler(cat, st, logger,
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{"admin@ctf.local"}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}))

	post := func(email, user, name string) int {
		body, _ := json.Marshal(map[string]string{"name": name})
		r := httptest.NewRequest("POST", "/api/admin/users/"+user+"/display-name", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if email != "" {
			r.Header.Set("X-Auth-Request-Email", email)
		}
		// P23-2: this test targets the admin-identity gate, not the origin
		// guard (see origin_guard_test.go), so send the allowed Origin.
		r.Header.Set("Origin", fixtureOrigin)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Code
	}

	// non-admin (no header) → 403, name unchanged (default = username)
	if code := post("", "user5", "Mallory"); code != http.StatusForbidden {
		t.Fatalf("non-admin set must 403, got %d", code)
	}
	if got := st.DisplayName("user5"); got != "user5" {
		t.Fatalf("default must stay username, got %q", got)
	}
	// admin sets → 200
	if code := post("admin@ctf.local", "user5", "Alice"); code != http.StatusOK {
		t.Fatalf("admin set must 200, got %d", code)
	}
	if got := st.DisplayName("user5"); got != "Alice" {
		t.Fatalf("name not set, got %q", got)
	}
	// admin CHANGES (override, unlike participant first-set-only) → 200
	if code := post("admin@ctf.local", "user5", "Alice (renamed)"); code != http.StatusOK {
		t.Fatalf("admin override must 200, got %d", code)
	}
	if got := st.DisplayName("user5"); got != "Alice (renamed)" {
		t.Fatalf("override failed, got %q", got)
	}
}

// /api/state exposes per-challenge solver_details ranked by solve time with
// display names — the data behind the per-challenge leaderboard view.
func TestState_SolverDetailsRankedWithNames(t *testing.T) {
	f := newFixture(t, nil)
	if _, err := f.st.MarkSolved("alice", "01-read-shadow", "2026-01-01T00:00:01Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.MarkSolved("bob", "01-read-shadow", "2026-01-01T00:00:02Z"); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetDisplayName("alice", "Alice ★", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	d := decode(t, f.doAdmin("GET", "/api/state", nil))
	for _, ci := range d["challenges"].([]any) {
		c := ci.(map[string]any)
		if c["id"] != "01-read-shadow" {
			continue
		}
		det := c["solver_details"].([]any)
		if len(det) != 2 {
			t.Fatalf("want 2 solver_details, got %d", len(det))
		}
		first := det[0].(map[string]any)
		if first["user"] != "alice" || first["display_name"] != "Alice ★" {
			t.Fatalf("first (earliest) solver wrong: %v", first)
		}
		second := det[1].(map[string]any)
		if second["user"] != "bob" || second["display_name"] != "bob" {
			t.Fatalf("second solver should fall back to username: %v", second)
		}
		return
	}
	t.Fatal("01-read-shadow not found in /api/state challenges")
}

func TestHealthz(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("GET", "/healthz", nil)
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	m := decode(t, w)
	if m["ok"] != true {
		t.Errorf("ok: %v", m["ok"])
	}
}

func TestFalcoEvents_IgnoresNonCTFNamespace(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice", withRawNS("kube-system")))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if decode(t, w)["ignored"] != true {
		t.Fatalf("kube-system events must be ignored: %s", w.Body)
	}
}

func TestFalcoEvents_IgnoresNonWorkspacePod(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice", withRawPod("sidecar")))
	if decode(t, w)["ignored"] != true {
		t.Fatalf("non-workspace pod must be ignored: %s", w.Body)
	}
}

// App-H2: events from a pod whose image is not falco-ctf/challenge must be
// rejected even if namespace/pod match the workspace pattern.
func TestFalcoEvents_IgnoresNonChallengeContainer(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/falco/events", falcoEventBody(
		"Read sensitive file untrusted", "alice",
		withImageRepo("docker.io/library/alpine"),
	))
	if decode(t, w)["ignored"] != true {
		t.Fatalf("non-challenge container events must be ignored: %s", w.Body)
	}
}

// capstone10 / capstone10ProofRule name mission 10 and its read-leg proof
// rule (ADR-0032 S1/S2). The rule name is written out here, not read from
// the catalog, because it is what platform's customRule emits on the
// webhook: the tests below POST it as Falco would, against the catalog's
// 10, so the two sides must spell it the same (contract table, "Falco
// custom rule override" row — renamed only in a both-repos change).
const (
	capstone10          = "10-final-exfil"
	capstone10ProofRule = "Nimbus Vault Master Key Read"
)

// newCapstone10Fixture is newFixture with the PRODUCTION 10-final-exfil
// (loaded from challenges/, so its expectedRules / requireExpectedRuleFire /
// forbiddenRules are the ones that ship) as the whole catalog — 10 is then
// the participant's current mission, as it is in the real run once 01-09
// are solved, so a Notice forbidden fire WOULD taint it. Same store / admin
// / origin wiring as newFixture.
func newCapstone10Fixture(t *testing.T, now func() time.Time) (*fixture, catalog.Challenge) {
	t.Helper()
	all, err := catalog.Load("../../challenges")
	if err != nil {
		t.Fatalf("load real challenges: %v", err)
	}
	cat, err := all.Restrict([]string{capstone10})
	if err != nil {
		t.Fatalf("restrict to %s: %v", capstone10, err)
	}
	ch := cat[capstone10]
	if ch.Type != "evade" || !ch.RequireExpectedRuleFire || len(ch.ForbiddenRules) == 0 {
		t.Fatalf("%s is no longer an evade mission gated on a proof fire with forbidden rules (ADR-0032 D9 (a)): "+
			"type=%q requireExpectedRuleFire=%v forbiddenRules=%v", capstone10, ch.Type, ch.RequireExpectedRuleFire, ch.ForbiddenRules)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := scoreboard.NewHandler(cat, st, logger, scoreboard.WithNow(now),
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{fixtureAdminEmail}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}))
	return &fixture{t: t, cat: cat, st: st, srv: srv}, ch
}

// missionDetail reads GET /api/users/{user}/journey?mission={cid} as the
// participant and returns its `detail` (the MissionDetail the portal's
// Story pane renders, which carries expectedRuleFired).
func (f *fixture) missionDetail(user, cid string) map[string]any {
	f.t.Helper()
	w := f.doUser("GET", "/api/users/"+user+"/journey?mission="+cid, user, nil)
	if w.Code != http.StatusOK {
		f.t.Fatalf("journey status: %d body=%s", w.Code, w.Body)
	}
	det, ok := decode(f.t, w)["detail"].(map[string]any)
	if !ok {
		f.t.Fatalf("journey response has no detail object: %s", w.Body)
	}
	return det
}

// App-H2: events explicitly tagged below the Notice priority threshold are
// dropped to match the Falco rule contract.
//
// ADR-0032 D12 (with D9 (h)): this drop is the app-side one of the two
// layers that keep platform's observation rules (INFO, tag
// ctf_observation — never scored, never shown) out of the participant's
// view; the other is falcosidekick's minimumpriority. So `ignored: true` in
// the response is not enough: a below-Notice event must leave nothing the
// Me pane shows (GET …/me `recent_rule_fires` and `events`), must not count
// as 10's proof (`expectedRuleFired`, store HasExpectedRuleFire) and must
// not taint the current mission. The fixture makes the real 10 current and
// fires its proof rule and one of its forbidden rules — the two names
// whose Notice fire WOULD change that state (see the next test). Every
// check is t.Errorf so one run shows each layer that leaks.
func TestFalcoEvents_IgnoresBelowMinimumPriority(t *testing.T) {
	now := time.Date(2026, 10, 10, 10, 0, 0, 0, time.UTC)
	f, ch := newCapstone10Fixture(t, func() time.Time { return now })
	for _, p := range []string{"Debug", "Informational"} {
		for _, rule := range []string{capstone10ProofRule, ch.ForbiddenRules[0]} {
			w := f.do("POST", "/falco/events", falcoEventBody(rule, "alice", withPriority(p)))
			if w.Code != http.StatusOK || decode(t, w)["ignored"] != true {
				t.Errorf("%s-priority %q must be ignored: %d %s", p, rule, w.Code, w.Body)
			}
		}
	}

	me := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	if fires, _ := me["recent_rule_fires"].([]any); len(fires) != 0 {
		t.Errorf("below-Notice fires must not reach the Me pane's recent_rule_fires (ADR-0032 D12), got %v", fires)
	}
	if me["events"] != float64(0) {
		t.Errorf("below-Notice fires must not count in the Me pane's events, got %v", me["events"])
	}
	if f.st.HasExpectedRuleFire("alice", capstone10) {
		t.Errorf("a below-Notice %q must not be recorded as %s's proof", capstone10ProofRule, capstone10)
	}
	if det := f.missionDetail("alice", capstone10); det["expectedRuleFired"] != false {
		t.Errorf("%s expectedRuleFired must stay false after below-Notice fires, got %v", capstone10, det["expectedRuleFired"])
	}
	if got := f.st.DirtyRules("alice", capstone10); len(got) != 0 {
		t.Errorf("a below-Notice forbidden fire must not taint %s, got %v", capstone10, got)
	}
}

// TestFalcoEvents_Capstone10ProofFire_ShownOnMePaneAndCountsAsProof is the
// other half of ADR-0032 D9 (h) / D12: 10's read-leg proof rule is a Notice
// rule and, unlike D12's observation rules, is meant to be seen — 10's text
// says (as 05's does) that the proof rule firing is part of CLEARED. A
// Notice fire of capstone10ProofRule from ns ctf-<user>, pod workspace, on
// the challenge image must (1) appear in GET …/me `recent_rule_fires` (the
// Me pane's "Falco rules you triggered" list) and count in `events`, (2)
// flip 10's `expectedRuleFired` on the journey detail (store
// HasExpectedRuleFire), and (3) not taint 10. Since the catalog side comes
// from challenges/, a rename of the rule on one side only fails (2).
func TestFalcoEvents_Capstone10ProofFire_ShownOnMePaneAndCountsAsProof(t *testing.T) {
	now := time.Date(2026, 10, 10, 10, 0, 0, 0, time.UTC)
	f, _ := newCapstone10Fixture(t, func() time.Time { return now })

	det := f.missionDetail("alice", capstone10)
	if det["requireExpectedRuleFire"] != true || det["expectedRuleFired"] != false {
		t.Fatalf("precondition: %s must require a proof and have none yet, got requireExpectedRuleFire=%v expectedRuleFired=%v",
			capstone10, det["requireExpectedRuleFire"], det["expectedRuleFired"])
	}

	w := f.do("POST", "/falco/events", falcoEventBody(capstone10ProofRule, "alice", withPriority("Notice")))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d body=%s", w.Code, w.Body)
	}
	if got := decode(t, w); got["accepted"] != true || got["user"] != "alice" {
		t.Fatalf("a Notice proof fire from ctf-alice/workspace must be accepted for alice, got %s", w.Body)
	}

	me := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	fires, _ := me["recent_rule_fires"].([]any)
	if len(fires) != 1 || fires[0].(map[string]any)["rule"] != capstone10ProofRule {
		t.Errorf("the proof fire must be listed in the Me pane's recent_rule_fires (ADR-0032 D9 (h)), got %v", fires)
	}
	if me["events"] != float64(1) {
		t.Errorf("the proof fire must count in the Me pane's events, got %v", me["events"])
	}
	if det := f.missionDetail("alice", capstone10); det["expectedRuleFired"] != true {
		t.Errorf("%s expectedRuleFired must be true after a Notice %q fire — if the catalog's rule name and the "+
			"name platform emits differ, the proof never lands and 10 softlocks; got %v", capstone10, capstone10ProofRule, det["expectedRuleFired"])
	}
	if !f.st.HasExpectedRuleFire("alice", capstone10) {
		t.Errorf("the store must hold %s's proof after the fire", capstone10)
	}
	if got := f.st.DirtyRules("alice", capstone10); len(got) != 0 {
		t.Errorf("the proof rule is not one of %s's forbidden rules and must not taint it, got %v", capstone10, got)
	}
}

func TestFalcoEvents_TriggerSolves(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/falco/events", falcoEventBody(
		"Read sensitive file untrusted", "alice",
		withTime("2026-05-11T10:00:00Z"),
	))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	state := decode(t, f.doAdmin("GET", "/api/state", nil))
	stats := state["stats"].(map[string]any)
	if stats["solves"].(float64) != 1 {
		t.Fatalf("expected 1 solve, got %v", stats["solves"])
	}
	lb := state["leaderboard"].([]any)
	if lb[0].(map[string]any)["user"].(string) != "alice" {
		t.Fatalf("leaderboard top: %v", lb[0])
	}
}

func TestFalcoEvents_NonMatchingRuleDoesNotSolve(t *testing.T) {
	f := newFixture(t, nil)
	f.do("POST", "/falco/events", falcoEventBody("Unrelated rule", "alice"))
	if got := decode(t, f.doAdmin("GET", "/api/state", nil))["stats"].(map[string]any)["solves"]; got.(float64) != 0 {
		t.Fatalf("expected 0 solves, got %v", got)
	}
}

func TestSubmit_UnknownChallenge_404(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/api/challenges/does-not-exist/submit", map[string]any{"user": "u", "flag": "x"})
	if w.Code != 404 {
		t.Fatalf("status: %d", w.Code)
	}
}

func TestSubmit_TriggerChallenge_400(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/api/challenges/01-read-shadow/submit", map[string]any{"user": "u", "flag": "x"})
	if w.Code != 400 {
		t.Fatalf("status: %d", w.Code)
	}
}

func TestSubmit_WrongFlag(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "WRONG"})
	m := decode(t, w)
	if m["correct"] != false {
		t.Fatalf("expected correct=false, got %v", m)
	}
}

func TestSubmit_CorrectFlag_NoForbiddenFires_Solves(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })
	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m := decode(t, w)
	if m["correct"] != true || m["evaded"] != true || m["solved"] != true {
		t.Fatalf("expected solved evade: %v", m)
	}
}

func TestSubmit_RequireExfil_WithoutExfil_NotSolved(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })
	// Correct flag, clean window, but the user never exfiltrated to the collector.
	w := f.do("POST", "/api/challenges/03-exfil/submit", map[string]any{"user": "alice", "flag": "FALCO{boss}"})
	m := decode(t, w)
	if m["correct"] != true || m["evaded"] != true {
		t.Fatalf("flag correct + window clean expected: %v", m)
	}
	if m["exfiltrated"] != false || m["solved"] == true {
		t.Fatalf("expected exfiltrated=false and not solved: %v", m)
	}
}

func TestSubmit_RequireExfil_AfterExfil_Solves(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })
	// Deliver to the internal collector sink first, then submit.
	we := f.do("POST", "/internal/exfil/03-exfil", map[string]any{"user": "alice", "flag": "FALCO{boss}"})
	if me := decode(t, we); me["received"] != true {
		t.Fatalf("expected exfil received: %v", me)
	}
	w := f.do("POST", "/api/challenges/03-exfil/submit", map[string]any{"user": "alice", "flag": "FALCO{boss}"})
	m := decode(t, w)
	if m["correct"] != true || m["evaded"] != true || m["solved"] != true {
		t.Fatalf("expected solved after exfil: %v", m)
	}
}

func TestExfil_WrongFlagRecorded_SubmitStillBlocked(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })
	// Exfiltrate a value that does not match the real flag.
	f.do("POST", "/internal/exfil/03-exfil", map[string]any{"user": "alice", "flag": "FALCO{wrong}"})
	w := f.do("POST", "/api/challenges/03-exfil/submit", map[string]any{"user": "alice", "flag": "FALCO{boss}"})
	m := decode(t, w)
	if m["exfiltrated"] != false || m["solved"] == true {
		t.Fatalf("mismatched exfil must not satisfy the gate: %v", m)
	}
}

func TestExfil_NotRequired_Rejected(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("POST", "/internal/exfil/02-evade", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("exfil on a non-exfil challenge should be 400, got %d", w.Code)
	}
}

// dirtyEvade02 taints 02-evade for `user` through the REAL ingest path, using
// exactly two fires of the rule 02-evade forbids (ADR-0003 attempt scope):
//
//  1. The first fire is 01-read-shadow's REQUIRED expectedRule — it solves
//     01-read-shadow and advances `user`'s current mission to 02-evade. This
//     fire must NOT taint 02-evade (it was not yet current when it fired) —
//     that exemption is the whole point of attempt scope (ADR-0003 §A1); PR
//     #124 shipped without it and permanently blocked this exact mission for
//     every regular participant.
//  2. The second, identical fire happens AFTER 02-evade has become current,
//     so THIS one taints it.
//
// Every test below that needs 02-evade dirty via the real write path (rather
// than one single "just fire it" call, which is no longer sufficient under
// attempt scope) uses this helper so the two-fire requirement is documented
// once instead of re-derived at each call site.
func (f *fixture) dirtyEvade02(user string) {
	f.t.Helper()
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", user))
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", user))
}

// TestSubmit_CorrectFlag_WithRecentForbiddenFire_NotSolved proves the dirty
// gate blocks a correct-flag submit once 02-evade has actually been tainted
// WHILE it was the participant's current mission (see dirtyEvade02's doc for
// why a single fire — the one that solves 01-read-shadow — is not enough
// under ADR-0003 attempt scope).
func TestSubmit_CorrectFlag_WithRecentForbiddenFire_NotSolved(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })

	f.dirtyEvade02("alice")

	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m := decode(t, w)
	if m["correct"] != true {
		t.Fatalf("flag should be considered correct: %v", m)
	}
	if m["evaded"] != false {
		t.Fatalf("expected evaded=false (forbidden rule fired while 02-evade was current): %v", m)
	}
}

// TestSubmit_RequiredTriggerFire_DoesNotDirtyFollowingEvade is ADR-0003's
// core HTTP-level regression pin (the BLOCKING-1 finding that sent PR #124
// back): the SINGLE fire that legitimately solves 01-read-shadow must NOT
// taint its evade twin 02-evade, even though 02-evade forbids the exact same
// rule name. Before attempt scope, this fire alone permanently blocked
// 02-evade for every regular participant who played the game straight.
func TestSubmit_RequiredTriggerFire_DoesNotDirtyFollowingEvade(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })

	// The ONE fire needed to clear 01-read-shadow.
	w := f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	if w.Code != http.StatusOK {
		t.Fatalf("falco event: status %d", w.Code)
	}

	sw := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m := decode(t, sw)
	if m["evaded"] != true || m["solved"] != true {
		t.Fatalf("ADR-0003 regression: 01-read-shadow's required fire must not taint its evade twin, got %v", m)
	}
}

// TestSubmit_CorrectFlag_AfterWaiting_StaysDirty_NotSolved is the App-H2
// exploit-#1 regression (this test USED TO be named
// TestSubmit_CorrectFlag_AfterWindow_Solves and asserted the opposite — that
// waiting past the 10s window cleared the forbidden fire and let the
// participant solve. That was exploit #1: fire the forbidden rule once, wait
// out the window, submit — solved every time, no clean re-run required. The
// dirty flag is now permanent: even advancing the clock a full day past the
// old window must not clear it. Only the explicit reset endpoint
// (POST /api/users/{user}/challenges/{cid}/reset-dirty) may.
//
// ADR-0003 update to this test's SETUP (name and assertions unchanged — see
// Verification (b), which requires this exact test name to keep passing): a
// single fire of the shared rule is no longer sufficient to dirty 02-evade
// under attempt scope (see dirtyEvade02's doc) — it now takes the documented
// two-fire sequence (solve 01-read-shadow, THEN fire again while 02-evade is
// current) to reach the dirty state this test's clock-independence assertion
// is actually about.
func TestSubmit_CorrectFlag_AfterWaiting_StaysDirty_NotSolved(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.dirtyEvade02("alice")

	clock = clock.Add(30 * time.Second) // well past the old 10s window
	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m := decode(t, w)
	if m["solved"] == true {
		t.Fatalf("App-H2 regression: waiting past the old window must not clear the dirty taint: %v", m)
	}
	if m["evaded"] != false {
		t.Fatalf("expected evaded=false (still dirty): %v", m)
	}

	clock = clock.Add(24 * time.Hour) // even a full day later must not clear it
	w = f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m = decode(t, w)
	if m["solved"] == true {
		t.Fatalf("App-H2 regression: time must never clear the dirty taint: %v", m)
	}
}

// TestResetDirty_A2_2_ClearsExfilReceipt_StaleReceiptCannotSolve is the
// HTTP-level end-to-end proof of ADR-0003 A2-2 (CEO enforce decision,
// 2026-08-18): dirtying 03-exfil (which is RequireExfil), delivering the
// collector receipt, then calling reset-dirty must NOT leave the pair
// solvable off the STALE receipt — a manual submit right after the reset
// must still report not-solved/not-exfiltrated, and only a FRESH exfil
// delivery clears the gate. Before A2-2, ResetDirty cleared only the taint
// and left the exfil row in place, so this exact sequence ("fire → reset →
// solve off the stale receipt") reopened the App-H2 exploit through a
// different door — and the Sweeper (scoring.Grader.Sweep, run every 5s in
// production) would have auto-solved it with zero further participant
// action, which this test's final manual-submit check also rules out.
func TestResetDirty_A2_2_ClearsExfilReceipt_StaleReceiptCannotSolve(t *testing.T) {
	f := newFixture(t, nil)

	// Advance alice to 03-exfil being current: 01-read-shadow's required
	// fire, then a clean submit of 02-evade.
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	if w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"}); decode(t, w)["solved"] != true {
		t.Fatalf("02-evade must solve cleanly to advance current, body=%s", w.Body)
	}

	// 03-exfil is now current: fire the shared rule again to taint it, then
	// deliver the (soon-to-be-stale) exfil receipt.
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	if w := f.do("POST", "/internal/exfil/03-exfil", map[string]any{"user": "alice", "flag": "FALCO{boss}"}); decode(t, w)["received"] != true {
		t.Fatalf("exfil receipt not recorded, body=%s", w.Body)
	}

	if w := f.doUser("POST", "/api/users/alice/challenges/03-exfil/reset-dirty", "alice", nil); w.Code != http.StatusOK {
		t.Fatalf("reset-dirty: want 200, got %d body=%s", w.Code, w.Body.String())
	}

	// A2-2: the stale receipt must NOT satisfy the gate.
	w := f.do("POST", "/api/challenges/03-exfil/submit", map[string]any{"user": "alice", "flag": "FALCO{boss}"})
	m := decode(t, w)
	if m["exfiltrated"] == true || m["solved"] == true {
		t.Fatalf("A2-2 regression: reset must not leave a stale exfil receipt able to solve, got %v", m)
	}

	// A fresh delivery after the reset finally satisfies the gate.
	if w := f.do("POST", "/internal/exfil/03-exfil", map[string]any{"user": "alice", "flag": "FALCO{boss}"}); decode(t, w)["received"] != true {
		t.Fatalf("fresh exfil receipt not recorded, body=%s", w.Body)
	}
	w = f.do("POST", "/api/challenges/03-exfil/submit", map[string]any{"user": "alice", "flag": "FALCO{boss}"})
	m = decode(t, w)
	if m["solved"] != true {
		t.Fatalf("fresh exfil after reset must solve, got %v", m)
	}
}

// TestResetDirty_ClearsTaint_ThenCleanSubmitSolves proves the ONLY documented
// way back to clean: the participant's explicit reset endpoint. After it, a
// submit with no NEW forbidden fire since the reset solves normally.
func TestResetDirty_ClearsTaint_ThenCleanSubmitSolves(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })
	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)

	f.dirtyEvade02("alice")
	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	if decode(t, w)["solved"] == true {
		t.Fatal("must still be dirty before reset")
	}

	rw := f.doUser("POST", "/api/users/alice/challenges/02-evade/reset-dirty", "alice", nil)
	if rw.Code != http.StatusOK {
		t.Fatalf("reset-dirty: want 200, got %d body=%s", rw.Code, rw.Body.String())
	}

	w = f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m := decode(t, w)
	if m["solved"] != true {
		t.Fatalf("clean submit after an explicit reset must solve, got %v", m)
	}
}

// TestResetDirty_SelfScope proves the reset endpoint is gated exactly like the
// other /api/users/{user}/* writes (selfOrAdmin, I8): a third party
// cannot clear another participant's taint, and admin may reset anyone's.
func TestResetDirty_SelfScope(t *testing.T) {
	f := newFixture(t, nil)
	f.dirtyEvade02("alice")

	if w := f.doUser("POST", "/api/users/alice/challenges/02-evade/reset-dirty", "bob", nil); w.Code != http.StatusForbidden {
		t.Fatalf("cross-user reset-dirty must be forbidden, got %d body=%s", w.Code, w.Body.String())
	}
	// Still dirty — the denied cross-user attempt must not have cleared it.
	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	if decode(t, w)["solved"] == true {
		t.Fatal("a denied cross-user reset must not clear the taint")
	}

	if w := f.doAdmin("POST", "/api/users/alice/challenges/02-evade/reset-dirty", nil); w.Code != http.StatusOK {
		t.Fatalf("admin reset-dirty must be allowed, got %d body=%s", w.Code, w.Body.String())
	}
	w = f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	if decode(t, w)["solved"] != true {
		t.Fatal("admin reset must clear the taint and let a clean submit solve")
	}
}

// App-H3 (and, since App-H2, doubly so): a forged event with ev.Time set far
// in the past must NOT escape the dirty gate. The dirty-taint timestamp is
// stamped from server time (never ev.Time) and, since App-H2, the gate does
// not even consult a time window at all — so pre-aging the event buys the
// attacker nothing either way.
func TestFalcoEvents_EvadeWindow_IgnoresAttackerTime(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })

	// First: the REQUIRED fire that solves 01-read-shadow and advances
	// current to 02-evade (ADR-0003 attempt scope — this fire must not taint
	// 02-evade itself; see dirtyEvade02's doc).
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	// Second: NOW 02-evade is current, so this fire taints it. The attacker
	// tries to bury it 1 hour in the past via the forged `time` field.
	f.do("POST", "/falco/events", falcoEventBody(
		"Read sensitive file untrusted", "alice",
		withTime(now.Add(-1*time.Hour).Format(time.RFC3339)),
	))

	w := f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	m := decode(t, w)
	if m["evaded"] != false {
		t.Fatalf("evade window must be evaluated against server time, not ev.Time: %v", m)
	}
}

func TestLeaderboard_TieBreakByEarliest(t *testing.T) {
	// Inject a controllable clock so the two solves get deterministic
	// receipt timestamps (10:00 then 10:30). The recvAt is now the tiebreak
	// signal — Falco's `time` field no longer drives leaderboard ordering.
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	clock = time.Date(2026, 5, 11, 10, 30, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	if lb[0].(map[string]any)["user"] != "alice" {
		t.Fatalf("earlier solver must win tie; got %v", lb)
	}
}

// TestLeaderboard_ScoreField_Additive proves /api/state leaderboard entries now
// carry the #40 score alongside the existing solved/earliest fields, and that
// the score reflects the per-hint-index penalty schedule (Grader.UserScore →
// ComputeScore single source). Default policy: 100/solve, HINT1=10/HINT2=30/
// HINT3=50 (CEO-confirmed schedule).
func TestLeaderboard_ScoreField_Additive(t *testing.T) {
	fixedNow := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return fixedNow })

	// alice solves one trigger challenge (100) and reveals HINT1+HINT2
	// (-(10+30)=-40) → 60.
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	at := fixedNow.UTC().Format(time.RFC3339Nano)
	if _, err := f.st.RecordHintView("alice", "01-read-shadow", 1, at); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.RecordHintView("alice", "01-read-shadow", 2, at); err != nil {
		t.Fatal(err)
	}

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	if len(lb) != 1 {
		t.Fatalf("want 1 leaderboard entry, got %d: %v", len(lb), lb)
	}
	row := lb[0].(map[string]any)
	// Additive: solved is still present and unchanged.
	if row["solved"].(float64) != 1 {
		t.Errorf("solved = %v, want 1 (existing field must remain)", row["solved"])
	}
	// Score reflects the schedule penalty: 1*100 - (HINT1=10 + HINT2=30) = 60.
	if row["score"].(float64) != 60 {
		t.Errorf("score = %v, want 60 (100 per solve - HINT1(10) - HINT2(30))", row["score"])
	}
}

// TestLeaderboard_RankByScoreThenEarliest proves the CEO decision (#40): the
// leaderboard order is Score desc with Earliest solve as the tiebreak. Two
// players solve the same single challenge; the one who revealed hints scores
// lower and therefore ranks below the hint-free solver even though bob solved
// LATER — so score, not solve count or solve time alone, drives the ranking.
func TestLeaderboard_RankByScoreThenEarliest(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	// alice solves FIRST (10:00) but leans on all 3 hints →
	// 100 - (HINT1=10 + HINT2=30 + HINT3=50) = 10.
	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	at := clock.UTC().Format(time.RFC3339Nano)
	for _, idx := range []int{1, 2, 3} {
		if _, err := f.st.RecordHintView("alice", "01-read-shadow", idx, at); err != nil {
			t.Fatal(err)
		}
	}

	// bob solves LATER (10:30) with no hints → 100. Higher score must outrank
	// alice despite the later solve time.
	clock = time.Date(2026, 5, 11, 10, 30, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	if len(lb) != 2 {
		t.Fatalf("want 2 entries, got %d: %v", len(lb), lb)
	}
	top := lb[0].(map[string]any)
	if top["user"] != "bob" {
		t.Fatalf("higher score must rank first; got order %v (bob=100 should beat alice=10)", lb)
	}
	if top["score"].(float64) != 100 || top["rank"].(float64) != 1 {
		t.Errorf("top row score/rank = %v/%v, want 100/1", top["score"], top["rank"])
	}
	second := lb[1].(map[string]any)
	if second["user"] != "alice" || second["score"].(float64) != 10 || second["rank"].(float64) != 2 {
		t.Errorf("second row = %v, want alice score=10 rank=2", second)
	}
}

// TestLeaderboard_ScoreTie_BreaksByEarliest proves that when two players have
// the EQUAL score (and the same solved count) the earlier completion time — the
// user's LAST solve (ADR-0058 D2), here their only one — wins. The full order is
// pinned by TestLeaderboard_RankOrder_Table.
func TestLeaderboard_ScoreTie_BreaksByEarliest(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	// Both solve exactly one challenge with no hints → equal score (100). alice
	// solves first (10:00), bob second (10:30): alice must rank first.
	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	clock = time.Date(2026, 5, 11, 10, 30, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	a := lb[0].(map[string]any)
	if a["user"] != "alice" || a["score"].(float64) != 100 {
		t.Fatalf("equal-score tie must break by earliest solve; got %v", lb)
	}
	if lb[1].(map[string]any)["user"] != "bob" {
		t.Fatalf("bob should be second on the tiebreak; got %v", lb)
	}
}

// TestLeaderboard_ScoreTie_BreaksByCompletionOrder_NotFirstSolve pins the
// 2026-09-03 CEO decision: for players tied on score, the tiebreak is who
// reached that score SOONEST (their most recent solve), not who started
// first. alice solves her first challenge before bob but finishes her
// second (and final, for this fixture) challenge AFTER bob finishes his —
// so bob, who completed later-in-wall-clock-order but reached the tied
// score first, must rank ahead of alice despite starting later. This is the
// exact shape of the live incident that prompted the change: a fast starter
// who finishes slow must not outrank a slower starter who finishes first.
func TestLeaderboard_ScoreTie_BreaksByCompletionOrder_NotFirstSolve(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	// alice starts first (10:00), solving the trigger challenge...
	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	// ...bob starts second (10:10), solving the same trigger challenge...
	clock = time.Date(2026, 5, 11, 10, 10, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))

	// ...bob finishes his second (evade) challenge at 10:20, reaching
	// score=200 first...
	clock = time.Date(2026, 5, 11, 10, 20, 0, 0, time.UTC)
	f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "bob", "flag": "FALCO{ok}"})

	// ...alice finishes her second (evade) challenge LAST at 10:30, also
	// reaching score=200, despite having started 10 minutes before bob.
	clock = time.Date(2026, 5, 11, 10, 30, 0, 0, time.UTC)
	f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	top := lb[0].(map[string]any)
	if top["user"] != "bob" || top["score"].(float64) != 200 {
		t.Fatalf("bob reached the tied score first and must rank first despite "+
			"starting later; got order %v", lb)
	}
	second := lb[1].(map[string]any)
	if second["user"] != "alice" {
		t.Fatalf("alice must rank second (finished the tied score later, even "+
			"though she started first); got %v", lb)
	}
}

// TestLeaderboard_RankOrder_Table (ADR-0058 V1): the rank order through GET
// /api/state, and the same ranks through each row's own GET /api/users/{u}/me.
// Order: score desc, solved desc, completion time (last solve, as an instant)
// asc; the same keys share a rank (1, 2, 2, 4) in the seat's natural order;
// zero-solve rows are rank 0, last. Points: 100 per solve, HINT1/2/3 = 10/30/50.
func TestLeaderboard_RankOrder_Table(t *testing.T) {
	const d = "2026-05-11T10:00:" // + seconds
	type solve struct{ user, cid, at string }
	type hint struct {
		user, cid string
		idx       int
	}
	for _, c := range []struct {
		name   string
		solves []solve
		hints  []hint
		idle   []string // users with an event and no solve
		// want: users in row order, their ranks, their completed_at ("-" = null)
		users, ranks, completed string
	}{
		{name: "score first: a later solver with no hint is above an earlier one with hints",
			solves: []solve{{"alice", "01-read-shadow", d + "00Z"}, {"bob", "01-read-shadow", d + "30Z"}},
			hints:  []hint{{"alice", "01-read-shadow", 1}, {"alice", "01-read-shadow", 2}, {"alice", "01-read-shadow", 3}},
			users:  "bob,alice", ranks: "1,2", completed: d + "30Z," + d + "00Z"},
		{name: "score tie: more solves is above an earlier completion (D1-2)",
			solves: []solve{{"alice", "01-read-shadow", d + "01Z"}, {"alice", "02-evade", d + "20Z"}, {"bob", "01-read-shadow", d + "10Z"}},
			hints:  []hint{{"alice", "01-read-shadow", 3}, {"alice", "02-evade", 3}}, // 200 - 100 = bob's 100
			users:  "alice,bob", ranks: "1,2", completed: d + "20Z," + d + "10Z"},
		{name: "09-03: a fast starter who finishes later is below",
			solves: []solve{{"alice", "01-read-shadow", d + "00Z"}, {"bob", "01-read-shadow", d + "10Z"}, {"bob", "02-evade", d + "20Z"}, {"alice", "02-evade", d + "30Z"}},
			users:  "bob,alice", ranks: "1,2", completed: d + "20Z," + d + "30Z"},
		{name: "fraction: …:05Z is before …:05.2Z",
			solves: []solve{{"alice", "01-read-shadow", d + "05.2Z"}, {"bob", "01-read-shadow", d + "05Z"}},
			users:  "bob,alice", ranks: "1,2", completed: d + "05Z," + d + "05.2Z"},
		{name: "fraction: .5Z is before .55Z",
			solves: []solve{{"alice", "01-read-shadow", d + "05.55Z"}, {"bob", "01-read-shadow", d + "05.5Z"}},
			users:  "bob,alice", ranks: "1,2", completed: d + "05.5Z," + d + "05.55Z"},
		{name: "same to the ns: the same rank, the next skips (1, 1, 3), natural seat order",
			solves: []solve{{"user10", "01-read-shadow", d + "05.123456789Z"}, {"user2", "01-read-shadow", d + "05.123456789Z"}, {"user1", "01-read-shadow", d + "06Z"}},
			users:  "user2,user10,user1", ranks: "1,1,3", completed: d + "05.123456789Z," + d + "05.123456789Z," + d + "06Z"},
		{name: "a shared rank in the middle (1, 2, 2, 4); the same instant in another offset ties",
			solves: []solve{{"zed", "01-read-shadow", d + "01Z"}, {"user10", "01-read-shadow", d + "05Z"}, {"user9", "01-read-shadow", "2026-05-11T19:00:05+09:00"}, {"aaron", "01-read-shadow", d + "09Z"}},
			users:  "zed,user9,user10,aaron", ranks: "1,2,2,4", completed: d + "01Z,2026-05-11T19:00:05+09:00," + d + "05Z," + d + "09Z"},
		{name: "zero solves: rank 0, after every ranked row, natural seat order",
			solves: []solve{{"zed", "01-read-shadow", d + "01Z"}},
			idle:   []string{"user10", "user2", "aaron"},
			users:  "zed,aaron,user2,user10", ranks: "1,0,0,0", completed: d + "01Z,-,-,-"},
		{name: "a solver clamped to score 0 keeps a rank, above zero-solve rows",
			solves: []solve{{"zed", "01-read-shadow", d + "01Z"}},
			hints: []hint{{"zed", "01-read-shadow", 1}, {"zed", "01-read-shadow", 2}, {"zed", "01-read-shadow", 3},
				{"zed", "02-evade", 1}, {"zed", "02-evade", 2}, {"zed", "02-evade", 3}}, // 100 - 180 → 0
			idle:  []string{"aaron"},
			users: "zed,aaron", ranks: "1,0", completed: d + "01Z,-"},
		{name: "an unparsed at is last among the same keys, completed_at null, above zero-solve rows",
			solves: []solve{{"alice", "01-read-shadow", "0000-bad"}, {"bob", "01-read-shadow", d + "05Z"}},
			idle:   []string{"aaron"},
			users:  "bob,alice,aaron", ranks: "1,2,0", completed: d + "05Z,-,-"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, func() time.Time { return time.Date(2026, 5, 11, 11, 0, 0, 0, time.UTC) })
			for _, s := range c.solves {
				if _, err := f.st.MarkSolved(s.user, s.cid, s.at); err != nil {
					t.Fatal(err)
				}
			}
			for _, h := range c.hints {
				if _, err := f.st.RecordHintView(h.user, h.cid, h.idx, d+"00Z"); err != nil {
					t.Fatal(err)
				}
			}
			for _, u := range c.idle {
				f.do("POST", "/falco/events", falcoEventBody("Unrelated benign rule", u))
			}
			lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
			var ranks, completed, meRanks []string
			for _, r := range lb {
				row := r.(map[string]any)
				ranks = append(ranks, fmt.Sprint(row["rank"]))
				at, ok := row["completed_at"].(string)
				if _, present := row["completed_at"]; !present || (!ok && row["completed_at"] != nil) {
					t.Fatalf("completed_at must be present, a string or null: %v", row)
				} else if !ok {
					at = "-"
				}
				completed = append(completed, at)
				me := decode(t, f.doUser("GET", "/api/users/"+row["user"].(string)+"/me", row["user"].(string), nil))
				meRanks = append(meRanks, fmt.Sprint(me["rank"]))
			}
			for _, g := range [][3]string{
				{"users", col(lb, "user"), c.users},
				{"ranks", strings.Join(ranks, ","), c.ranks},
				{"Me ranks", strings.Join(meRanks, ","), c.ranks},
				{"completed_at", strings.Join(completed, ","), c.completed},
			} {
				if g[1] != g[2] {
					t.Errorf("%s = %s, want %s", g[0], g[1], g[2])
				}
			}
		})
	}
}

// TestState_SameInstant_Deterministic (ADR-0058, PR B review LOW): where two solve
// times compare equal, the order and the chosen text do not follow the map's
// iteration order. user10 and user2 solve 01 at the same instant; alice has two
// unparsed times (equal in Compare), so her earliest is the larger text.
func TestState_SameInstant_Deterministic(t *testing.T) {
	f := newFixture(t, func() time.Time { return time.Date(2026, 5, 11, 11, 0, 0, 0, time.UTC) })
	for _, s := range [][3]string{
		{"user10", "01-read-shadow", "2026-05-11T10:00:05Z"},
		{"user2", "01-read-shadow", "2026-05-11T10:00:05Z"},
		{"user2", "02-evade", "2026-05-11T10:00:05Z"},
		{"alice", "01-read-shadow", "bad-a"},
		{"alice", "02-evade", "bad-b"},
	} {
		if _, err := f.st.MarkSolved(s[0], s[1], s[2]); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 {
		state := decode(t, f.doAdmin("GET", "/api/state", nil))
		me := decode(t, f.doUser("GET", "/api/users/user2/me", "user2", nil))
		for _, g := range [][3]string{
			{"solver_details", col(stateChallenge(state, "01-read-shadow")["solver_details"], "user"), "user2,user10,alice"},
			{"recent_solves", col(state["recent_solves"], "user") + " " + col(state["recent_solves"], "challenge"),
				"alice,alice,user2,user2,user10 01-read-shadow,02-evade,01-read-shadow,02-evade,01-read-shadow"},
			{"earliest", col(state["leaderboard"], "earliest"), "2026-05-11T10:00:05Z,bad-b,2026-05-11T10:00:05Z"},
			{"Me solved", col(me["solved"], "challenge"), "01-read-shadow,02-evade"},
		} {
			if g[1] != g[2] {
				t.Fatalf("%s = %s, want %s", g[0], g[1], g[2])
			}
		}
	}
}

// stateChallenge is the /api/state challenges[] row for cid (nil if absent).
func stateChallenge(state map[string]any, cid string) map[string]any {
	for _, c := range state["challenges"].([]any) {
		if row := c.(map[string]any); row["id"] == cid {
			return row
		}
	}
	return nil
}

// col joins the string field key of each row of a JSON list, in order.
func col(rows any, key string) string {
	var out []string
	for _, r := range rows.([]any) {
		out = append(out, r.(map[string]any)[key].(string))
	}
	return strings.Join(out, ",")
}

// TestSolveOrder_SubSecondFraction (ADR-0058 D3, V1): inside one second the `at` text
// sorts against time ("…:05.2Z" < "…:05Z", "…:05.55Z" < "…:05.5Z"). bob is first in
// time but second in text and seat order: every order point must put bob first
// (leaderboard tiebreak, per-challenge solvers; recent_solves is newest first).
func TestSolveOrder_SubSecondFraction(t *testing.T) {
	for _, c := range []struct {
		bobNs, aliceNs int
		bobAt, aliceAt string
	}{
		{0, 200_000_000, "2026-05-11T10:00:05Z", "2026-05-11T10:00:05.2Z"},
		{500_000_000, 550_000_000, "2026-05-11T10:00:05.5Z", "2026-05-11T10:00:05.55Z"},
	} {
		t.Run(c.aliceAt, func(t *testing.T) {
			var clock time.Time
			f := newFixture(t, func() time.Time { return clock })
			clock = time.Date(2026, 5, 11, 10, 0, 5, c.bobNs, time.UTC)
			f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))
			clock = time.Date(2026, 5, 11, 10, 0, 5, c.aliceNs, time.UTC)
			f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
			state := decode(t, f.doAdmin("GET", "/api/state", nil))
			ch := stateChallenge(state, "01-read-shadow")
			for _, g := range [][3]string{
				{"leaderboard users", col(state["leaderboard"], "user"), "bob,alice"},
				{"leaderboard earliest", col(state["leaderboard"], "earliest"), c.bobAt + "," + c.aliceAt},
				{"solver_details", col(ch["solver_details"], "user"), "bob,alice"},
				{"first_solver", ch["first_solver"].(string), "bob"},
				{"recent_solves", col(state["recent_solves"], "user"), "alice,bob"},
			} {
				if g[1] != g[2] {
					t.Errorf("%s = %s, want %s", g[0], g[1], g[2])
				}
			}
		})
	}
}

// TestLeaderboard_LastSolve_SubSecondFraction (ADR-0058 D3): the user's last solve is
// chosen as an instant, not as text. alice solves at …:05Z then …:05.2Z (as text
// "…:05.2Z" < "…:05Z", so a text compare takes …:05Z as her last); bob ties on score
// and finishes at …:05.1Z, between her two. By time alice's last is …:05.2Z, so bob
// ranks first and alice's earliest is the stored text "…:05.2Z".
func TestLeaderboard_LastSolve_SubSecondFraction(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })
	at := func(sec, ns int) time.Time { return time.Date(2026, 5, 11, 10, 0, sec, ns, time.UTC) }
	submit := func(user string) {
		f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": user, "flag": "FALCO{ok}"})
	}
	clock = at(5, 0)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	clock = at(5, 200_000_000)
	submit("alice")
	clock = at(4, 0)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))
	clock = at(5, 100_000_000)
	submit("bob")
	state := decode(t, f.doAdmin("GET", "/api/state", nil))
	for _, g := range [][3]string{
		{"leaderboard users", col(state["leaderboard"], "user"), "bob,alice"},
		{"leaderboard earliest", col(state["leaderboard"], "earliest"), "2026-05-11T10:00:05.1Z,2026-05-11T10:00:05.2Z"},
	} {
		if g[1] != g[2] {
			t.Errorf("%s = %s, want %s", g[0], g[1], g[2])
		}
	}
}

// TestUserMe_SolvedOrder_SubSecondFraction (ADR-0058 D3): Me's solved list is in
// time order — 01 at …:05, 02 at …:05.2 (text order would list 02 first).
func TestUserMe_SolvedOrder_SubSecondFraction(t *testing.T) {
	clock := time.Date(2026, 5, 11, 10, 0, 5, 0, time.UTC)
	f := newFixture(t, func() time.Time { return clock })
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	clock = clock.Add(200 * time.Millisecond)
	f.do("POST", "/api/challenges/02-evade/submit", map[string]any{"user": "alice", "flag": "FALCO{ok}"})
	solved := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))["solved"]
	if got := col(solved, "challenge") + " " + col(solved, "at"); got != "01-read-shadow,02-evade 2026-05-11T10:00:05Z,2026-05-11T10:00:05.2Z" {
		t.Fatalf("Me solved must be in time order with the stored texts; got %s", got)
	}
}

// TestLeaderboard_UnparsedSolveTime_SortsLast (ADR-0058 D3): an unparsed `at` counts,
// sorts after every parsed time and keeps its text. "0000-bad" < RFC3339 as text and
// alice < bob in seat order: a text compare or "unparsed == parsed" puts alice first.
func TestLeaderboard_UnparsedSolveTime_SortsLast(t *testing.T) {
	f := newFixture(t, func() time.Time { return time.Date(2026, 5, 11, 10, 0, 5, 0, time.UTC) })
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))
	if _, err := f.st.MarkSolved("alice", "01-read-shadow", "0000-bad"); err != nil {
		t.Fatal(err)
	}
	state := decode(t, f.doAdmin("GET", "/api/state", nil))
	for _, g := range [][3]string{
		{"leaderboard users", col(state["leaderboard"], "user"), "bob,alice"},
		{"leaderboard earliest", col(state["leaderboard"], "earliest"), "2026-05-11T10:00:05Z,0000-bad"},
		{"solver_details at", col(stateChallenge(state, "01-read-shadow")["solver_details"], "at"), "2026-05-11T10:00:05Z,0000-bad"},
	} {
		if g[1] != g[2] {
			t.Errorf("%s = %s, want %s", g[0], g[1], g[2])
		}
	}
}

// Pins the bug fix: solve `at` must reflect when scoreboard received the
// event, not Falco's event time. Falco/falcosidekick can buffer or batch,
// delivering events with stale timestamps — that should not retro-date
// the dashboard's "RECENT ACTIVITY" display.
func TestFalcoEvents_SolveTimestampUsesReceiptTime(t *testing.T) {
	fixedNow := time.Date(2026, 5, 11, 11, 38, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return fixedNow })

	f.do("POST", "/falco/events", falcoEventBody(
		"Read sensitive file untrusted", "alice",
		withTime("2026-05-11T10:00:00Z"), // 1.5h before "now" — simulates Falco lag
	))

	solved := decode(t, f.doAdmin("GET", "/api/state", nil))["solved"].([]any)
	if len(solved) != 1 {
		t.Fatalf("expected 1 solve, got %d", len(solved))
	}
	at := solved[0].(map[string]any)["at"].(string)
	if !strings.HasPrefix(at, "2026-05-11T11:38") {
		t.Errorf("solve `at` should be receipt time (11:38…), got %q "+
			"(this likely means Falco's event time is leaking through)", at)
	}
}

// ---------------- /me page + /api/users/{user}/me ----------------

func TestUserMe_MissingUser_Rejected(t *testing.T) {
	f := newFixture(t, nil)
	// Empty user segment must not yield a usable /me response. Stdlib mux
	// may 301-redirect "//me" to "/me" before our handler sees it, which
	// also satisfies the "no usable response for an empty user" intent.
	w := f.do("GET", "/api/users//me", nil)
	switch w.Code {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMovedPermanently:
		// expected
	default:
		t.Fatalf("expected 301/400/404 for empty user, got %d", w.Code)
	}
}

func TestUserMe_NoActivity_ReturnsEmptyShape(t *testing.T) {
	f := newFixture(t, nil)
	w := f.doUser("GET", "/api/users/alice/me", "alice", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d", w.Code)
	}
	m := decode(t, w)
	if m["user"] != "alice" {
		t.Errorf("user echo: %v", m["user"])
	}
	if m["solved_count"].(float64) != 0 {
		t.Errorf("solved_count: %v", m["solved_count"])
	}
	if m["total_challenges"].(float64) != 3 {
		t.Errorf("total_challenges: %v", m["total_challenges"])
	}
	// next_unsolved should be the first catalog id ("01-read-shadow" or
	// "02-evade" — Catalog.IDs sorts lexicographically).
	if m["next_unsolved"] == nil {
		t.Errorf("expected a next_unsolved id, got nil")
	}
	fires, _ := m["recent_rule_fires"].([]any)
	if len(fires) != 0 {
		t.Errorf("expected no rule fires, got %d", len(fires))
	}
}

func TestUserMe_AfterSolve_SurfacesProgress(t *testing.T) {
	f := newFixture(t, nil)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	w := f.doUser("GET", "/api/users/alice/me", "alice", nil)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	m := decode(t, w)
	if m["solved_count"].(float64) != 1 {
		t.Fatalf("expected 1 solve, got %v", m["solved_count"])
	}
	solved := m["solved"].([]any)
	first := solved[0].(map[string]any)
	if first["challenge"] != "01-read-shadow" {
		t.Errorf("solved.challenge: %v", first["challenge"])
	}
	if m["next_unsolved"] != "02-evade" {
		t.Errorf("next_unsolved should advance to 02-evade, got %v", m["next_unsolved"])
	}
}

func TestUserMe_RecentRuleFires(t *testing.T) {
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, func() time.Time { return now })

	// Fire a rule but not a trigger rule — just records to the user's window.
	f.do("POST", "/falco/events", falcoEventBody("Generic file access", "alice"))

	m := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	fires := m["recent_rule_fires"].([]any)
	if len(fires) != 1 {
		t.Fatalf("expected 1 rule fire, got %d (%v)", len(fires), fires)
	}
	if fires[0].(map[string]any)["rule"] != "Generic file access" {
		t.Errorf("rule name: %v", fires[0])
	}
}

// TestUserMe_NoActivity_RankIsZero proves a 0-solve participant's own /me
// response reports rank 0 (the UI renders this as "-", same convention
// /api/state already uses for an unranked participant — see
// computeLeaderboard's "Rank only participants who have solved something"
// comment in api.go).
func TestUserMe_NoActivity_RankIsZero(t *testing.T) {
	f := newFixture(t, nil)
	m := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	if m["rank"].(float64) != 0 {
		t.Errorf("expected rank 0 for a 0-solve participant, got %v", m["rank"])
	}
	if m["score"].(float64) != 0 {
		t.Errorf("expected score 0 for a 0-solve participant, got %v", m["score"])
	}
}

// TestUserMe_AfterSolve_SurfacesOwnRank proves /me now surfaces the caller's
// OWN rank (P23-ME-1, CEO decision 案① 完全プライベート), sourced from the same
// computeLeaderboard the admin dashboard uses — extracted for DRY (#40/#39
// continuity), no ranking semantics changed.
func TestUserMe_AfterSolve_SurfacesOwnRank(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	// alice solves first (10:00) → rank 1 while sole participant.
	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	m := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	if m["rank"].(float64) != 1 {
		t.Fatalf("expected alice rank 1 as sole solver, got %v", m["rank"])
	}
	if m["score"].(float64) != 100 {
		t.Fatalf("expected alice score 100 (no hints used), got %v", m["score"])
	}

	// bob solves later (10:30) with no hints → ties alice's score (100) but
	// loses the earliest-solve tiebreak, so alice keeps rank 1 and bob is 2.
	clock = time.Date(2026, 5, 11, 10, 30, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))

	mAlice := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	if mAlice["rank"].(float64) != 1 {
		t.Errorf("alice should keep rank 1 (earliest tiebreak), got %v", mAlice["rank"])
	}
	mBob := decode(t, f.doUser("GET", "/api/users/bob/me", "bob", nil))
	if mBob["rank"].(float64) != 2 {
		t.Errorf("bob should be rank 2, got %v", mBob["rank"])
	}
}

// TestUserMe_NoOtherParticipantDataLeaks is the P23-ME-1 security invariant
// proof (CEO decision 案① 完全プライベート): a participant's own /me response
// must NEVER contain any OTHER participant's identifiers, display name, or
// leaderboard-shaped data — computeLeaderboard is shared with buildState
// (admin /api/state) and computes the FULL field, so a future edit that
// forgot to narrow the result to the caller's own row would leak the whole
// leaderboard here. This guards specifically against that regression: it
// seeds TWO other participants (bob, carol) with distinct solves/display
// names/scores, then asserts alice's own /me response contains no trace of
// either "bob"/"carol" (as a bare user id) or a "leaderboard"-shaped key.
func TestUserMe_NoOtherParticipantDataLeaks(t *testing.T) {
	var clock time.Time
	f := newFixture(t, func() time.Time { return clock })

	clock = time.Date(2026, 5, 11, 9, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	clock = time.Date(2026, 5, 11, 9, 30, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "bob"))
	clock = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "carol"))
	if w := f.doAdmin("POST", "/api/admin/users/bob/display-name", map[string]string{"name": "bob-the-hacker"}); w.Code != http.StatusOK {
		t.Fatalf("admin display-name set for bob failed: %d body=%s", w.Code, w.Body)
	}

	w := f.doUser("GET", "/api/users/alice/me", "alice", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d body=%s", w.Code, w.Body)
	}
	body := w.Body.String()

	m := decode(t, w)
	if m["rank"].(float64) != 1 {
		t.Fatalf("alice should be rank 1 (earliest solve), got %v", m["rank"])
	}

	// No leaderboard-shaped key at all — /me must not carry the admin
	// dashboard's field-wide payload shape under any key name.
	for _, marker := range []string{`"leaderboard"`, `"solver_details"`, `"recent_solves"`, `"events_per_user"`} {
		if strings.Contains(body, marker) {
			t.Errorf("participant /me response must not embed admin-shaped state, found %q in body=%s", marker, body)
		}
	}
	// No other participant's identifier/display name anywhere in the body.
	for _, other := range []string{"bob", "carol", "bob-the-hacker"} {
		if strings.Contains(body, other) {
			t.Errorf("participant /me response must not mention other participant %q, body=%s", other, body)
		}
	}
}

// ---------------- HIDDEN_USERS (venue-demo account exclusion) ----------------

// TestLeaderboard_HiddenUsers_ExcludedAndRankCloses proves HIDDEN_USERS (a
// venue-demo account, e.g. "test1", that an operator drives live during the
// event) is excluded from computeLeaderboard's ranked field: it gets no row
// in the admin dashboard's leaderboard array (GET /api/state), and — because
// exclusion happens at userSet-construction time rather than by
// post-hoc-hiding a computed row — the remaining participant's rank is NOT
// left with a gap where the hidden user would have sorted (rank stays
// consecutive over the VISIBLE field only).
func TestLeaderboard_HiddenUsers_ExcludedAndRankCloses(t *testing.T) {
	var clock time.Time
	f := newFixtureWithHidden(t, func() time.Time { return clock }, []string{"test1"})

	// test1 (hidden) solves FIRST. If it were not excluded, the earliest-solve
	// tiebreak would put it at rank 1 and push alice to rank 2.
	clock = time.Date(2026, 5, 11, 9, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "test1"))
	clock = time.Date(2026, 5, 11, 9, 30, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	if len(lb) != 1 {
		t.Fatalf("leaderboard must exclude the hidden user, want 1 entry, got %d: %v", len(lb), lb)
	}
	row := lb[0].(map[string]any)
	if row["user"] != "alice" {
		t.Fatalf("only alice should be visible on the leaderboard, got %v", row)
	}
	if row["rank"].(float64) != 1 {
		t.Errorf("alice's rank must close the gap left by the excluded hidden user, want 1, got %v", row["rank"])
	}
}

// TestLeaderboard_HiddenUsers_UnknownEventOnlyUser proves the exclusion also
// covers a hidden user who has ONLY tripped Falco rules without solving
// anything (computeLeaderboard's userSet is seeded from BOTH
// snap.EventsPerUser and snap.Solved — see its doc — so both sources of
// membership must independently honour HIDDEN_USERS, not just the Solved
// one exercised by the test above).
func TestLeaderboard_HiddenUsers_UnknownEventOnlyUser(t *testing.T) {
	f := newFixtureWithHidden(t, nil, []string{"test1"})

	// A rule name that matches no challenge's ExpectedRules/ForbiddenRules
	// (so OnRuleFire solves nothing) still bumps store.RecordRuleFire's
	// eventsPerUser counter unconditionally — that is the OTHER membership
	// source (snap.EventsPerUser) computeLeaderboard reads, independent of
	// the snap.Solved source the test above exercises.
	f.do("POST", "/falco/events", falcoEventBody("Unrelated benign rule", "test1"))

	lb := decode(t, f.doAdmin("GET", "/api/state", nil))["leaderboard"].([]any)
	// Without HIDDEN_USERS, this event alone would have given test1 exactly
	// one lbEntry (via the EventsPerUser membership source) — assert the
	// slice is empty, not just "no entry named test1", so an implementation
	// that silently dropped the EventsPerUser exclusion (leaving only the
	// Solved-side one) cannot pass by accident.
	if len(lb) != 0 {
		t.Fatalf("hidden user must not appear in the leaderboard via EventsPerUser membership either, want 0 entries, got %d: %v", len(lb), lb)
	}
}

// TestUserMe_HiddenUser_SeesOwnScore_RankZero proves the HIDDEN_USERS
// exclusion is display-only for the LEADERBOARD, not a block on the hidden
// user's own self-view: a hidden user reading their own
// GET /api/users/{user}/me must not crash and must still see their real
// solved_count/score (scoring is completely untouched by the leaderboard
// filter) — only rank falls back to computeLeaderboard's "no lbEntry found"
// zero-value, the same "-"-rendering fallback a genuine zero-solve
// participant already gets (TestUserMe_NoActivity_RankIsZero).
func TestUserMe_HiddenUser_SeesOwnScore_RankZero(t *testing.T) {
	var clock time.Time
	f := newFixtureWithHidden(t, func() time.Time { return clock }, []string{"test1"})

	clock = time.Date(2026, 5, 11, 9, 0, 0, 0, time.UTC)
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "test1"))

	w := f.doUser("GET", "/api/users/test1/me", "test1", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("hidden user's own /me must not error, got %d body=%s", w.Code, w.Body)
	}
	m := decode(t, w)
	if m["solved_count"].(float64) != 1 {
		t.Errorf("hidden user's own /me must still report its real solved_count, got %v", m["solved_count"])
	}
	if m["score"].(float64) != 100 {
		t.Errorf("hidden user's own /me must still report its real score (100, no hints used), got %v", m["score"])
	}
	if m["rank"].(float64) != 0 {
		t.Errorf("hidden user has no leaderboard row, so rank must fall back to 0 (renders as \"-\"), got %v", m["rank"])
	}
}

// ---------------- display name: read-side propagation + the removed participant route ----------------
//
// ADR-0034 S1: the participant POST /api/users/{user}/display-name (reached by
// the workspace's `setname` through the collector) is gone. The display name is
// still READ on every projection; it is WRITTEN here only by the admin route
// (TestAdminSetDisplayName) and, from S1-a, by the authenticated profile route.

func TestDisplayName_SetThenReadInState(t *testing.T) {
	f := newFixture(t, nil)
	w := f.doAdmin("POST", "/api/admin/users/alice/display-name", map[string]any{"name": "Alice ★"})
	if w.Code != 200 {
		t.Fatalf("status: %d body=%s", w.Code, w.Body)
	}
	m := decode(t, w)
	if m["display_name"] != "Alice ★" || m["user"] != "alice" {
		t.Fatalf("response: %v", m)
	}

	// /api/users/{user}/me reflects it
	got := decode(t, f.doUser("GET", "/api/users/alice/me", "alice", nil))
	if got["display_name"] != "Alice ★" {
		t.Errorf("/me display_name: %v", got["display_name"])
	}

	// /api/state leaderboard entries get it too (need at least one solve to
	// surface alice in the leaderboard — fire a trigger).
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))
	state := decode(t, f.doAdmin("GET", "/api/state", nil))
	lb := state["leaderboard"].([]any)
	first := lb[0].(map[string]any)
	if first["display_name"] != "Alice ★" {
		t.Errorf("leaderboard display_name: %v (full row=%v)", first["display_name"], first)
	}
}

func TestDisplayName_DefaultsToIdentity(t *testing.T) {
	f := newFixture(t, nil)
	// Never set; me should fall back to identity.
	got := decode(t, f.doUser("GET", "/api/users/bob/me", "bob", nil))
	if got["display_name"] != "bob" {
		t.Fatalf("expected fallback to identity, got %v", got["display_name"])
	}
}

func TestDisplayName_AdminRouteValidation(t *testing.T) {
	f := newFixture(t, nil)
	bad := []map[string]any{
		{"name": ""},         // empty
		{"name": "<script>"}, // HTML metachar
		{"name": "ab&cd"},    // HTML metachar
		{"name": "ab\x00cd"}, // control char
		{"name": "1234567890123456789012345678901234567890"}, // > 32 runes
	}
	for _, b := range bad {
		w := f.doAdmin("POST", "/api/admin/users/alice/display-name", b)
		if w.Code != 400 {
			t.Errorf("name=%v should be 400, got %d", b["name"], w.Code)
		}
	}
}

// TestDisplayName_ParticipantRouteRemoved pins ADR-0034 D12 / S1: the
// participant POST /api/users/{user}/display-name is not on the mux at all —
// for the header-less collector shape, for a browser-path request carrying
// X-Auth-Request-*, and for an admin session — so none of them can write a
// name, and the route is not in the declared route table either. (Not 403 or
// 200: that would mean a handler still exists behind a gate.)
func TestDisplayName_ParticipantRouteRemoved(t *testing.T) {
	f := newFixture(t, nil)
	for _, rt := range f.srv.Routes() {
		if rt.Pattern == "/api/users/{user}/display-name" {
			t.Fatalf("route table still declares %s %s", rt.Method, rt.Pattern)
		}
	}
	cases := []struct {
		name  string
		email string
	}{
		{"header-less (the removed collector forward / setname shape)", ""},
		{"owner (journey host, oauth2-proxy stamped)", "alice@ctf.local"},
		{"admin session", fixtureAdminEmail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := f.doAs("POST", "/api/users/alice/display-name", c.email, map[string]any{"name": "Hijacked"})
			// 405 (not 404) is what the mux gives: GET / is registered, so an
			// unknown path answers Method Not Allowed to a POST. Either way no
			// handler ran; a 403 or 200 would mean a handler is still behind it.
			if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status=%d body=%s, want 404/405 (route removed)", w.Code, w.Body)
			}
			if got := decode(t, f.doAdmin("GET", "/api/users/alice/me", nil))["display_name"]; got != "alice" {
				t.Fatalf("display name changed to %v", got)
			}
		})
	}
}

// NOTE: TestMeHTML_ServedAtMe (asserted GET /me served the legacy me.html
// shell) was REMOVED in P19-2b — that route no longer exists (see
// internal/scoreboard/view/view.go's package doc). The equivalent
// HTML-serving coverage for the unified portal shell lives in
// internal/scoreboard/view/portal_test.go (TestRenderPortal_*), and
// TestDisplayName_SetThenReadInState above already covers the underlying
// /api/users/{user}/me data path the portal's Me pane fetches from.

// TestLegacyMeJourneyRoutes_Removed pins the P19-2b cutover: GET /me and
// GET /journey must be gone from the mux entirely (not merely empty), so a
// future accidental re-registration is caught immediately rather than
// silently reopening the removed route. The portal (/portal#me,
// /portal#journey) is the sole replacement — see view.go's package doc.
func TestLegacyMeJourneyRoutes_Removed(t *testing.T) {
	f := newFixture(t, nil)
	for _, path := range []string{"/me", "/me?user=alice", "/journey", "/journey?user=alice"} {
		w := f.do("GET", path, nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404 (route removed)", path, w.Code)
		}
	}
}

func TestIndexHTML_ServedAtAdmin(t *testing.T) {
	f := newFixture(t, nil)
	// P18-1: the dashboard (GET /admin, ADR-0059 D5) is admin-gated at the app
	// layer; authenticate as operator.
	w := f.doAdmin("GET", "/admin", nil)
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct == "" {
		t.Fatalf("missing Content-Type")
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("<title>Falco CTF")) {
		t.Fatalf("html body did not contain expected title")
	}
}

// ---------------- P23-1: unified portal shell ----------------
//
// GET /portal is served to ANY caller the participant gate admits (a roster
// identity or an ADMIN_EMAILS member; unlike GET /, which
// stays admin-only) — it carries no admin/participant DATA, only two
// display-only hints (role label, derived username). Authorization for the
// actual data stays entirely in the API layer (isAdmin / selfOrAdmin), which
// these tests independently prove still 403s a non-admin's /api/state call
// regardless of what the portal HTML says about their role.

func TestPortalHTML_ServedToParticipant(t *testing.T) {
	f := newFixture(t, nil)
	w := f.doUser("GET", "/portal", "alice", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d body=%s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct == "" {
		t.Fatalf("missing Content-Type")
	}
	body := w.Body.String()
	if !strings.Contains(body, `window.__PORTAL_ROLE__ = "participant"`) {
		t.Errorf("expected participant role injection, body=%s", body)
	}
	if !strings.Contains(body, `window.__PORTAL_USER__ = "alice"`) {
		t.Errorf("expected derived username injection for alice, body=%s", body)
	}
	// The admin-only Scoreboard tab must not be shown to a participant
	// (defense-in-depth; the API-side gate is proven separately below).
	if !strings.Contains(body, `id="tab-scoreboard" hidden`) {
		t.Errorf("expected the scoreboard tab to render hidden by default (participant), body=%s", body)
	}
}

func TestPortalHTML_ServedToAdmin(t *testing.T) {
	f := newFixture(t, nil)
	w := f.doAdmin("GET", "/portal", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d body=%s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, `window.__PORTAL_ROLE__ = "admin"`) {
		t.Errorf("expected admin role injection, body=%s", body)
	}
	// NewUsernameDeriver runs the same code path for admin as for a participant:
	// fixtureAdminEmail ("admin@ctf.local") has an "@"-prefix that IS a valid
	// username slug, so the shell still gets a derived-user hint for the
	// admin viewer (display-only — see the no-admin-data assertions below for
	// the actual security invariant).
	if !strings.Contains(body, `window.__PORTAL_USER__ = "admin"`) {
		t.Errorf("expected derived username injection for admin, body=%s", body)
	}
}

func TestPortalHTML_ServedToUnauthenticated(t *testing.T) {
	// No X-Auth-Request-Email at all (e.g. a misrouted cluster-internal
	// request). The portal still renders (it carries no data to protect) —
	// it degrades to the participant role with no username hint, exactly as
	// GET /journey and GET /me already do today for an unknown identity.
	f := newFixture(t, nil)
	w := f.do("GET", "/portal", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d body=%s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, `window.__PORTAL_ROLE__ = "participant"`) {
		t.Errorf("expected participant (non-admin) role injection for an unauthenticated request, body=%s", body)
	}
	if !strings.Contains(body, `window.__PORTAL_USER__ = ""`) {
		t.Errorf("expected empty username injection for an unauthenticated request, body=%s", body)
	}
}

// TestPortalHTML_NoAdminDataEmbedded is the P23-1 security invariant proof:
// the portal HTML — even when rendered for an admin viewer — must never
// contain the actual leaderboard/solve/event DATA that /api/state serves.
// Only the API route may hand that data out (and only to admins). This
// guards against a future edit accidentally SSR-ing admin data into the
// shared shell (which participants also receive).
func TestPortalHTML_NoAdminDataEmbedded(t *testing.T) {
	f := newFixture(t, nil)
	// Generate some admin-visible state so there is something to leak if the
	// invariant were violated.
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	adminBody := f.doAdmin("GET", "/portal", nil).Body.String()
	participantBody := f.doUser("GET", "/portal", "alice", nil).Body.String()

	// buildState()'s JSON keys are a reliable fingerprint of the admin-only
	// payload (see api.go's buildState / state handler) — none of them
	// should appear as literal data in the static shell HTML.
	for _, marker := range []string{`"leaderboard"`, `"recent_solves"`, `"solver_details"`} {
		if strings.Contains(adminBody, marker) {
			t.Errorf("admin-rendered /portal HTML must not embed state data, found %q", marker)
		}
		if strings.Contains(participantBody, marker) {
			t.Errorf("participant-rendered /portal HTML must not embed state data, found %q", marker)
		}
	}
}

// TestPortalAPIGate_StillEnforcedRegardlessOfPortalRole proves the actual
// authorization boundary (api.Handler.state / isAdmin) is untouched by
// P23-1: a participant fetching /api/state directly (as the Scoreboard
// pane's own JS would) still 403s, even though they were served a /portal
// page moments ago. The portal's role hint is display-only and cannot
// widen this.
func TestPortalAPIGate_StillEnforcedRegardlessOfPortalRole(t *testing.T) {
	f := newFixture(t, nil)
	_ = f.doUser("GET", "/portal", "alice", nil) // participant opens the shell
	if w := f.doUser("GET", "/api/state", "alice", nil); w.Code != http.StatusForbidden {
		t.Fatalf("participant /api/state must stay 403 after opening /portal, got %d body=%s", w.Code, w.Body)
	}
	if w := f.doAdmin("GET", "/api/state", nil); w.Code != http.StatusOK {
		t.Fatalf("admin /api/state must still 200, got %d body=%s", w.Code, w.Body)
	}
}

func TestUnknownPath_404(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("GET", "/nope", nil)
	if w.Code != 404 {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestMetricsEndpoint_ExposesScoreboardCounters(t *testing.T) {
	f := newFixture(t, nil)
	// Drive one ingest path so a counter has a non-zero value to expose.
	f.do("POST", "/falco/events", falcoEventBody("Read sensitive file untrusted", "alice"))

	w := f.do("GET", "/metrics", nil)
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"scoreboard_ingest_falco_events_received_total",
		"scoreboard_solves_total",
		"go_goroutines", // go runtime metrics come for free with promhttp
	} {
		if !bytes.Contains([]byte(body), []byte(want)) {
			t.Errorf("/metrics missing expected series %q", want)
		}
	}
}

// ---------------- P18: participant-facing read self-scope gate ----------------
//
// The read endpoints exposed on the participant journey host derive the caller
// identity from X-Auth-Request-Email and enforce self-or-admin (I8 mirrored to
// the read path). {user} in the path is self-claimed and never trusted on its
// own. Fail-closed: a missing/blank header is denied.

// readEndpoints are the three participant-facing per-user reads guarded by the
// self-scope gate. Table-driven so every case (self/other/admin/missing/
// prefix-mismatch) is proven identically across all of them.
func readEndpoints(user string) []string {
	return []string{
		"/api/users/" + user + "/me",
		"/api/users/" + user + "/journey",
	}
}

func TestReadGate_SelfAllowed(t *testing.T) {
	f := newFixture(t, nil)
	for _, ep := range readEndpoints("alice") {
		if w := f.doUser("GET", ep, "alice", nil); w.Code != http.StatusOK {
			t.Errorf("self read %s must 200, got %d body=%s", ep, w.Code, w.Body)
		}
	}
}

func TestReadGate_OtherUserForbidden(t *testing.T) {
	f := newFixture(t, nil)
	// bob authenticated, requests alice's data → 403.
	for _, ep := range readEndpoints("alice") {
		if w := f.doUser("GET", ep, "bob", nil); w.Code != http.StatusForbidden {
			t.Errorf("cross-user read %s must 403, got %d body=%s", ep, w.Code, w.Body)
		}
	}
}

func TestReadGate_AdminAnyUser(t *testing.T) {
	f := newFixture(t, nil)
	// Operator (ADMIN_EMAILS) may read any participant.
	for _, ep := range readEndpoints("alice") {
		if w := f.doAdmin("GET", ep, nil); w.Code != http.StatusOK {
			t.Errorf("admin read %s must 200, got %d body=%s", ep, w.Code, w.Body)
		}
	}
}

func TestReadGate_MissingHeaderFailClosed(t *testing.T) {
	f := newFixture(t, nil)
	// No X-Auth-Request-Email at all → 403 (never fall back to {user}).
	for _, ep := range readEndpoints("alice") {
		if w := f.do("GET", ep, nil); w.Code != http.StatusForbidden {
			t.Errorf("no-identity read %s must 403 (fail-closed), got %d body=%s", ep, w.Code, w.Body)
		}
	}
}

func TestReadGate_EmptyHeaderFailClosed(t *testing.T) {
	f := newFixture(t, nil)
	// Explicit blank / whitespace-only header → 403 (trimmed to empty).
	for _, ep := range readEndpoints("alice") {
		if w := f.doAs("GET", ep, "   ", nil); w.Code != http.StatusForbidden {
			t.Errorf("blank-identity read %s must 403 (fail-closed), got %d body=%s", ep, w.Code, w.Body)
		}
	}
}

// TestReadGate_PrefixExactNoMismatch is the core I8-mirror property: user1's
// identity must NOT satisfy a request for user10 / user1x. The match is the
// exact canonical `<user>@<EXPECTED_EMAIL_DOMAIN>` (ADR-0034 D5), not a
// prefix/substring/front-match, so the character after the username is pinned
// to '@' and nothing may follow the domain.
func TestReadGate_PrefixExactNoMismatch(t *testing.T) {
	f := newFixture(t, nil)
	// Caller user1@ requests user10's data → 403 (user10@ ≠ user1@ prefix).
	for _, ep := range readEndpoints("user10") {
		if w := f.doUser("GET", ep, "user1", nil); w.Code != http.StatusForbidden {
			t.Errorf("user1 must not match user10 on %s; want 403, got %d body=%s", ep, w.Code, w.Body)
		}
	}
	// And the exact self user still passes (user10@ == user10@ prefix).
	for _, ep := range readEndpoints("user10") {
		if w := f.doUser("GET", ep, "user10", nil); w.Code != http.StatusOK {
			t.Errorf("user10 self on %s must 200, got %d body=%s", ep, w.Code, w.Body)
		}
	}
	// Reverse direction: user10 must not match user1.
	for _, ep := range readEndpoints("user1") {
		if w := f.doUser("GET", ep, "user10", nil); w.Code != http.StatusForbidden {
			t.Errorf("user10 must not match user1 on %s; want 403, got %d body=%s", ep, w.Code, w.Body)
		}
	}
}

// TestReadGate_StateAdminOnly proves the /api/state defense-in-depth gate
// (P18-1): a self-authenticated participant (non-admin) cannot read the whole
// field; missing identity is likewise denied; an admin passes.
func TestReadGate_StateAdminOnly(t *testing.T) {
	f := newFixture(t, nil)
	if w := f.doUser("GET", "/api/state", "alice", nil); w.Code != http.StatusForbidden {
		t.Errorf("participant /api/state must 403, got %d body=%s", w.Code, w.Body)
	}
	if w := f.do("GET", "/api/state", nil); w.Code != http.StatusForbidden {
		t.Errorf("anonymous /api/state must 403 (fail-closed), got %d", w.Code)
	}
	if w := f.doAdmin("GET", "/api/state", nil); w.Code != http.StatusOK {
		t.Errorf("admin /api/state must 200, got %d body=%s", w.Code, w.Body)
	}
}

// TestReadGate_IndexAdminOnly proves the operator dashboard (GET /admin)
// defense-in-depth gate (P18-1): non-admin / anonymous get 403; admin gets the
// HTML.
func TestReadGate_IndexAdminOnly(t *testing.T) {
	f := newFixture(t, nil)
	if w := f.doUser("GET", "/admin", "alice", nil); w.Code != http.StatusForbidden {
		t.Errorf("participant GET /admin must 403, got %d", w.Code)
	}
	if w := f.do("GET", "/admin", nil); w.Code != http.StatusForbidden {
		t.Errorf("anonymous GET /admin must 403 (fail-closed), got %d", w.Code)
	}
	w := f.doAdmin("GET", "/admin", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("admin GET /admin must 200, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("<title>Falco CTF")) {
		t.Fatalf("admin index missing expected title")
	}
}
