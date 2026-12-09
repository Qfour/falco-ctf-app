package scoreboard_test

// ADR-0057 D4 (S7a): the unranked lane through the real handler (scoreboard.NewHandler)
// and two real Stores in one directory.
//
//   - V-C9-4 (TestUnrankedLane_ClosedIsOutOfScope): while the lane is closed, a challenge
//     of the lane and a challenge outside the seat give the same status, the same key set
//     and the same body on every write route (submit, exfil, hint, reset-dirty, answer).
//   - V-C9-2 (the same test, and TestUnrankedLane_OpenLeavesTheRankedStoreAsItIs): closed,
//     nothing reaches the lane's Store (its file bytes do not change), a Falco event is the
//     ranked lane's (a taint lands on the ranked current mission only); open, the ranked
//     Store does not change (its snapshot and its file bytes), and neither do me's score
//     and rank, /api/state and the ranked metric families.
//   - restart, the admin reset, and the metric.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/metrics"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// The ranked lane: lnRT (trigger, lnRuleRanked), then lnRE (evade, forbids lnRuleShared).
// The unranked lane: lnUT (trigger, lnRuleU), lnUE (evade, forbids lnRuleShared, exfil),
// lnUI (investigate). Outside the seat: lnOT, lnOE, lnOI, one of each type.
const (
	lnRT         = "01-rt"
	lnRE         = "02-re"
	lnUT         = "03-ut"
	lnUE         = "04-ue"
	lnUI         = "05-ui"
	lnOE         = "06-oe"
	lnOI         = "07-oi"
	lnOT         = "08-ot"
	lnRuleRanked = "r-ranked"
	lnRuleU      = "r-unranked"
	lnRuleShared = "r-shared"
	lnFlagRE     = "FALCO{dev-ln-re}"
	lnFlagUE     = "FALCO{dev-ln-ue}"
	lnFlagOE     = "FALCO{dev-ln-oe}"
	lnAlice      = "alice"
)

var lnYAML = map[string]string{
	lnRT: "type: trigger\nexpectedRules: [r-ranked]\n",
	lnRE: "type: evade\nexpectedFlag: FALCO{dev-ln-re}\nforbiddenRules: [r-shared]\n",
	lnUT: "type: trigger\nexpectedRules: [r-unranked]\n",
	lnUE: "type: evade\nexpectedFlag: FALCO{dev-ln-ue}\nforbiddenRules: [r-shared]\nrequireExfil: true\n",
	lnUI: ansOneYAML,
	lnOE: "type: evade\nexpectedFlag: FALCO{dev-ln-oe}\nforbiddenRules: [r-shared]\nrequireExfil: true\n",
	lnOI: ansOneYAML,
	lnOT: "type: trigger\nexpectedRules: [r-out]\n",
}

// lnCatalogs loads the eight challenges with catalog.Load and splits them into the
// ranked lane and the unranked lane (the rest is outside the seat).
func lnCatalogs(t *testing.T) (ranked, lane catalog.Catalog) {
	t.Helper()
	dir := t.TempDir()
	for id, y := range lnYAML {
		if err := os.MkdirAll(filepath.Join(dir, id), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id, "falco-rule.yaml"), []byte(y), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	full, err := catalog.Load(dir)
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	if ranked, err = full.Restrict([]string{lnRT, lnRE}); err != nil {
		t.Fatal(err)
	}
	if lane, err = full.Restrict([]string{lnUT, lnUE, lnUI}); err != nil {
		t.Fatal(err)
	}
	return ranked, lane
}

// lnJudge is the answers table of the two investigate challenges, for alice and bob.
func lnJudge(t *testing.T) *edition.Judge {
	t.Helper()
	var b strings.Builder
	b.WriteString("# falco-ctf answers v1 run=" + ansRun + "\n")
	for _, seat := range []string{lnAlice, "bob"} {
		for _, cid := range []string{lnUI, lnOI} {
			b.WriteString(strings.Join([]string{seat, cid, "who", ansValue(seat, cid+"-who")}, "\t") + "\n")
		}
	}
	tbl, err := edition.Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	j, err := edition.NewJudge(tbl)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

type lnFixture struct {
	t     *testing.T
	dir   string
	clock *testClock
	st    *store.Store
	us    *scoring.UnrankedStore
	lane  *scoring.Unranked
	srv   *scoreboard.Handler
}

// newLnFixture opens scoreboard.db and the lane's Store in dir and builds the handler
// as cmd/scoreboard does. A second call on the same dir is a restart.
func newLnFixture(t *testing.T, dir string, clock *testClock) *lnFixture {
	t.Helper()
	journeys := catalog.Journeys{lnUT: {ChallengeID: lnUT, Title: "Unranked trigger", Hints: catalog.JourneyHints{{Text: "one"}, {Text: "two"}}}}
	return newLnFixtureWith(t, dir, clock, journeys, nil)
}

// newLnFixtureWith is newLnFixture with the lane's journeys and rule excerpts given (what
// cmd/scoreboard reads with catalog.LoadHintInputs for the lane).
func newLnFixtureWith(t *testing.T, dir string, clock *testClock, journeys catalog.Journeys, rules catalog.FalcoRuleExcerpts) *lnFixture {
	t.Helper()
	ranked, laneCat := lnCatalogs(t)
	st, err := store.Open(filepath.Join(dir, "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	us, err := scoring.OpenUnrankedStore(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	lane, err := scoring.NewUnranked(laneCat, []string{lnUT, lnUE, lnUI}, us)
	if err != nil {
		t.Fatal(err)
	}
	srv := scoreboard.NewHandler(ranked, st, slog.New(slog.NewJSONHandler(io.Discard, nil)),
		scoreboard.WithNow(clock.now),
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{fixtureAdminEmail}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}),
		scoreboard.WithOrder([]string{lnRT, lnRE}),
		scoreboard.WithEditionJudge(lnJudge(t)),
		scoreboard.WithUnranked(lane, journeys, rules),
	)
	f := &lnFixture{t: t, dir: dir, clock: clock, st: st, us: us, lane: lane, srv: srv}
	t.Cleanup(f.close)
	return f
}

func (f *lnFixture) close() {
	f.st.Close()
	f.us.Close()
}

// send makes one request; email "" sends no identity and no Origin (the collector's and
// falcosidekick's shape). The clock moves one second after it, so no bucket runs dry.
func (f *lnFixture) send(method, target, email string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, target, rd)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if email != "" {
		r.Header.Set("X-Auth-Request-Email", email)
		r.Header.Set("Origin", fixtureOrigin)
	}
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	f.clock.advance(time.Second)
	return w
}

func lnSelf(user string) string { return user + "@" + fixtureEmailDomain }

func (f *lnFixture) fire(user, rule string) *httptest.ResponseRecorder {
	return f.send("POST", "/falco/events", "", falcoEventBody(rule, user))
}

func (f *lnFixture) submit(user, cid, flag string) *httptest.ResponseRecorder {
	return f.send("POST", "/api/challenges/"+cid+"/submit", "", map[string]string{"user": user, "flag": flag})
}

func (f *lnFixture) exfil(user, cid, flag string) *httptest.ResponseRecorder {
	return f.send("POST", "/internal/exfil/"+cid, "", map[string]string{"user": user, "flag": flag})
}

func (f *lnFixture) hint(user, cid string, idx int) *httptest.ResponseRecorder {
	return f.send("POST", fmt.Sprintf("/api/users/%s/challenges/%s/hints/%d", user, cid, idx), lnSelf(user), nil)
}

func (f *lnFixture) resetDirty(user, cid string) *httptest.ResponseRecorder {
	return f.send("POST", "/api/users/"+user+"/challenges/"+cid+"/reset-dirty", lnSelf(user), nil)
}

func (f *lnFixture) answer(user, cid, value string) *httptest.ResponseRecorder {
	return f.send("POST", "/api/users/"+user+"/challenges/"+cid+"/questions/who/answer", lnSelf(user), map[string]string{"answer": value})
}

// finishRanked solves the ranked lane for user, cleanly.
func (f *lnFixture) finishRanked(user string) {
	f.t.Helper()
	f.fire(user, lnRuleRanked)
	if w := f.submit(user, lnRE, lnFlagRE); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"solved":true`) {
		f.t.Fatalf("ranked evade: %d %s", w.Code, w.Body)
	}
	if !f.lane.IsOpen(user) {
		f.t.Fatal("the lane is closed after the ranked lane was solved")
	}
}

// fileBytes is the bytes of a Store file and its WAL ("" for a file that is not there).
func fileBytes(t *testing.T, path string) string {
	t.Helper()
	var out strings.Builder
	for _, p := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(p)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		out.WriteString(p + "\x00" + string(b) + "\x00")
	}
	return out.String()
}

// rankedSnapshot is everything the ranked Store answers about the participants and
// challenges of the fixture, as JSON (a change of any byte of it is a change).
func (f *lnFixture) rankedSnapshot() string {
	f.t.Helper()
	snap := f.st.Snapshot()
	type pair struct {
		Dirty  []string
		Proof  bool
		Exfil  bool
		Solved bool
	}
	solved := map[string]string{}
	for k, at := range snap.Solved {
		solved[k.User+"/"+k.Challenge] = at.String()
	}
	per := map[string]any{"solved": solved, "events": snap.EventsPerUser, "names": snap.DisplayNames}
	for _, u := range []string{lnAlice, "bob"} {
		per[u+"/hints"] = f.st.HintViews(u)
		per[u+"/steps"] = f.st.StepChecks(u)
		for id := range lnYAML {
			per[u+"/"+id] = pair{f.st.DirtyRules(u, id), f.st.HasExpectedRuleFire(u, id), f.st.HasExfilAny(u, id), f.st.IsSolved(u, id)}
		}
	}
	b, err := json.Marshal(per)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

// lnKeys is the sorted top-level key set of a JSON object body.
func lnKeys(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", w.Body, err)
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

func unrankedSolves(cid string) float64 {
	return testutil.ToFloat64(metrics.UnrankedSolvesTotal.WithLabelValues(cid))
}

// V-C9-4 and the closed half of V-C9-2.
func TestUnrankedLane_ClosedIsOutOfScope(t *testing.T) {
	dir := t.TempDir()
	f := newLnFixture(t, dir, newTestClock())
	f.fire(lnAlice, lnRuleRanked) // half of the ranked lane: closed, current = lnRE
	if f.lane.IsOpen(lnAlice) {
		t.Fatal("open with a ranked challenge unsolved")
	}
	unrankedFile := filepath.Join(dir, scoring.UnrankedDBFile)
	before := fileBytes(t, unrankedFile)
	solvesBefore := map[string]float64{lnUT: unrankedSolves(lnUT), lnUE: unrankedSolves(lnUE), lnUI: unrankedSolves(lnUI)}

	type route struct {
		name string
		send func(cid string) *httptest.ResponseRecorder
	}
	routes := []struct {
		route
		closed, outside string
	}{
		{route{"submit with the challenge's own flag", func(cid string) *httptest.ResponseRecorder {
			flag := map[string]string{lnUE: lnFlagUE, lnOE: lnFlagOE}[cid]
			return f.submit(lnAlice, cid, flag)
		}}, lnUE, lnOE},
		{route{"exfil with the challenge's own flag", func(cid string) *httptest.ResponseRecorder {
			flag := map[string]string{lnUE: lnFlagUE, lnOE: lnFlagOE}[cid]
			return f.exfil(lnAlice, cid, flag)
		}}, lnUE, lnOE},
		{route{"submit to a trigger", func(cid string) *httptest.ResponseRecorder { return f.submit(lnAlice, cid, lnFlagUE) }}, lnUT, lnOT},
		{route{"hint 1", func(cid string) *httptest.ResponseRecorder { return f.hint(lnAlice, cid, 1) }}, lnUT, lnOT},
		{route{"reset-dirty", func(cid string) *httptest.ResponseRecorder { return f.resetDirty(lnAlice, cid) }}, lnUE, lnOE},
		{route{"the correct answer", func(cid string) *httptest.ResponseRecorder {
			return f.answer(lnAlice, cid, ansValue(lnAlice, cid+"-who"))
		}}, lnUI, lnOI},
	}
	for _, rt := range routes {
		closed, outside := rt.send(rt.closed), rt.send(rt.outside)
		if closed.Code != outside.Code || lnKeys(t, closed) != lnKeys(t, outside) || closed.Body.String() != outside.Body.String() {
			t.Errorf("%s: the closed lane's %s answered %d %s, the outside %s answered %d %s: want the same",
				rt.name, rt.closed, closed.Code, closed.Body, rt.outside, outside.Code, outside.Body)
		}
		if closed.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s, want the 404 of a cid outside the scope", rt.name, closed.Code, closed.Body)
		}
	}

	// A Falco event of the lane's rule, and of a rule both lanes' evade challenges forbid:
	// the ranked lane's (the taint lands on the ranked current mission), never the lane's.
	if w := f.fire(lnAlice, lnRuleU); w.Code != http.StatusOK {
		t.Fatalf("fire: %d %s", w.Code, w.Body)
	}
	if w := f.fire(lnAlice, lnRuleShared); w.Code != http.StatusOK {
		t.Fatalf("fire: %d %s", w.Code, w.Body)
	}
	if got := f.st.DirtyRules(lnAlice, lnRE); len(got) != 1 || got[0] != lnRuleShared {
		t.Fatalf("the ranked current mission's taint = %v, want [%s] (a closed lane leaves the event to the ranked lane)", got, lnRuleShared)
	}
	if p := f.lane.Progress(lnAlice); len(p.Solved) != 0 || len(p.Dirty) != 0 || len(p.Hints) != 0 || p.Events != 0 {
		t.Fatalf("the closed lane's Store holds %+v", p)
	}
	if f.us.SolvedCount() != 0 {
		t.Fatal("the closed lane's Store holds a solve")
	}
	if after := fileBytes(t, unrankedFile); after != before {
		t.Fatal("the closed lane's Store file changed")
	}
	for cid, n := range solvesBefore {
		if unrankedSolves(cid) != n {
			t.Fatalf("scoreboard_unranked_solves_total{%s} moved while the lane was closed", cid)
		}
	}
}

// The open half of V-C9-2, and a taint does not cross the lanes.
func TestUnrankedLane_OpenLeavesTheRankedStoreAsItIs(t *testing.T) {
	dir := t.TempDir()
	f := newLnFixture(t, dir, newTestClock())
	f.finishRanked(lnAlice)

	rankedFile := filepath.Join(dir, "scoreboard.db")
	snapBefore, bytesBefore := f.rankedSnapshot(), fileBytes(t, rankedFile)
	meBefore := f.send("GET", "/api/users/alice/me", lnSelf(lnAlice), nil)
	stateBefore := f.send("GET", "/api/state", fixtureAdminEmail, nil)
	rankedSolvesBefore := testutil.ToFloat64(metrics.SolvesTotal.WithLabelValues(lnUT, "trigger"))
	subBefore := testutil.ToFloat64(metrics.SubmissionsTotal.WithLabelValues(lnUE, "solved"))
	unrankedBefore := map[string]float64{lnUT: unrankedSolves(lnUT), lnUE: unrankedSolves(lnUE), lnUI: unrankedSolves(lnUI)}

	steps := []struct {
		name string
		do   func() *httptest.ResponseRecorder
		code int
		has  string
	}{
		{"hint 1 of the lane's trigger", func() *httptest.ResponseRecorder { return f.hint(lnAlice, lnUT, 1) }, 200, `"newly":true`},
		{"hint 2 before nothing else", func() *httptest.ResponseRecorder { return f.hint(lnAlice, lnUT, 2) }, 200, `"newly":true`},
		{"the lane's trigger rule", func() *httptest.ResponseRecorder { return f.fire(lnAlice, lnRuleU) }, 200, `"accepted":true`},
		{"the shared forbidden rule (the lane's current is its evade)", func() *httptest.ResponseRecorder { return f.fire(lnAlice, lnRuleShared) }, 200, `"accepted":true`},
		{"a wrong flag on the lane is the 404 of a cid outside the scope", func() *httptest.ResponseRecorder { return f.submit(lnAlice, lnUE, lnFlagOE) }, 404, `unknown challenge`},
		{"the lane's evade, dirty", func() *httptest.ResponseRecorder { return f.submit(lnAlice, lnUE, lnFlagUE) }, 200, `"evaded":false`},
		{"reset-dirty on the lane", func() *httptest.ResponseRecorder { return f.resetDirty(lnAlice, lnUE) }, 200, `"dirty":false`},
		{"the lane's evade, no exfil yet", func() *httptest.ResponseRecorder { return f.submit(lnAlice, lnUE, lnFlagUE) }, 200, `"exfiltrated":false`},
		{"exfil on the lane", func() *httptest.ResponseRecorder { return f.exfil(lnAlice, lnUE, lnFlagUE) }, 200, `"received":true`},
		{"the lane's evade, solved", func() *httptest.ResponseRecorder { return f.submit(lnAlice, lnUE, lnFlagUE) }, 200, `"solved":true`},
		{"a wrong answer on the lane", func() *httptest.ResponseRecorder { return f.answer(lnAlice, lnUI, "nobody-at-all") }, 200, `"status":"incorrect"`},
		{"the right answer on the lane", func() *httptest.ResponseRecorder {
			return f.answer(lnAlice, lnUI, ansValue(lnAlice, lnUI+"-who"))
		}, 200, `"solved":true`},
	}
	for _, s := range steps {
		w := s.do()
		if w.Code != s.code || !strings.Contains(w.Body.String(), s.has) {
			t.Fatalf("%s: %d %s, want %d with %s", s.name, w.Code, w.Body, s.code, s.has)
		}
	}

	// the ranked lane did not move: the Store (memory and file), me, state, its families
	if got := f.rankedSnapshot(); got != snapBefore {
		t.Fatalf("the ranked Store moved while the lane was played:\nbefore %s\nafter  %s", snapBefore, got)
	}
	if fileBytes(t, rankedFile) != bytesBefore {
		t.Fatal("the ranked Store file changed while the lane was played")
	}
	meAfter := f.send("GET", "/api/users/alice/me", lnSelf(lnAlice), nil)
	for _, k := range []string{"score", "rank", "solved_count", "total_challenges", "events"} {
		var b, a map[string]any
		_ = json.Unmarshal(meBefore.Body.Bytes(), &b)
		_ = json.Unmarshal(meAfter.Body.Bytes(), &a)
		if fmt.Sprint(b[k]) != fmt.Sprint(a[k]) {
			t.Errorf("me.%s moved: %v -> %v", k, b[k], a[k])
		}
	}
	stateAfter := f.send("GET", "/api/state", fixtureAdminEmail, nil)
	for _, k := range []string{"stats", "leaderboard", "challenges"} {
		var b, a map[string]json.RawMessage
		_ = json.Unmarshal(stateBefore.Body.Bytes(), &b)
		_ = json.Unmarshal(stateAfter.Body.Bytes(), &a)
		if !bytes.Equal(b[k], a[k]) {
			t.Errorf("/api/state %s moved:\nbefore %s\nafter  %s", k, b[k], a[k])
		}
	}
	if testutil.ToFloat64(metrics.SolvesTotal.WithLabelValues(lnUT, "trigger")) != rankedSolvesBefore ||
		testutil.ToFloat64(metrics.SubmissionsTotal.WithLabelValues(lnUE, "solved")) != subBefore {
		t.Fatal("a ranked metric family moved for the lane")
	}
	for cid, n := range unrankedBefore {
		if unrankedSolves(cid) != n+1 {
			t.Errorf("scoreboard_unranked_solves_total{%s} = %v, want %v", cid, unrankedSolves(cid), n+1)
		}
	}

	// the lane's own record: all three solved, the taint was its own, the hints free
	p := f.lane.Progress(lnAlice)
	if len(p.Solved) != 3 || p.Current != "" || len(p.Hints[lnUT]) != 2 || p.Score != 3*scoring.DefaultPointsPerSolve {
		t.Fatalf("the lane's progress %+v", p)
	}
	if len(f.st.DirtyRules(lnAlice, lnRE)) != 0 {
		t.Fatal("the shared rule fired on the open lane tainted the ranked lane")
	}
}

// The lane's state and its being open survive a restart over the same files.
func TestUnrankedLane_RestartKeepsTheLane(t *testing.T) {
	dir := t.TempDir()
	clock := newTestClock()
	f := newLnFixture(t, dir, clock)
	f.finishRanked(lnAlice)
	f.fire(lnAlice, lnRuleU)
	f.hint(lnAlice, lnUT, 1)
	want := f.lane.Progress(lnAlice)
	f.close()

	g := newLnFixture(t, dir, clock)
	if !g.lane.IsOpen(lnAlice) {
		t.Fatal("the lane closed across the restart")
	}
	got := g.lane.Progress(lnAlice)
	if got.Solved[lnUT].String() == "" || got.Solved[lnUT].String() != want.Solved[lnUT].String() || len(got.Hints[lnUT]) != 1 || got.Current != want.Current {
		t.Fatalf("after the restart %+v, before %+v", got, want)
	}
	if w := g.hint(lnAlice, lnUT, 1); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"newly":false`) {
		t.Fatalf("the hint opened before the restart: %d %s", w.Code, w.Body)
	}
}

// The admin reset wipes both Stores; the lane is closed again.
func TestUnrankedLane_AdminResetWipesBoth(t *testing.T) {
	f := newLnFixture(t, t.TempDir(), newTestClock())
	f.finishRanked(lnAlice)
	f.fire(lnAlice, lnRuleU)
	if f.us.SolvedCount() != 1 || f.st.SolvedCount() != 2 {
		t.Fatalf("before the reset: %d unranked, %d ranked solves", f.us.SolvedCount(), f.st.SolvedCount())
	}
	w := f.send("POST", "/api/admin/reset", fixtureAdminEmail, nil)
	if w.Code != http.StatusOK || lnKeys(t, w) != "cleared_solves,ok" || !strings.Contains(w.Body.String(), `"cleared_solves":2`) {
		t.Fatalf("reset: %d %s (the body is the ranked count, as before)", w.Code, w.Body)
	}
	if f.us.SolvedCount() != 0 || f.st.SolvedCount() != 0 || len(f.lane.Progress(lnAlice).Hints) != 0 {
		t.Fatal("a Store kept a solve after the admin reset")
	}
	if f.lane.IsOpen(lnAlice) {
		t.Fatal("the lane is open after the reset")
	}
}

// The lane's metric series exist at 0 from the assembly on.
func TestUnrankedLane_MetricSeriesFromTheStart(t *testing.T) {
	f := newLnFixture(t, t.TempDir(), newTestClock())
	w := f.send("GET", "/metrics", "", nil)
	for _, cid := range []string{lnUT, lnUE, lnUI} {
		if want := `scoreboard_unranked_solves_total{challenge_id="` + cid + `"}`; !strings.Contains(w.Body.String(), want) {
			t.Errorf("/metrics has no series %s", want)
		}
	}
	if strings.Contains(w.Body.String(), `scoreboard_unranked_solves_total{challenge_id="`+lnRT+`"}`) {
		t.Error("a ranked challenge has an unranked series")
	}
}

// A lane that shares a challenge with the ranked lane is not attached: its challenges stay
// outside the scope for everyone, even a participant who solved the ranked lane.
func TestUnrankedLane_ALaneThatCannotAttachStaysClosed(t *testing.T) {
	dir := t.TempDir()
	ranked, laneCat := lnCatalogs(t)
	st, err := store.Open(filepath.Join(dir, "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	us, err := scoring.OpenUnrankedStore(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer us.Close()
	shared := catalog.Catalog{lnRT: ranked[lnRT], lnUT: laneCat[lnUT]}
	lane, err := scoring.NewUnranked(shared, []string{lnRT, lnUT}, us)
	if err != nil {
		t.Fatal(err)
	}
	srv := scoreboard.NewHandler(ranked, st, slog.New(slog.NewJSONHandler(io.Discard, nil)),
		scoreboard.WithUnranked(lane, nil, nil), scoreboard.WithOrder([]string{lnRT, lnRE}))
	if srv.UnrankedSweeper() != nil || lane.IsOpen(lnAlice) {
		t.Fatal("a lane sharing a ranked challenge was attached")
	}
}
