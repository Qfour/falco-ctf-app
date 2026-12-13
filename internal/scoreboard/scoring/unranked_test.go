package scoring_test

// ADR-0057 D4 (S7a): the unranked lane on real Stores (two SQLite files), without HTTP.
// The routes' behaviour is internal/scoreboard/unranked_lane_test.go; the single entry is
// internal/scoreboard/unranked_door_test.go.

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// The ranked lane: ulTrigger (rule ulR1), then ulEvade (forbids ulShared). The unranked
// lane: ulUTrig (rule ulRU), then ulUEvade (forbids ulShared, requires exfil).
const (
	ulTrigger = "01-a"
	ulEvade   = "02-b"
	ulUTrig   = "03-u"
	ulUEvade  = "04-v"
	ulR1      = "rule-one"
	ulRU      = "rule-unranked"
	ulShared  = "rule-shared"
	ulFlagB   = "FALCO{dev-ul-b}"
	ulFlagV   = "FALCO{dev-ul-v}"
	ulAlice   = "alice"
)

func ulRanked() catalog.Catalog {
	return catalog.Catalog{
		ulTrigger: {ID: ulTrigger, Type: catalog.TypeTrigger, ExpectedRules: []string{ulR1}},
		ulEvade:   {ID: ulEvade, Type: catalog.TypeEvade, ForbiddenRules: []string{ulShared}, ExpectedFlag: ulFlagB},
	}
}

func ulLaneCat() catalog.Catalog {
	return catalog.Catalog{
		ulUTrig:  {ID: ulUTrig, Type: catalog.TypeTrigger, ExpectedRules: []string{ulRU}},
		ulUEvade: {ID: ulUEvade, Type: catalog.TypeEvade, ForbiddenRules: []string{ulShared}, ExpectedFlag: ulFlagV, RequireExfil: true},
	}
}

type ulFixture struct {
	ranked *scoring.Grader
	rst    *store.Store
	lane   *scoring.Unranked
	us     *scoring.UnrankedStore
}

// newUL opens the ranked Store and the lane's Store in one directory and attaches the lane.
func newUL(t *testing.T, dir string) ulFixture {
	t.Helper()
	rst, err := store.Open(filepath.Join(dir, "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rst.Close() })
	clock := func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }
	ranked := scoring.New(ulRanked(), rst, clock).WithOrder([]string{ulTrigger, ulEvade})
	us, err := scoring.OpenUnrankedStore(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { us.Close() })
	lane, err := scoring.NewUnranked(ulLaneCat(), []string{ulUTrig, ulUEvade}, us)
	if err != nil {
		t.Fatal(err)
	}
	if err := lane.Attach(ranked); err != nil {
		t.Fatal(err)
	}
	return ulFixture{ranked: ranked, rst: rst, lane: lane, us: us}
}

// finishRanked solves the ranked lane for user (the trigger by its rule, the evade by its flag).
func (f ulFixture) finishRanked(t *testing.T, user string) {
	t.Helper()
	if _, err := f.ranked.OnRuleFire(user, ulR1); err != nil {
		t.Fatal(err)
	}
	if out, err := f.ranked.SubmitEvade(user, ulEvade, ulFlagB); err != nil || out.Status != scoring.EvadeSolved {
		t.Fatalf("ranked evade: %+v %v", out, err)
	}
}

func ulEmpty(p scoring.UnrankedProgress) bool {
	return len(p.Solved) == 0 && len(p.Hints) == 0 && len(p.Dirty) == 0 && p.Events == 0
}

// Invariant 1: the lane opens exactly when CurrentMission over the ranked lane is "".
func TestUnranked_OpensOnlyWhenTheRankedLaneIsSolved(t *testing.T) {
	f := newUL(t, t.TempDir())
	if f.lane.IsOpen(ulAlice) {
		t.Fatal("open before anything is solved")
	}
	if _, err := f.ranked.OnRuleFire(ulAlice, ulR1); err != nil {
		t.Fatal(err)
	}
	if f.lane.IsOpen(ulAlice) {
		t.Fatal("open with one ranked challenge unsolved")
	}
	if _, err := f.ranked.SubmitEvade(ulAlice, ulEvade, ulFlagB); err != nil {
		t.Fatal(err)
	}
	cur := scoring.CurrentMission([]string{ulTrigger, ulEvade}, ulRanked(), func(id string) bool { return f.rst.IsSolved(ulAlice, id) })
	if !f.lane.IsOpen(ulAlice) || cur != "" || !f.ranked.Finished(ulAlice) {
		t.Fatalf("open %v, current %q, finished %v: want open exactly when current is empty", f.lane.IsOpen(ulAlice), cur, f.ranked.Finished(ulAlice))
	}
	for _, u := range []string{"bob", "Not A Seat", ""} {
		if f.lane.IsOpen(u) {
			t.Fatalf("open for %q", u)
		}
	}
	var nilLane *scoring.Unranked
	if nilLane.IsOpen(ulAlice) {
		t.Fatal("a nil lane is open")
	}
}

// Invariant 2: while the lane is closed every entry refuses and writes nothing.
func TestUnranked_ClosedEntriesWriteNothing(t *testing.T) {
	f := newUL(t, t.TempDir())
	if _, err := f.ranked.OnRuleFire(ulAlice, ulR1); err != nil { // half of the ranked lane
		t.Fatal(err)
	}
	ctx := context.Background()
	calls := map[string]error{}
	_, calls["RecordRuleFire"] = f.lane.RecordRuleFire(ulAlice, ulRU, 1)
	_, calls["OnRuleFire"] = f.lane.OnRuleFire(ulAlice, ulShared)
	_, calls["TaintOnOverflow"] = f.lane.TaintOnOverflow(ulAlice, ulShared)
	_, calls["SubmitEvade"] = f.lane.SubmitEvade(ulAlice, ulUEvade, ulFlagV)
	_, calls["ReceiveExfil"] = f.lane.ReceiveExfil(ulAlice, ulUEvade, ulFlagV)
	_, calls["SubmitAnswer"] = f.lane.SubmitAnswer(ctx, ulAlice, ulUEvade, "q", "x")
	_, calls["RevealHint"] = f.lane.RevealHint(ulAlice, ulUTrig, 1)
	calls["ResetDirty"] = f.lane.ResetDirty(ulAlice, ulUEvade)
	calls["SetStepCheck"] = f.lane.SetStepCheck(ulAlice, ulUTrig, 0, true)
	for name, err := range calls {
		if !errors.Is(err, scoring.ErrUnrankedClosed) {
			t.Errorf("%s on a closed lane: %v, want ErrUnrankedClosed", name, err)
		}
	}
	if p := f.lane.Progress(ulAlice); !ulEmpty(p) || f.us.SolvedCount() != 0 {
		t.Fatalf("the closed lane's Store holds %+v (%d solves)", p, f.us.SolvedCount())
	}
	if len(f.lane.HintViews(ulAlice)) != 0 {
		t.Fatal("hint views of a closed lane")
	}
	// the detail's reads answer as for an empty Store
	rows, err := f.lane.AnswerAttempts(ulAlice, ulUEvade)
	if len(f.lane.StepChecks(ulAlice)) != 0 || f.lane.HasExfilAny(ulAlice, ulUEvade) || f.lane.HasExpectedRuleFire(ulAlice, ulUEvade) ||
		len(f.lane.DirtyRules(ulAlice, ulUEvade)) != 0 || len(f.lane.RecentFiresMatching(ulAlice, []string{ulRU}, 1, 60)) != 0 || len(rows) != 0 || err != nil {
		t.Fatalf("a read of a closed lane is not empty (attempts %v, %v)", rows, err)
	}
}

// ADR-0057 S7c: the step tick and the detail's reads are the lane's Store's, and only for an
// open lane; the ranked Store does not move.
func TestUnranked_StepCheckAndReadsAreTheLanes(t *testing.T) {
	f := newUL(t, t.TempDir())
	f.finishRanked(t, ulAlice)

	if err := f.lane.SetStepCheck(ulAlice, ulUTrig, 1, true); err != nil {
		t.Fatal(err)
	}
	if err := f.lane.SetStepCheck(ulAlice, ulTrigger, 0, true); !errors.Is(err, scoring.ErrUnknownChallenge) {
		t.Fatalf("a tick of a ranked challenge through the lane: %v, want ErrUnknownChallenge", err)
	}
	if err := f.lane.SetStepCheck(ulAlice, ulUTrig, -1, true); err == nil {
		t.Fatal("a negative step index was recorded")
	}
	if got := f.lane.StepChecks(ulAlice); len(got) != 1 || len(got[ulUTrig]) != 1 || got[ulUTrig][0] != 1 {
		t.Fatalf("the lane's ticks %v, want %s: [1]", got, ulUTrig)
	}
	if got := f.rst.StepChecks(ulAlice); len(got) != 0 {
		t.Fatalf("a tick on the lane reached the ranked Store: %v", got)
	}
	if err := f.lane.SetStepCheck(ulAlice, ulUTrig, 1, false); err != nil {
		t.Fatal(err)
	}
	if got := f.lane.StepChecks(ulAlice); len(got[ulUTrig]) != 0 {
		t.Fatalf("the cleared tick is still there: %v", got)
	}

	// the lane's trigger solved, a taint and a receipt on the lane's evade: the lane's reads
	if _, err := f.lane.OnRuleFire(ulAlice, ulRU); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lane.OnRuleFire(ulAlice, ulShared); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lane.ReceiveExfil(ulAlice, ulUEvade, ulFlagV); err != nil {
		t.Fatal(err)
	}
	if d := f.lane.DirtyRules(ulAlice, ulUEvade); len(d) != 1 || d[0] != ulShared {
		t.Fatalf("the lane's taint %v, want [%s]", d, ulShared)
	}
	if !f.lane.HasExfilAny(ulAlice, ulUEvade) {
		t.Fatal("the lane's receipt is not read")
	}
	if f.rst.HasExfilAny(ulAlice, ulUEvade) || len(f.rst.DirtyRules(ulAlice, ulEvade)) != 0 {
		t.Fatal("the lane's receipt or taint is in the ranked Store")
	}
	if rows, err := f.lane.AnswerAttempts(ulAlice, ulUEvade); err != nil || len(rows) != 0 {
		t.Fatalf("attempts of a challenge with no question: %v %v", rows, err)
	}
}

// The lane grades on its own catalog, order and Store; the hint costs 0; the ranked
// Store does not move.
func TestUnranked_OpenLaneGradesOnItsOwnStore(t *testing.T) {
	f := newUL(t, t.TempDir())
	f.finishRanked(t, ulAlice)
	before := f.rst.Snapshot()

	if n, err := f.lane.RevealHint(ulAlice, ulUTrig, 1); err != nil || !n {
		t.Fatalf("hint: %v %v", n, err)
	}
	if out, err := f.lane.OnRuleFire(ulAlice, ulRU); err != nil || len(out.Results) != 1 || !out.Results[0].Newly {
		t.Fatalf("trigger solve: %+v %v", out, err)
	}
	// the lane's current is now the unranked evade: a fire of the rule it forbids
	// taints it there, and nothing ranked
	if _, err := f.lane.OnRuleFire(ulAlice, ulShared); err != nil {
		t.Fatal(err)
	}
	p := f.lane.Progress(ulAlice)
	if p.Current != ulUEvade || len(p.Dirty[ulUEvade]) != 1 || p.Solved[ulUTrig].String() == "" || len(p.Hints[ulUTrig]) != 1 {
		t.Fatalf("progress %+v", p)
	}
	if p.Score != scoring.DefaultPointsPerSolve {
		t.Fatalf("score %d with one solve and one hint: want %d (hints cost 0)", p.Score, scoring.DefaultPointsPerSolve)
	}
	for idx := 1; idx <= 4; idx++ {
		if c := f.lane.HintPenaltyFor(idx); c != 0 {
			t.Fatalf("hint %d costs %d, want 0", idx, c)
		}
	}
	// the dirty evade is refused, reset, exfil, then solved
	if out, _ := f.lane.SubmitEvade(ulAlice, ulUEvade, ulFlagV); out.Status != scoring.EvadeForbiddenFired {
		t.Fatalf("dirty evade: %+v", out)
	}
	if err := f.lane.ResetDirty(ulAlice, ulUEvade); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lane.ReceiveExfil(ulAlice, ulUEvade, ulFlagV); err != nil {
		t.Fatal(err)
	}
	if out, err := f.lane.SubmitEvade(ulAlice, ulUEvade, ulFlagV); err != nil || out.Status != scoring.EvadeSolved {
		t.Fatalf("clean evade: %+v %v", out, err)
	}
	after := f.rst.Snapshot()
	if len(before.Solved) != len(after.Solved) || len(f.rst.DirtyRules(ulAlice, ulEvade)) != 0 || len(f.rst.HintViews(ulAlice)) != 0 {
		t.Fatal("the ranked Store moved while the lane was played")
	}
	for k, at := range before.Solved {
		if after.Solved[k].String() != at.String() {
			t.Fatalf("ranked solve %v moved", k)
		}
	}
	if f.lane.Progress(ulAlice).Current != "" {
		t.Fatal("the lane is not finished")
	}
}

// The lane's sweeper solves only for a participant whose lane is open.
func TestUnranked_SweepSkipsAClosedLane(t *testing.T) {
	dir := t.TempDir()
	f := newUL(t, dir)
	f.finishRanked(t, ulAlice)
	if _, err := f.lane.ReceiveExfil(ulAlice, ulUEvade, ulFlagV); err != nil {
		t.Fatal(err)
	}
	f.rst.Close()
	f.us.Close()

	// the same unranked Store under a ranked Store in which alice has solved nothing
	// (another story's ranked lane, or a wiped one): her receipt must not be solved
	other := t.TempDir()
	rst, err := store.Open(filepath.Join(other, "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer rst.Close()
	ranked := scoring.New(ulRanked(), rst, nil).WithOrder([]string{ulTrigger, ulEvade})
	us, err := scoring.OpenUnrankedStore(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer us.Close()
	lane, err := scoring.NewUnranked(ulLaneCat(), []string{ulUTrig, ulUEvade}, us)
	if err != nil {
		t.Fatal(err)
	}
	if err := lane.Attach(ranked); err != nil {
		t.Fatal(err)
	}
	solved := 0
	sw := lane.Sweeper(time.Hour, nil, func(scoring.SweepResult) { solved++ })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sw.Run(ctx) // one pass
	if solved != 0 || us.SolvedCount() != 0 {
		t.Fatalf("the sweeper solved %d for a closed lane", solved)
	}
	// open it: the same receipt is solved
	if _, err := ranked.OnRuleFire(ulAlice, ulR1); err != nil {
		t.Fatal(err)
	}
	if _, err := ranked.SubmitEvade(ulAlice, ulEvade, ulFlagB); err != nil {
		t.Fatal(err)
	}
	sw.Run(ctx)
	if solved != 1 || us.SolvedCount() != 1 {
		t.Fatalf("the sweeper solved %d for an open lane, want 1", solved)
	}
}

// The lane's state is in its file: a restart (new Stores, new Graders) keeps it, and
// the lane stays open (the ranked solves are in theirs).
func TestUnranked_SurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	f := newUL(t, dir)
	f.finishRanked(t, ulAlice)
	if _, err := f.lane.OnRuleFire(ulAlice, ulRU); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lane.RevealHint(ulAlice, ulUTrig, 1); err != nil {
		t.Fatal(err)
	}
	want := f.lane.Progress(ulAlice)
	f.rst.Close()
	f.us.Close()

	g := newUL(t, dir)
	if !g.lane.IsOpen(ulAlice) {
		t.Fatal("the lane closed across a restart")
	}
	got := g.lane.Progress(ulAlice)
	if got.Solved[ulUTrig].String() != want.Solved[ulUTrig].String() || len(got.Hints[ulUTrig]) != 1 || got.Current != want.Current {
		t.Fatalf("after the restart %+v, before %+v", got, want)
	}
}

// Reset wipes the lane's Store whether or not the lane is open.
func TestUnranked_ResetWipesTheLane(t *testing.T) {
	f := newUL(t, t.TempDir())
	f.finishRanked(t, ulAlice)
	if _, err := f.lane.OnRuleFire(ulAlice, ulRU); err != nil {
		t.Fatal(err)
	}
	if n, err := f.lane.Reset(); err != nil || n != 1 {
		t.Fatalf("reset: %d %v", n, err)
	}
	if p := f.lane.Progress(ulAlice); len(p.Solved) != 0 {
		t.Fatalf("after reset %+v", p)
	}
}

func TestUnranked_WiringRefusals(t *testing.T) {
	dir := t.TempDir()
	if _, err := scoring.OpenUnrankedStore(filepath.Join(dir, "other.db")); err == nil {
		t.Fatal("a store file of another name was opened")
	}
	us, err := scoring.OpenUnrankedStore(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer us.Close()
	type laneInput struct {
		name  string
		cat   catalog.Catalog
		order []string
		us    *scoring.UnrankedStore
	}
	for _, c := range []laneInput{
		{"no store", ulLaneCat(), []string{ulUTrig, ulUEvade}, nil},
		{"no challenge", catalog.Catalog{}, nil, us},
		{"an order shorter", ulLaneCat(), []string{ulUTrig}, us},
		{"an id twice", ulLaneCat(), []string{ulUTrig, ulUTrig}, us},
		{"an id not in the catalog", ulLaneCat(), []string{ulUTrig, "99-z"}, us},
	} {
		if _, err := scoring.NewUnranked(c.cat, c.order, c.us); err == nil {
			t.Errorf("%s: NewUnranked accepted it", c.name)
		}
	}
	rst, err := store.Open(filepath.Join(dir, "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer rst.Close()
	shared := ulRanked()
	shared[ulUTrig] = catalog.Challenge{ID: ulUTrig, Type: catalog.TypeTrigger}
	type rankedInput struct {
		name string
		g    *scoring.Grader
	}
	for _, c := range []rankedInput{
		{"a nil ranked Grader", nil},
		{"an empty ranked lane", scoring.New(catalog.Catalog{}, rst, nil)},
		{"a challenge in both lanes", scoring.New(shared, rst, nil)},
	} {
		lane, err := scoring.NewUnranked(ulLaneCat(), []string{ulUTrig, ulUEvade}, us)
		if err != nil {
			t.Fatal(err)
		}
		if err := lane.Attach(c.g); err == nil {
			t.Errorf("%s: Attach accepted it", c.name)
		}
		if lane.IsOpen(ulAlice) || lane.Sweeper(time.Second, nil, nil) != nil {
			t.Errorf("%s: an unattached lane is open or sweeps", c.name)
		}
	}
	lane, _ := scoring.NewUnranked(ulLaneCat(), []string{ulUTrig, ulUEvade}, us)
	ranked := scoring.New(ulRanked(), rst, nil)
	if err := lane.Attach(ranked); err != nil {
		t.Fatal(err)
	}
	if err := lane.Attach(ranked); err == nil {
		t.Fatal("a second Attach was accepted")
	}
}

// ADR-0058 addendum 2 V5a 9: the lane's Tally applies no deadline, whatever the lane's
// freeze_log holds (a row put there by hand), while the ranked Grader the lane was
// attached to (scoring.New, as internal/scoreboard/server.go builds it) still applies
// its Store's F: Attach marks the lane's Grader only.
func TestUnranked_V5a_9_TheLaneHasNoDeadline(t *testing.T) {
	dir := t.TempDir()
	f0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) // before every solve (the clock is 12-03)
	lst, err := store.Open(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lst.SetFreeze(&f0, "admin@ctf.local", f0); err != nil {
		t.Fatal(err)
	}
	lst.Close()
	f := newUL(t, dir)
	if _, _, err := f.rst.SetFreeze(&f0, "admin@ctf.local", f0); err != nil {
		t.Fatal(err)
	}
	f.finishRanked(t, ulAlice)
	if _, err := f.lane.OnRuleFire(ulAlice, ulRU); err != nil {
		t.Fatal(err)
	}
	if p := f.lane.Progress(ulAlice); len(p.Solved) != 1 || p.Score != scoring.DefaultPointsPerSolve {
		t.Fatalf("lane progress %+v: want the solve after the lane's F counted (score %d)", p, scoring.DefaultPointsPerSolve)
	}
	tl := f.ranked.Tally()
	if at, ok := tl.Deadline(); !ok || !at.Equal(f0) {
		t.Fatalf("the ranked Tally's deadline = (%v, %v), want %v", at, ok, f0)
	}
	if st := tl.Standing(ulAlice); st.Solved != 0 || st.Score != 0 {
		t.Fatalf("the ranked Tally counts solves after F: %+v", st)
	}
	if !f.lane.IsOpen(ulAlice) {
		t.Fatal("the lane's open condition is a record, not cut by F")
	}
}
