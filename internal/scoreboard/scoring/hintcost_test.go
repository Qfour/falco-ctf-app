package scoring_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// ADR-0058 addendum 1 D7′ (V6): the one rule of a hint's cost. The clock is fixed;
// the times are text, as the store holds them.

const (
	hcSolve  = "2026-12-10T10:00:00Z"
	hcBefore = "2026-12-10T09:59:59Z"
	hcAfter  = "2026-12-10T10:00:01Z"
)

func hcCatalog() catalog.Catalog {
	return catalog.Catalog{
		"01-trigger":  catalog.Challenge{ID: "01-trigger", Type: "trigger"},
		"00-tutorial": catalog.Challenge{ID: "00-tutorial", Type: "trigger", NoHintPenalty: true},
	}
}

func hcPolicy() scoring.PointsPolicy {
	return scoring.PointsPolicy{PerSolve: 100, HintPenalties: []int{10, 30, 50}}
}

func hcHint(cid string, idx int, at string, afterSolve int64) store.HintView {
	return store.HintView{User: "alice", Challenge: cid, HintIdx: idx, At: store.ParseHintTime(at), AfterSolve: afterSolve}
}

func TestHintCost_V6(t *testing.T) {
	g := scoring.New(hcCatalog(), newFakeStore(), fixedClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))).WithPoints(hcPolicy())
	solve := store.ParseSolveTime(hcSolve)
	cases := []struct {
		name   string
		c      scoring.HintCase
		charge scoring.HintCharge
		cost   int
	}{
		// 1: opened before the solve (the store wrote after_solve 0).
		{"1 opened before the solve -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 2, hcBefore, 0), Solve: solve, Solved: true}, scoring.HintBilled, 30},
		{"1 opened, never solved -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 2, hcBefore, 0)}, scoring.HintBilled, 30},
		// 2: opened after the solve.
		{"2 opened after the solve -> free", scoring.HintCase{Hint: hcHint("01-trigger", 2, hcAfter, 1), Solve: solve, Solved: true}, scoring.HintFree, 0},
		{"2 opened after the solve, index past the schedule -> free", scoring.HintCase{Hint: hcHint("01-trigger", 4, hcAfter, 1), Solve: solve, Solved: true}, scoring.HintFree, 0},
		// 3 and 4 are on the record set (TestUserScore_V6_*), below.
		// 5: the same instant.
		{"5 after_solve 1, hint.at == solve.at -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 1, hcSolve, 1), Solve: solve, Solved: true}, scoring.HintBilled, 10},
		{"5 after_solve 1, the same instant in another spelling -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 1, "2026-12-10T19:00:00+09:00", 1), Solve: solve, Solved: true}, scoring.HintBilled, 10},
		// 6: the clock went back.
		{"6 after_solve 1, hint.at < solve.at -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 3, hcBefore, 1), Solve: solve, Solved: true}, scoring.HintBilled, 50},
		// 7: the hint's time does not parse. Without F only: F (counted before F) is E1's case.
		{"7 hint.at does not parse -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 1, "not-a-time", 1), Solve: solve, Solved: true}, scoring.HintBilled, 10},
		{"7 hint.at empty -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 1, "", 1), Solve: solve, Solved: true}, scoring.HintBilled, 10},
		// 8: the solve's time does not parse.
		{"8 solve.at does not parse -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 2, hcAfter, 1), Solve: store.ParseSolveTime("garbage"), Solved: true}, scoring.HintBilled, 30},
		// 9 (solve after F) and 10 (hint after F, F removed, F moved later) need the
		// deadline F: ADR-0058 D6, added with the cut-off in PR E1.
		// 11: NoHintPenalty, whatever the record says.
		{"11 NoHintPenalty, before any solve -> free", scoring.HintCase{Hint: hcHint("00-tutorial", 3, hcBefore, 0)}, scoring.HintFree, 0},
		{"11 NoHintPenalty, time does not parse -> free", scoring.HintCase{Hint: hcHint("00-tutorial", 1, "x", 7)}, scoring.HintFree, 0},
		// 12: outside the catalog's scope.
		{"12 challenge outside the scope -> not counted", scoring.HintCase{Hint: hcHint("99-removed", 1, hcAfter, 0)}, scoring.HintNotCounted, 0},
		{"12 outside the scope, after a solve -> not counted", scoring.HintCase{Hint: hcHint("99-removed", 2, hcAfter, 1), Solve: solve, Solved: true}, scoring.HintNotCounted, 0},
		// 13: after_solve neither 0 nor 1.
		{"13 after_solve 2 -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 1, hcAfter, 2), Solve: solve, Solved: true}, scoring.HintBilled, 10},
		{"13 after_solve -1 -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 1, hcAfter, -1), Solve: solve, Solved: true}, scoring.HintBilled, 10},
		// The record says after the solve, but the challenge has none (a reset).
		{"after_solve 1 with no solve -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 2, hcAfter, 1)}, scoring.HintBilled, 30},
		// Time alone never frees a hint.
		{"after_solve 0 with a time after the solve -> billed", scoring.HintCase{Hint: hcHint("01-trigger", 2, hcAfter, 0), Solve: solve, Solved: true}, scoring.HintBilled, 30},
		// The zero case (nothing known) bills.
		{"the zero HintCase of a catalog challenge -> billed", scoring.HintCase{Hint: store.HintView{Challenge: "01-trigger", HintIdx: 1}}, scoring.HintBilled, 10},
	}
	for _, c := range cases {
		charge, cost := g.HintCost(c.c)
		if charge != c.charge || cost != c.cost {
			t.Errorf("%s: HintCost = (%d, %d), want (%d, %d)", c.name, charge, cost, c.charge, c.cost)
		}
	}
	var zero scoring.HintCharge
	if zero != scoring.HintBilled {
		t.Error("the zero HintCharge must be HintBilled (an undecided charge bills)")
	}
}

// V6 cases 3 and 4 on the records UserScore reads, with the real store writing
// after_solve (RecordHintView under the lock MarkSolved holds).
func TestUserScore_V6_RealStore(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	g := scoring.New(hcCatalog(), st, fixedClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))).WithPoints(hcPolicy())
	open := func(user, cid string, idx int, at string) {
		t.Helper()
		if _, err := st.RecordHintView(user, cid, idx, at); err != nil {
			t.Fatal(err)
		}
	}
	solve := func(user, cid string) {
		t.Helper()
		if _, err := st.MarkSolved(user, cid, hcSolve); err != nil {
			t.Fatal(err)
		}
	}

	// 3: HINT1 before the solve, HINT2 after: only HINT1 (10) is billed.
	open("alice", "01-trigger", 1, hcBefore)
	solve("alice", "01-trigger")
	open("alice", "01-trigger", 2, hcAfter)
	if got := g.UserScore("alice", 1); got != 90 {
		t.Errorf("3: score = %d, want 90 (HINT1 billed, HINT2 free)", got)
	}

	// 4: opened before the solve and again after it: the first record stays, billed.
	open("bob", "01-trigger", 1, hcBefore)
	open("bob", "01-trigger", 2, hcBefore)
	solve("bob", "01-trigger")
	open("bob", "01-trigger", 2, hcAfter) // re-open: no new record
	if got := g.UserScore("bob", 1); got != 60 {
		t.Errorf("4: score = %d, want 60 (both opened before the solve stay billed)", got)
	}

	// 1 and 2 through the store, and the restart keeps them (the value is stored).
	open("carol", "01-trigger", 1, hcBefore)
	if got := g.UserScore("carol", 1); got != 90 {
		t.Errorf("1: score = %d, want 90", got)
	}
	solve("dave", "01-trigger")
	open("dave", "01-trigger", 1, hcAfter)
	open("dave", "01-trigger", 2, hcAfter)
	open("dave", "01-trigger", 3, hcAfter)
	if got := g.UserScore("dave", 1); got != 100 {
		t.Errorf("2: score = %d, want 100", got)
	}
	// 6 through the store: after_solve is 1 but the clock went back.
	solve("erin", "01-trigger")
	open("erin", "01-trigger", 1, hcBefore)
	if got := g.UserScore("erin", 1); got != 90 {
		t.Errorf("6: score = %d, want 90 (a time before the solve bills)", got)
	}
}

// RevealCost is HintCost over the record an open would write now. The clock is
// the Grader's; the solve is the store's.
func TestRevealCost(t *testing.T) {
	s := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		now    time.Time
		solved bool
		cid    string
		idx    int
		want   int
	}{
		{"unsolved -> the schedule", s.Add(time.Hour), false, "01-trigger", 2, 30},
		{"solved, now after the solve -> 0", s.Add(time.Nanosecond), true, "01-trigger", 2, 0},
		{"solved, now == the solve -> the schedule", s, true, "01-trigger", 2, 30},
		{"solved, now before the solve (clock back) -> the schedule", s.Add(-time.Second), true, "01-trigger", 3, 50},
		{"NoHintPenalty, unsolved -> 0", s, false, "00-tutorial", 1, 0},
		{"outside the scope -> 0", s, false, "99-removed", 1, 0},
		{"nothing left to open (idx 0) -> 0", s, false, "01-trigger", 0, 0},
	}
	for _, c := range cases {
		fs := newFakeStore()
		if c.solved {
			fs.solved[key("alice", c.cid)] = hcSolve
		}
		g := scoring.New(hcCatalog(), fs, fixedClock(c.now)).WithPoints(hcPolicy())
		if got := g.RevealCost("alice", c.cid, c.idx); got != c.want {
			t.Errorf("%s: RevealCost = %d, want %d", c.name, got, c.want)
		}
	}
}

// The displayed price equals what the score loses when the hint is opened at
// that instant (the store's write, the Grader's read): the scoring half of V9.
func TestRevealCost_EqualsTheScoreDelta(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	g := scoring.New(hcCatalog(), st, func() time.Time { return now }).WithPoints(hcPolicy())
	if _, err := st.MarkSolved("alice", "01-trigger", hcSolve); err != nil {
		t.Fatal(err)
	}
	// alice: solved, opened after (0, 0), then at the solve's instant (50); bob:
	// unsolved (10, 30), then a NoHintPenalty challenge (0).
	steps := []struct {
		user, cid string
		idx       int
		at        time.Time
		want      int
	}{
		{"alice", "01-trigger", 1, now, 0},
		{"alice", "01-trigger", 2, now.Add(time.Second), 0},
		{"bob", "01-trigger", 1, now, 10},
		{"bob", "01-trigger", 2, now.Add(time.Second), 30},
		{"bob", "00-tutorial", 1, now.Add(2 * time.Second), 0},
		{"alice", "01-trigger", 3, time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), 50},
	}
	for _, s := range steps {
		now = s.at
		cost := g.RevealCost(s.user, s.cid, s.idx)
		if cost != s.want {
			t.Errorf("%s %s #%d: shown %d, want %d", s.user, s.cid, s.idx, cost, s.want)
		}
		before := g.UserScore(s.user, 3)
		if _, err := st.RecordHintView(s.user, s.cid, s.idx, now.UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		if after := g.UserScore(s.user, 3); before-after != cost {
			t.Errorf("%s %s #%d: shown %d, the score moved %d -> %d", s.user, s.cid, s.idx, cost, before, after)
		}
	}
}
