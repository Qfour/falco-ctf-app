package api

// Fix B-L2 (ADR-0057 amendment 7 (6)): the admin reset's order of the two Stores,
// resetInOrder, on fakes. A write of the lane that lands between the first wipe of the lane
// and the wipe of the ranked Store (the lane is still open then) is wiped by the second pass;
// a failure stops the later steps.

import (
	"errors"
	"slices"
	"testing"
)

// resetFake is the two Stores as counters of rows, and the calls made, in order.
type resetFake struct {
	laneRows, rankedRows int
	calls                []string
	laneCalls            int
	laneErrAt            int // the lane wipe that fails (1 or 2; 0 = none)
	rankedErr            error
	// raceWrite: a write of the lane lands while the ranked Store is being wiped.
	raceWrite bool
}

func (f *resetFake) wipeLane() (int, error) {
	f.calls = append(f.calls, "lane")
	f.laneCalls++
	if f.laneCalls == f.laneErrAt {
		return 0, errors.New("lane store: disk I/O error")
	}
	n := f.laneRows
	f.laneRows = 0
	return n, nil
}

func (f *resetFake) wipeRanked() (int, error) {
	f.calls = append(f.calls, "ranked")
	if f.raceWrite {
		f.laneRows++
	}
	if f.rankedErr != nil {
		return 0, f.rankedErr
	}
	n := f.rankedRows
	f.rankedRows = 0
	return n, nil
}

func TestResetInOrder(t *testing.T) {
	t.Run("the lane, the ranked store, the lane again; a racing lane write is wiped", func(t *testing.T) {
		f := &resetFake{laneRows: 2, rankedRows: 5, raceWrite: true}
		ranked, lane, err := resetInOrder(f.wipeLane, f.wipeRanked)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"lane", "ranked", "lane"}; !slices.Equal(f.calls, want) {
			t.Fatalf("calls %v, want %v", f.calls, want)
		}
		if f.laneRows != 0 || f.rankedRows != 0 {
			t.Fatalf("after the reset: %d lane row(s), %d ranked row(s); want none (the write between the wipes is the second pass's)", f.laneRows, f.rankedRows)
		}
		if ranked != 5 || lane != 3 {
			t.Fatalf("counts ranked %d lane %d, want 5 and 3 (both passes of the lane)", ranked, lane)
		}
	})
	t.Run("the first lane wipe fails: nothing else is wiped", func(t *testing.T) {
		f := &resetFake{laneRows: 2, rankedRows: 5, laneErrAt: 1}
		if _, _, err := resetInOrder(f.wipeLane, f.wipeRanked); err == nil {
			t.Fatal("no error")
		}
		if !slices.Equal(f.calls, []string{"lane"}) || f.rankedRows != 5 {
			t.Fatalf("calls %v, ranked rows %d: the ranked store was touched after the lane failed", f.calls, f.rankedRows)
		}
	})
	t.Run("the ranked wipe fails: the lane is empty, no second pass", func(t *testing.T) {
		f := &resetFake{laneRows: 2, rankedRows: 5, rankedErr: errors.New("ranked store: disk I/O error")}
		if _, _, err := resetInOrder(f.wipeLane, f.wipeRanked); err == nil {
			t.Fatal("no error")
		}
		if !slices.Equal(f.calls, []string{"lane", "ranked"}) || f.laneRows != 0 {
			t.Fatalf("calls %v, lane rows %d", f.calls, f.laneRows)
		}
	})
	t.Run("the second lane wipe fails: an error (a retry wipes it)", func(t *testing.T) {
		f := &resetFake{laneRows: 2, rankedRows: 5, laneErrAt: 2, raceWrite: true}
		if _, _, err := resetInOrder(f.wipeLane, f.wipeRanked); err == nil {
			t.Fatal("a failed second pass was read as a clean reset")
		}
		if !slices.Equal(f.calls, []string{"lane", "ranked", "lane"}) {
			t.Fatalf("calls %v", f.calls)
		}
	})
}
