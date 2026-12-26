package scoring

import (
	"maps"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/store"
)

// Tally is the one owner of the deadline cut (ADR-0058 D6, addendum 2 (1)): a
// copy of the Store taken under one lock (the solves, the hint records, the
// deadline F), from which the three rank keys, the displayed hint price and F
// all come. Take it once per request (Grader.Tally) and use it for everything
// that request ranks or scores, so no two keys are cut with different F or at
// different moments. A change of F after Tally does not change its values.
//
// Its fields are unexported and only Grader.Tally sets the mark: the zero value
// or a composite literal panics in every method instead of answering "no
// deadline" (fail-closed; a caller cannot build a Tally that skips F).
type Tally struct {
	g      *Grader
	cut    store.Cutoff
	snap   store.Snapshot
	solves map[string][]store.SolveTime // user -> solves of challenges in g's catalog, uncut
	issued bool
}

// Standing is one participant's rank keys (ADR-0058 D1, D2), all three cut by
// the same deadline: Solved counts the solves of the catalog's challenges that
// F counts (store.Cutoff.CountsSolve), Score is ComputeScore over that count and
// the hints HintCost bills under F, Completed is the latest counted solve (the
// zero SolveTime when Solved is 0).
type Standing struct {
	Solved    int
	Score     int
	Completed store.SolveTime
}

// Records is the uncut record (D6: "the record's display is live"): display
// names, avatars, event counts and every solve row, as the Tally's copy holds
// them. The caller may change the maps; the Tally does not see it.
type Records struct {
	Solved        map[store.SolveKey]store.SolveTime
	EventsPerUser map[string]int
	DisplayNames  map[string]string
	Avatars       map[string]string
}

// Tally copies the Store under one lock and takes its deadline in effect,
// except on the unranked lane's Grader, whose Tally applies none (addendum 2 (3)).
func (g *Grader) Tally() Tally {
	snap := g.store.Snapshot()
	cut := snap.Freeze
	if g.noDeadline {
		cut = store.Cutoff{}
	}
	snap.Freeze = store.Cutoff{} // read only through cut
	solves := make(map[string][]store.SolveTime)
	for k, at := range snap.Solved {
		if _, ok := g.cat[k.Challenge]; ok {
			solves[k.User] = append(solves[k.User], at)
		}
	}
	return Tally{g: g, cut: cut, snap: snap, solves: solves, issued: true}
}

func (t Tally) must() {
	if !t.issued || t.g == nil {
		panic("scoring: a Tally not taken by Grader.Tally")
	}
}

// Standing is user's rank keys under this Tally's deadline.
func (t Tally) Standing(user string) Standing {
	t.must()
	var st Standing
	for _, at := range t.solves[user] {
		if !t.cut.CountsSolve(at) {
			continue
		}
		// The latest instant; of two at the same instant (or both unparsed) the
		// larger text, so it does not depend on the map's order. The api's
		// computeLeaderboard has the same rule until E2b removes it from there.
		if c := at.Compare(st.Completed); st.Solved == 0 || c > 0 || (c == 0 && at.String() > st.Completed.String()) {
			st.Completed = at
		}
		st.Solved++
	}
	var billed []int
	for _, h := range t.snap.HintRecords[user] {
		solve, solved := t.snap.Solved[store.SolveKey{User: user, Challenge: h.Challenge}]
		if charge, _ := t.g.HintCost(HintCase{Hint: h, Solve: solve, Solved: solved, Cutoff: t.cut}); charge == HintBilled {
			billed = append(billed, h.HintIdx)
		}
	}
	st.Score = ComputeScore(t.g.points, st.Solved, billed)
	return st
}

// RevealCost is what opening hint idx of cid would cost user now (addendum 2
// (2)): HintCost of the record an open at the Grader's clock now would write
// (store.HintViewIfOpened, the store's one decision of after_solve), under this
// Tally's F, so 0 once now is after F. idx < 1 is the schedule's 0.
func (t Tally) RevealCost(user, cid string, idx int) int {
	t.must()
	h, solve, solved := t.g.store.HintViewIfOpened(user, cid, idx, t.g.now().UTC().Format(time.RFC3339Nano))
	_, cost := t.g.HintCost(HintCase{Hint: h, Solve: solve, Solved: solved, Cutoff: t.cut})
	return cost
}

// Deadline is this Tally's F and whether there is one (a responses' frozen_at).
func (t Tally) Deadline() (time.Time, bool) {
	t.must()
	return t.cut.At()
}

// Records is a copy of the uncut record of this Tally.
func (t Tally) Records() Records {
	t.must()
	return Records{
		Solved:        maps.Clone(t.snap.Solved),
		EventsPerUser: maps.Clone(t.snap.EventsPerUser),
		DisplayNames:  maps.Clone(t.snap.DisplayNames),
		Avatars:       maps.Clone(t.snap.Avatars),
	}
}
