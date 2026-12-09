package scoring

import (
	"time"

	"github.com/Qfour/falco-ctf-app/internal/store"
)

// HintCharge is what one opened hint does to the score (ADR-0058 addendum 1 D7′).
type HintCharge int

const (
	// HintBilled: the hint costs its schedule value. It is the zero value, so a
	// charge nobody decided is billed (fail-closed).
	HintBilled HintCharge = iota
	// HintFree: the hint costs 0 (a NoHintPenalty challenge, or opened strictly
	// after the participant's own solve of the challenge).
	HintFree
	// HintNotCounted: the hint is outside the score (its challenge is not in the
	// catalog's scope).
	HintNotCounted
)

// HintCase is one hint as HintCost reads it: the record as stored (challenge,
// index, time, after_solve), the solve of its (user, challenge), if any, and
// the deadline F of ADR-0058 D6 (the zero Cutoff: none, so nothing is cut off).
type HintCase struct {
	Hint   store.HintView
	Solve  store.SolveTime
	Solved bool
	Cutoff store.Cutoff
}

// HintCost is the ONE rule of what a hint costs (ADR-0058 addendum 1 D7′). The
// score (UserScore, over the stored records) and the displayed price
// (RevealCost, over the record an open would write now) both call it, so the
// screen and the score cannot disagree.
//
//   - challenge not in the catalog  -> HintNotCounted, 0
//   - challenge is NoHintPenalty    -> HintFree, 0
//   - a deadline F, and the hint's time parses and is strictly after F
//     (store.Cutoff.CountsHint)     -> HintNotCounted, 0
//   - after_solve is exactly 1, the challenge has a solve that F counts
//     (store.Cutoff.CountsSolve: at or before F, parsed), and the hint's time is
//     strictly after the solve's (both parse) -> HintFree, 0
//   - anything else                 -> HintBilled, the schedule's value for the index
//
// Every missing condition bills: after_solve 0 or any value other than 1, no
// solve, a solve after F or one whose time does not parse while F is set, a
// time that does not parse (either side; an unparsed hint time counts as before
// F), the same instant, a hint before the solve (a clock that went back). Without
// F the result is the one before the deadline existed. The time condition only keeps a
// skewed clock from making a hint free; the time alone never does.
// store.HintTime.StrictlyAfter carries that (it is false when either time does
// not parse), never SolveTime.Compare (unparsed is "later" there).
func (g *Grader) HintCost(c HintCase) (HintCharge, int) {
	ch, ok := g.cat[c.Hint.Challenge]
	if !ok {
		return HintNotCounted, 0
	}
	if ch.NoHintPenalty {
		return HintFree, 0
	}
	if !c.Cutoff.CountsHint(c.Hint.At) {
		return HintNotCounted, 0
	}
	if c.Hint.AfterSolve == 1 && c.Solved && c.Cutoff.CountsSolve(c.Solve) && c.Hint.At.StrictlyAfter(c.Solve) {
		return HintFree, 0
	}
	return HintBilled, g.points.normalise().penaltyFor(c.Hint.HintIdx)
}

// RevealCost is what opening hint idx of cid would cost user now: HintCost of
// the record an open at this instant would write (store.HintViewIfOpened, the
// store's one decision of after_solve, at = the Grader's clock now), with no
// deadline, like UserScore (E2 wires F to both). It is the api's hints.penalty
// for the next hint; idx < 1 (nothing left to open) is the schedule's 0.
// Tally.RevealCost replaces it with the Tally's F; E2b removes this one.
func (g *Grader) RevealCost(user, cid string, idx int) int {
	h, solve, solved := g.store.HintViewIfOpened(user, cid, idx, g.now().UTC().Format(time.RFC3339Nano))
	_, cost := g.HintCost(HintCase{Hint: h, Solve: solve, Solved: solved})
	return cost
}
