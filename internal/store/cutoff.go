package store

import "time"

// Cutoff is the deadline F of ADR-0058 D6: the score and the rank count only the
// records at or before it. The zero value is "no deadline", under which both
// questions below answer "counts" for every record (the results before E1).
type Cutoff struct {
	_   [0]func() // not comparable
	at  time.Time
	set bool
}

// NewCutoff is the deadline at f.
func NewCutoff(f time.Time) Cutoff { return Cutoff{at: f, set: true} }

// At is the deadline and whether there is one.
func (c Cutoff) At() (time.Time, bool) { return c.at, c.set }

// CountsSolve reports whether the solve counts toward the score and the rank:
// always without a deadline; with one, only a parsed time at or before F (an
// unparsed time is later than every time, ADR-0058 D3, so it does not count).
func (c Cutoff) CountsSolve(s SolveTime) bool { return !c.set || s.valid && !s.t.After(c.at) }

// CountsHint reports whether the opened hint counts: always without a deadline;
// with one, all but a parsed time strictly after F (an unparsed time counts:
// HintTime.CountsBefore, ADR-0058 addendum 1).
func (c Cutoff) CountsHint(h HintTime) bool { return !c.set || h.CountsBefore(c.at) }
