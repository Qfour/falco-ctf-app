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
