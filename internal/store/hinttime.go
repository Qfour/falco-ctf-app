package store

import "time"

// HintTime is one `hint_views.at` value (ADR-0058 addendum 1 D7′): the stored
// text and its instant. It has no general order on purpose: SolveTime.Compare
// puts unparsed text after every time, the safe side for a solve but the free
// side for a hint. It answers two questions only, both toward the penalty.
type HintTime struct {
	_     [0]func() // not comparable
	raw   string
	t     time.Time
	valid bool
}

// ParseHintTime reads `hint_views.at`; it never fails.
func ParseHintTime(raw string) HintTime {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return HintTime{raw: raw}
	}
	return HintTime{raw: raw, t: t, valid: true}
}

// String is the stored text, unchanged.
func (h HintTime) String() string { return h.raw }

// Valid reports whether the stored text parsed as RFC3339Nano.
func (h HintTime) Valid() bool { return h.valid }

// CountsBefore reports whether the hint counts as opened before the deadline f:
// false only for a parsed time strictly after f (unparsed text counts).
func (h HintTime) CountsBefore(f time.Time) bool { return !h.valid || !h.t.After(f) }

// StrictlyAfter reports whether the hint was opened strictly after the solve s:
// false when either time does not parse or they are the same instant.
func (h HintTime) StrictlyAfter(s SolveTime) bool { return h.valid && s.valid && h.t.After(s.t) }
