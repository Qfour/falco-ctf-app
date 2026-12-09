package store

import "time"

// SolveTime is one `solved.at` value (ADR-0058 D3): the stored text, unchanged,
// and its instant. RFC3339Nano drops trailing fraction zeros, so the text does
// not sort in time order inside one second ("…:05.2Z" < "…:05Z"): order only
// with Compare / Before / After (`<` and `==` do not compile). Text that does
// not parse is kept and is later than every parsed value in Compare.
type SolveTime struct {
	_     [0]func() // not comparable
	raw   string
	t     time.Time
	valid bool
}

// ParseSolveTime reads `solved.at` (on load and in MarkSolved); it never fails.
func ParseSolveTime(raw string) SolveTime {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return SolveTime{raw: raw}
	}
	return SolveTime{raw: raw, t: t, valid: true}
}

// String is the stored text, unchanged (what the API returns).
func (s SolveTime) String() string { return s.raw }

// MarshalText is the stored text, unchanged, so JSON (and any text encoding) shows
// what String shows, never the instant re-formatted and never an empty object.
func (s SolveTime) MarshalText() ([]byte, error) { return []byte(s.raw), nil }

// Valid reports whether the stored text parsed as RFC3339Nano.
func (s SolveTime) Valid() bool { return s.valid }

// Compare is -1 / 0 / +1 as s is earlier / the same instant / later than o
// (a value that is not Valid is later than every Valid one, equal to another).
func (s SolveTime) Compare(o SolveTime) int {
	switch {
	case s.valid && o.valid:
		return s.t.Compare(o.t)
	case s.valid:
		return -1
	case o.valid:
		return 1
	}
	return 0
}

// Before reports whether s is strictly earlier than o (see Compare).
func (s SolveTime) Before(o SolveTime) bool { return s.Compare(o) < 0 }

// After reports whether s is strictly later than o (see Compare).
func (s SolveTime) After(o SolveTime) bool { return s.Compare(o) > 0 }
