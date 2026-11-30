package edition

import (
	"math/big"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog/answerformat"
)

// drawSpace is the number of values renderSlot.draw takes s from, read off its ranges: a word of
// each list for a name (amendment 35) and for a path, length nibbles for a hexid, a second of
// [from, to) for a timestamp.
func drawSpace(t *testing.T, s *renderSlot) *big.Int {
	t.Helper()
	switch s.format {
	case answerformat.Name, answerformat.Path:
		n := big.NewInt(1)
		for _, words := range s.vocab {
			n.Mul(n, big.NewInt(int64(len(words))))
		}
		return n
	case answerformat.HexID:
		return new(big.Int).Exp(big.NewInt(16), big.NewInt(int64(*s.params.Length)), nil)
	case answerformat.Timestamp:
		return big.NewInt(s.to - s.from)
	}
	t.Fatalf("draw has no case for the format %q", s.format)
	return nil
}

// E2 (e5) sizes a key with fillerSpace, and the renderer draws it from the slot renderSlots makes
// of the same declaration: the two translations of a filler's declaration agree, for every format
// draw takes (ADR-0056 amendment 32, the review of #703).
func TestFillerSpaceIsTheSpaceTheRendererDrawsFrom(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	length := 12
	slots := []Slot{
		{Name: "fn", Role: RoleFiller, Format: answerformat.Name, Vocab: [][]string{{"a", "b", "c"}}},
		// A name of lists joined as written (amendment 35): 2 x 3 names.
		{Name: "fn2", Role: RoleFiller, Format: answerformat.Name, Vocab: [][]string{{"web-", "db-"}, {"01.corp.example", "02.corp.example", "03.corp.example"}}},
		{Name: "fp", Role: RoleFiller, Format: answerformat.Path, Vocab: [][]string{{"x", "y"}, {"p", "q", "r"}}},
		{Name: "fh", Role: RoleFiller, Format: answerformat.HexID, Length: &length},
		{Name: "ft", Role: RoleFiller, Format: answerformat.Timestamp, Window: &Window{From: i64(100), To: i64(137)}},
	}
	rs, err := renderSlots("01-demo", &Spec{Slots: slots}, nil)
	if err != nil || len(rs) != len(slots) {
		t.Fatalf("renderSlots = %d slots, %v", len(rs), err)
	}
	formats := map[string]bool{}
	for i, s := range rs {
		want := drawSpace(t, s)
		got, err := fillerSpace(&slots[i])
		if err != nil || got.Cmp(want) != 0 {
			t.Errorf("%s (%s): fillerSpace = %v, %v; the renderer draws from %v", s.name, s.format, got, err, want)
		}
		formats[s.format] = true
	}
	if len(formats) != 4 {
		t.Errorf("%d formats were compared, want the 4 that draw takes", len(formats))
	}
}
