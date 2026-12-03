package edition

// ADR-0056 amendment 36, the tool's core (A7-x PR 4h-1): the parts of cluedraw.go a draw of the
// fixture does not reach on every branch. clueDrawRedrawable on synthetic errors (each of its
// conditions loosened would pass a case here), and the values of a hex column over many salts
// (none is a word E2's clueKind reads as a number, though the raw values hold such words). Every
// value is a placeholder.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const cdiCID = "01-clue"

// cdiMulti is an error that joins its parts as errors.Join does (an empty one too).
type cdiMulti []error

func (m cdiMulti) Error() string   { return "multi" }
func (m cdiMulti) Unwrap() []error { return m }

func TestClueDrawRedrawable_OnlyRefusalsADrawChanges(t *testing.T) {
	listed := func(msg string) *Violation { return &Violation{Rule: RuleSpecQuestion, CID: cdiCID, Msg: msg} }
	for _, msg := range clueDrawRefusals {
		if !clueDrawRedrawable(listed(msg), cdiCID) {
			t.Errorf("a refusal of the list is not one a draw changes")
		}
	}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"one listed refusal", listed(msgClueKindSteppedHex), true},
		{"listed refusals joined", errors.Join(listed(msgClueKindNumber), listed(msgClueKindAddressGroup)), true},
		{"listed refusals joined twice over", errors.Join(errors.Join(listed(msgClueKindSameStep)), listed(msgClueKindMixedKinds)), true},
		{"the groups of amendment 37 joined", errors.Join(listed(msgClueKindMixedKinds), listed(msgClueKindAddressMixed)), true},
		{"no error", nil, false},
		{"a join of nothing", cdiMulti{}, false},
		{"another rule", &Violation{Rule: "E1", CID: cdiCID, Msg: msgClueKindNumber}, false},
		{"another challenge", &Violation{Rule: RuleSpecQuestion, CID: "02-clue", Msg: msgClueKindNumber}, false},
		{"a text not in the list", listed("another refusal of E2"), false},
		{"a plain error", errors.New("a plain error"), false},
		{"a listed refusal wrapped once", fmt.Errorf("draw: %w", listed(msgClueKindNumber)), false},
		{"a listed and an unlisted refusal joined", errors.Join(listed(msgClueKindNumber), listed("another refusal of E2")), false},
		{"a listed refusal and a plain error joined", errors.Join(listed(msgClueKindNumber), errors.New("a plain error")), false},
		{"a listed refusal and another challenge's joined", cdiMulti{listed(msgClueKindNumber), &Violation{Rule: RuleSpecQuestion, CID: "02-clue", Msg: msgClueKindNumber}}, false},
	} {
		if got := clueDrawRedrawable(c.err, cdiCID); got != c.want {
			t.Errorf("%s: clueDrawRedrawable = %v, want %v", c.name, got, c.want)
		}
	}
}

// cdiSalts is how many salts the hex column is drawn with.
const cdiSalts = 200

// Over cdiSalts salts, every value of a hex column of 8 digits, in either case, is 8 digits of the
// column's case and of E2's hex kind (never a number); the raw values of the same streams hold
// numbers, so the filter is what keeps them out.
func TestClueDrawHexValuesAreNeverReadAsANumber(t *testing.T) {
	for _, digits := range []string{"0123456789abcdef", "0123456789ABCDEF"} {
		old := make([]string, 9)
		for j := range old {
			old[j] = fmt.Sprintf("f%07d", 37*j+11)
		}
		c := drawColumn{word: 5, old: old, kind: clueDrawHex, digits: digits}
		numbers := 0
		for i := range cdiSalts {
			salt := []byte(fmt.Sprintf("%032d", i))
			vals, err := c.draw(newClueStream(salt, cdiCID, c, 1), func(string) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vals {
				if len(v) != 8 || strings.Trim(v, digits) != "" || clueKind(v) != clueKindHex {
					t.Fatalf("salt %d: a drawn value is not 8 digits of the column's case of the hex kind", i)
				}
			}
			s := newClueStream(salt, cdiCID, c, 2)
			for range 10 {
				if clueKind(c.value(s, old[0])) == clueKindNumber {
					numbers++
				}
			}
		}
		if numbers == 0 {
			t.Errorf("%d raw values held no number: the case does not test the filter", 10*cdiSalts)
		}
	}
}
