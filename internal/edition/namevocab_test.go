package edition_test

// ADR-0056 amendment 35: an edition whose name answer and name filler have vocabularies of two
// lists renders. Every value of the answer's group (the answer and its decoys: one format, one
// vocabulary, B7) and of the filler is a word of each list joined as written, in the name
// format, and the answer row is the answer slot's value. The words are placeholders of no
// meaning; the first list of the answer is made of the sentinel.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog/answerformat"
	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// nvFlow is the flow list of words.
func nvFlow(words []string) string { return "[" + strings.Join(words, ", ") + "]" }

// nvJoins reports whether v is one word of each list, joined as written.
func nvJoins(v string, lists ...[]string) bool {
	if len(lists) == 0 {
		return v == ""
	}
	for _, w := range lists[0] {
		if strings.HasPrefix(v, w) && nvJoins(v[len(w):], lists[1:]...) {
			return true
		}
	}
	return false
}

func TestRender_ANameOfTwoListsJoinsAWordOfEach(t *testing.T) {
	hosts := make([]string, 20)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("%s-h%02d-", sentinel, i)
	}
	zones := make([]string, 10)
	for i := range zones {
		zones[i] = fmt.Sprintf("n%d.corp.example", i)
	}
	fillerFirst, fillerSecond := []string{"x-", "z-"}, []string{"p", "q", "r"}
	d := rdDoc().
		with(slotWho, func(s *specSlot) { s.vocab = specVocab(nvFlow(hosts), nvFlow(zones)) }).
		with(slotOther, func(s *specSlot) { s.vocab = specVocab(nvFlow(fillerFirst), nvFlow(fillerSecond)) })
	spec := rdSpec(t, d)
	// 20 x 10 = 200: q1's floor for 2 attempts (B8 (a1)), and the names are as many.
	if n, err := edition.VocabSpace(answerformat.Name, spec.Slots[slotWho].Vocab); err != nil || n.Int64() != 200 {
		t.Fatalf("VocabSpace = %v, %v; want 200", n, err)
	}
	if err := spec.CheckQuestions(demoCID, rdQuestions()); err != nil {
		t.Fatalf("CheckQuestions: %v", err)
	}
	seats := []string{"seat-a", "seat-b", "seat-c"}
	r := rdRender(t, edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: rdTemplate(spec),
		Key: rdKey(t, rdKeyText), Seats: seats, Previous: edition.NoPreviousSeats(),
	})
	for _, seat := range seats {
		vals := rdValues(t, rdBundle(t, r, seat))
		group := []string{"who"}
		for j := 1; j <= rdDecoys; j++ {
			group = append(group, fmt.Sprintf("who-d%d", j))
		}
		for _, slot := range group {
			v := vals[slot]
			if err := answerformat.Canonical(answerformat.Name, answerformat.Params{}, v); err != nil {
				t.Errorf("%s: %s is not a name in normalised form: %v", seat, slot, err)
			}
			if !nvJoins(v, hosts, zones) {
				t.Errorf("%s: %s is not a word of each list joined as written", seat, slot)
			}
		}
		if v := vals["other"]; !nvJoins(v, fillerFirst, fillerSecond) {
			t.Errorf("%s: the filler is not a word of each of its lists joined as written", seat)
		}
		for _, row := range rdRowsOf(r, seat) {
			if row.QID == "q1" && row.Value != vals["who"] {
				t.Errorf("%s: the row of q1 is not the value of the answer slot", seat)
			}
		}
	}
}
