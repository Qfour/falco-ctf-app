package edition

// ADR-0056 amendment 35: a name vocabulary of several lists. The renderer joins a word of each
// list as written; a name of one list takes the stream as it did before the amendment; and the
// names distinct choices make are as many as VocabSpace says, because E1 and E2 (checkNameVocab)
// refuse a list but the last that holds a word that starts another word of it.

import (
	"math/big"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog/answerformat"
)

// joinAll is every name a vocabulary makes: one word of each list, joined as written.
func joinAll(vocab [][]string) map[string]struct{} {
	out := map[string]struct{}{"": {}}
	for _, words := range vocab {
		next := make(map[string]struct{}, len(out)*len(words))
		for prefix := range out {
			for _, w := range words {
				next[prefix+w] = struct{}{}
			}
		}
		out = next
	}
	return out
}

// A name of one list takes one choice of the stream per draw and draws vocab[0][choice], as it
// did before amendment 35, and leaves the stream where that draw left it: the values of every
// edition rendered before the amendment (the golden render, the practice editions of 50 and 51)
// do not change.
func TestDrawName_OneListTakesTheStreamAsBefore(t *testing.T) {
	key := drbgTestMasterKey(t)
	words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"}
	s := &renderSlot{name: "who", format: answerformat.Name, vocab: [][]string{words}}
	for _, slot := range []string{"who", "who-d1", "other"} {
		got, before := newDRBG(key, drbgSeat, drbgCID, slot), newDRBG(key, drbgSeat, drbgCID, slot)
		for k := 0; k < 50; k++ {
			v, err := s.draw(got, timeZero)
			if err != nil {
				t.Fatalf("%s: draw %d: %v", slot, k, err)
			}
			i, err := before.below(uint64(len(words)))
			if err != nil {
				t.Fatalf("%s: below %d: %v", slot, k, err)
			}
			if v != words[i] {
				t.Fatalf("%s: draw %d is %q, the draw before amendment 35 is %q", slot, k, v, words[i])
			}
		}
		a, errA := got.next()
		b, errB := before.next()
		if errA != nil || errB != nil || a != b {
			t.Errorf("%s: after 50 draws the stream is not where the draws before amendment 35 leave it", slot)
		}
	}
}

// A name of two lists is a word of the first list and then a word of the second, joined as
// written: one choice of the stream per list, in the order of the lists. Every value is in the
// name format, and the draws reach every name of the vocabulary.
func TestDrawName_ListsJoinAWordOfEachAsWritten(t *testing.T) {
	key := drbgTestMasterKey(t)
	vocab := [][]string{{"web-", "db-", "app-"}, {"01.corp.example", "02.corp.example"}}
	s := &renderSlot{name: "fn2", format: answerformat.Name, vocab: vocab}
	got, want := newDRBG(key, drbgSeat, drbgCID, "fn2"), newDRBG(key, drbgSeat, drbgCID, "fn2")
	seen := map[string]struct{}{}
	for k := 0; k < 200; k++ {
		v, err := s.draw(got, timeZero)
		if err != nil {
			t.Fatalf("draw %d: %v", k, err)
		}
		i, errI := want.below(uint64(len(vocab[0])))
		j, errJ := want.below(uint64(len(vocab[1])))
		if errI != nil || errJ != nil {
			t.Fatalf("below %d: %v %v", k, errI, errJ)
		}
		if v != vocab[0][i]+vocab[1][j] {
			t.Fatalf("draw %d is %q, want %q (a word of each list, in the order of the lists)", k, v, vocab[0][i]+vocab[1][j])
		}
		if err := answerformat.Canonical(answerformat.Name, answerformat.Params{}, v); err != nil {
			t.Errorf("draw %d (%q) is not a name in normalised form: %v", k, v, err)
		}
		seen[v] = struct{}{}
	}
	if all := joinAll(vocab); len(seen) != len(all) {
		t.Errorf("200 draws reached %d of the %d names", len(seen), len(all))
	}
}

// The space E2, B8 and CheckSeatSpace size a name with (VocabSpace, the product of the lists'
// lengths) is the number of distinct names, for every vocabulary checkNameVocab takes. A
// vocabulary whose joins collide is refused by checkNameVocab at the word, and VocabSpace has
// no space for it (the product would count a name twice).
func TestNameVocab_TheSpaceIsTheNumberOfNames(t *testing.T) {
	refusals := func(vocab [][]string) []string {
		var out []string
		checkNameVocab(vocab, func(where, msg string, err error) { out = append(out, where) })
		return out
	}
	accepted := []struct {
		name  string
		vocab [][]string
	}{
		{"one list", [][]string{{"a", "ab", "b"}}},
		{"a host name: <w1>-<w2>.<zone>", [][]string{{"web-", "db-", "app-"}, {"01.corp.example", "02.corp.example"}}},
		{"a DNS name: <w1>.<w2>.<zone>", [][]string{{"api.", "www.", "mail."}, {"north.", "south."}, {"example"}}},
		{"the last list may hold a word that starts another", [][]string{{"x-", "xy-"}, {"a", "ab", "abc"}}},
		{"words that only share an end", [][]string{{"a", "ba"}, {"b", "ab"}}},
		{"a longest name of 64 bytes", [][]string{{strings.Repeat("a", 40)}, {strings.Repeat("b", 24), "c"}}},
	}
	for _, c := range accepted {
		if r := refusals(c.vocab); len(r) != 0 {
			t.Errorf("%s: refused at %v", c.name, r)
			continue
		}
		names := joinAll(c.vocab)
		n, err := VocabSpace(answerformat.Name, c.vocab)
		if err != nil || n.Cmp(big.NewInt(int64(len(names)))) != 0 {
			t.Errorf("%s: VocabSpace = %v, %v; the vocabulary makes %d names", c.name, n, err, len(names))
		}
		for v := range names {
			if err := answerformat.Canonical(answerformat.Name, answerformat.Params{}, v); err != nil {
				t.Errorf("%s: %q is not a name in normalised form: %v", c.name, v, err)
			}
		}
	}

	refused := []struct {
		name  string
		vocab [][]string
		at    string
	}{
		{"a- + b-c and a-b- + c join to one name", [][]string{{"a-", "a-b-"}, {"c", "b-c"}}, ".vocab[0][0]"},
		{"a word that starts another in a middle list", [][]string{{"x-"}, {"pq", "p"}, {"z"}}, ".vocab[1][1]"},
		{"a longest name of 65 bytes", [][]string{{strings.Repeat("a", 41)}, {strings.Repeat("b", 24), "c"}}, ".vocab"},
	}
	for _, c := range refused {
		if r := refusals(c.vocab); len(r) != 1 || r[0] != c.at {
			t.Errorf("%s: refused at %v, want once at %s", c.name, r, c.at)
		}
		if n, err := VocabSpace(answerformat.Name, c.vocab); err == nil {
			t.Errorf("%s: VocabSpace = %v, want no space", c.name, n)
		}
	}
	// The first refusal is a real collision, not a rule kept for its own sake: its 4 choices
	// make 3 names.
	if n := len(joinAll(refused[0].vocab)); n != 3 {
		t.Errorf("a- + b-c, a-b- + c: %d names, want 3 (two choices join to a-b-c)", n)
	}
}
