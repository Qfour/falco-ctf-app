package edition_test

// ADR-0056 V112 on the REAL tree (A7-x PR 4c, the review's LOW; amendment 33): B18's reading of
// the practice side, by the one function `edition check` calls (CheckPracticeClues), given the
// practice edition of every investigate challenge of the catalog as the practice (its
// edition.yaml's bytes and its template/, the catalog's questions). Two events are given to it:
//
//   - The practice edition itself (TestPracticeClues_TheRealTreeAgainstItselfIsRefusedOncePerAnswerSlot).
//     An edition compared with itself is always refused, once per answer slot, so this is a fixed
//     expectation, not a known defect that a rewrite turns: a slot whose practice declares no clue
//     has an empty P_c, which every E_c holds (fail-closed: such a practice edition does not say
//     what leads to its answer), and a slot whose practice declares clues has E_c = P_c, which
//     holds it. The reason of each slot is derived from the input (whether the practice's slot
//     declares clues), never read from the violation's text, and the slots that declare clues are
//     pinned (rpDeclaring: the four of 50, PR 5-1 and PR 5-2). The other two declare none
//     (dest-host and lookup-name of 51, until PR 6).
//     6 refusals (rpSelfRefusals).
//   - A synthetic event (TestPracticeClues_TheRealTreeWithItsCluesRenamedIsRefusedOnlyWithoutClues):
//     the practice's inputs with every clue literal that an answer slot declares renamed to a fresh
//     word, in every occurrence (edition.yaml's bytes and every file of template/, alert-procs.tsv
//     and process-tree.tsv among them). The renaming is a one-to-one change of a token, so the
//     event holds to E2, B17 and B19 as the practice does; its E_c no longer holds P_c, and no word
//     of P_c is on its rows (Q2-1's Q* is empty). The slots with clues are then not refused (0);
//     the two with no clue still are (rpRenamedRefusals = 2). This is the positive case: a test
//     that only sees refusals would stay green with a B18 that refuses everything.
//
// The text of B18's refusal does not tell the two reasons apart yet: PR 4e (amendment 33) splits it
// into one text per reason. Until then a violation is matched by its rule, challenge, question and
// the part of the text that both reasons share (rpMsg); after PR 4e, by the text of its reason.
//
// The tree on disk is never written: the synthetic event is made in memory.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// rpSlot is an answer slot of the real tree, by its challenge and its question.
type rpSlot struct {
	cid, qid string
}

func (s rpSlot) String() string { return s.cid + " " + s.qid }

// rpAnswerSlots are the answer slots of the investigate challenges of the real tree (ADR-0056, the
// row of A7-x): a comparison of the real tree with itself refuses each of them once.
var rpAnswerSlots = []rpSlot{
	{cid: crossIRA, qid: "first-shell"},
	{cid: crossIRA, qid: "cred-file"},
	{cid: crossIRA, qid: "bundle-file"},
	{cid: crossIRA, qid: "survey-file"},
	{cid: crossIRB, qid: "dest-host"},
	{cid: crossIRB, qid: "lookup-name"},
}

// rpDeclaring are the answer slots of rpAnswerSlots whose practice edition declares clues (the
// reason of their refusal against themselves is E_c ⊇ P_c; the others' is an empty P_c).
var rpDeclaring = []rpSlot{
	{cid: crossIRA, qid: "first-shell"},
	{cid: crossIRA, qid: "cred-file"},
	{cid: crossIRA, qid: "bundle-file"},
	{cid: crossIRA, qid: "survey-file"},
}

// The numbers of refusals each test expects (amendment 33's (B)).
const (
	rpSelfRefusals    = 6
	rpRenamedRefusals = 2
)

// rpMsg is the part of the text of B18's refusal of an answer slot that both reasons (an empty P_c,
// and an E_c that holds P_c) share. The text does not tell them apart: PR 4e splits it.
const rpMsg = "the clue words of the event's answer hold every clue word of the practice edition's answer of the same question"

// rpInput is one investigate challenge of the real tree, as B18 is given it.
type rpInput struct {
	id   string
	qs   []catalog.Question
	spec *edition.Spec
	raw  []byte // the bytes of its edition.yaml
	tmpl []edition.BundleFile
}

// rpRealInputs are the investigate challenges of the real tree; 50 and 51 must be among them.
func rpRealInputs(t *testing.T) []rpInput {
	t.Helper()
	cat, err := catalog.Load(goldenRealDir)
	if err != nil {
		t.Fatalf("catalog.Load(%s): %v", goldenRealDir, err)
	}
	var out []rpInput
	seen := map[string]bool{}
	for _, id := range cat.IDs() {
		ch := cat[id]
		if ch.Type != catalog.TypeInvestigate || ch.Investigate == nil {
			continue
		}
		seen[id] = true
		spec, tmpl := goldenInputs(t, goldenRealDir, ch)
		raw, err := os.ReadFile(filepath.Join(goldenRealDir, ch.Dir(), goldenEditionDir, edition.SpecFileName))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		out = append(out, rpInput{id: id, qs: ch.Investigate.Questions, spec: spec, raw: raw, tmpl: tmpl})
	}
	if !seen[crossIRA] || !seen[crossIRB] {
		t.Fatalf("the catalog does not hold %s and %s: V112 pins that their answer slots are looked at", crossIRA, crossIRB)
	}
	return out
}

// rpSlotsOf is the answer slots of the inputs, and the ones among them that declare clues: from the
// input only, never from a violation's text.
func rpSlotsOf(in []rpInput) (all, declaring []rpSlot) {
	for _, c := range in {
		for _, sl := range c.spec.Slots {
			if sl.Role != edition.RoleAnswer {
				continue
			}
			s := rpSlot{cid: c.id, qid: sl.Question}
			all = append(all, s)
			if len(sl.Clues) > 0 {
				declaring = append(declaring, s)
			}
		}
	}
	return all, declaring
}

// rpSameSet fails the test when got and want are not the same set of slots.
func rpSameSet(t *testing.T, what string, got, want []rpSlot) {
	t.Helper()
	key := func(in []rpSlot) []string {
		var out []string
		for _, s := range in {
			out = append(out, s.String())
		}
		slices.Sort(out)
		return out
	}
	if g, w := key(got), key(want); !slices.Equal(g, w) {
		t.Errorf("%s: %q; want %q", what, g, w)
	}
}

// rpRefused adds the answer slots that B18 refused in err (of challenge cid) to into, counting
// each. A violation of B18 that names no question (an input B18 could not read), another
// challenge, or whose text is not B18's refusal of a slot (rpMsg) fails the test. The match is on
// the part of the text both reasons share until PR 4e splits the text.
func rpRefused(t *testing.T, cid string, err error, into map[rpSlot]int) {
	t.Helper()
	for _, v := range crossViolationList(t, err, edition.RulePracticeClues) {
		if v.CID != cid || v.QID == "" || !strings.Contains(v.Msg, rpMsg) {
			t.Errorf("%s: a violation of B18 that is not its refusal of an answer slot: %v", cid, v)
			continue
		}
		into[rpSlot{cid: cid, qid: v.QID}]++
	}
}

// rpCompare fails the test unless B18 refused each slot of want once and no other slot, n times in
// all.
func rpCompare(t *testing.T, got map[rpSlot]int, want []rpSlot, n int) {
	t.Helper()
	if len(want) != n {
		t.Fatalf("the input gives %d slots to refuse; the test pins %d", len(want), n)
	}
	total := 0
	for s, k := range got {
		total += k
		if !slices.Contains(want, s) {
			t.Errorf("%v: B18 refused it %d times; want not at all", s, k)
		}
	}
	for _, s := range want {
		if got[s] != 1 {
			t.Errorf("%v: B18 refused it %d times; want once", s, got[s])
		}
	}
	if total != n {
		t.Errorf("B18 refused %d times; want %d", total, n)
	}
}

// V112 on the real tree: compared with itself, the practice edition is refused once per answer
// slot, for the reason its input gives (rpDeclaring: E_c ⊇ P_c; the others: P_c is empty).
func TestPracticeClues_TheRealTreeAgainstItselfIsRefusedOncePerAnswerSlot(t *testing.T) {
	in := rpRealInputs(t)
	all, declaring := rpSlotsOf(in)
	rpSameSet(t, "the answer slots of the real tree", all, rpAnswerSlots)
	rpSameSet(t, "the answer slots whose practice edition declares clues", declaring, rpDeclaring)
	got := map[rpSlot]int{}
	for _, c := range in {
		rpRefused(t, c.id, c.spec.CheckPracticeClues(c.id, c.qs, c.tmpl, c.raw, c.tmpl), got)
	}
	rpCompare(t, got, all, rpSelfRefusals)
}

// rpFresh is the i-th fresh word of the renaming: one token ([A-Za-z0-9._:/-]) that no input holds
// (rpRenameClues checks it).
func rpFresh(i int) string { return fmt.Sprintf("b18renamed%02d", i) }

// rpRenameClues is c's edition.yaml and template/ with every clue that an answer slot declares
// renamed to a fresh word, in every occurrence, and the number of clues renamed. The renaming is
// byte-wise, so it is one-to-one on the tokens only when no clue is a part of another clue or of a
// fresh word and no fresh word is in the inputs already: each is checked, and fails the test
// (rpSameSlots checks that no name of the edition was touched). No message names a clue.
func rpRenameClues(t *testing.T, c rpInput) ([]byte, []edition.BundleFile, int) {
	t.Helper()
	var old []string
	for _, sl := range c.spec.Slots {
		if sl.Role != edition.RoleAnswer {
			continue
		}
		for _, w := range sl.Clues {
			if !slices.Contains(old, w) {
				old = append(old, w)
			}
		}
	}
	inInputs := func(w string) bool {
		if bytes.Contains(c.raw, []byte(w)) {
			return true
		}
		for _, f := range c.tmpl {
			if bytes.Contains(f.Data, []byte(w)) {
				return true
			}
		}
		return false
	}
	for i, w := range old {
		for j, o := range old {
			if i != j && strings.Contains(o, w) {
				t.Fatalf("%s: a declared clue is a part of another one: the byte-wise renaming would not be one-to-one", c.id)
			}
		}
		for k := range old {
			if strings.Contains(rpFresh(k), w) {
				t.Fatalf("%s: a declared clue is a part of a fresh word: the byte-wise renaming would not be one-to-one", c.id)
			}
		}
		if inInputs(rpFresh(i)) {
			t.Fatalf("%s: the fresh word %s is in the inputs already", c.id, rpFresh(i))
		}
		n := 0
		for _, f := range c.tmpl {
			n += bytes.Count(f.Data, []byte(w))
		}
		if n == 0 {
			t.Fatalf("%s: a declared clue is in no file of the template (E2 (e3) asks it to be): the renaming would say nothing", c.id)
		}
	}
	raw := slices.Clone(c.raw)
	tmpl := make([]edition.BundleFile, len(c.tmpl))
	for i, f := range c.tmpl {
		tmpl[i] = edition.BundleFile{Name: f.Name, Data: slices.Clone(f.Data)}
	}
	for i, w := range old {
		raw = bytes.ReplaceAll(raw, []byte(w), []byte(rpFresh(i)))
		for j := range tmpl {
			tmpl[j].Data = bytes.ReplaceAll(tmpl[j].Data, []byte(w), []byte(rpFresh(i)))
		}
	}
	return raw, tmpl, len(old)
}

// rpSameSlots fails the test unless ev is c's edition with only its clues renamed: the same slots
// (name, role, question) in the same order, and each answer slot's clues as many as before and none
// of them a clue of the practice.
func rpSameSlots(t *testing.T, c rpInput, ev *edition.Spec) {
	t.Helper()
	if len(ev.Slots) != len(c.spec.Slots) {
		t.Fatalf("%s: the renaming changed the number of slots", c.id)
	}
	for i := range ev.Slots {
		a, b := &c.spec.Slots[i], &ev.Slots[i]
		if a.Name != b.Name || a.Role != b.Role || a.Question != b.Question {
			t.Fatalf("%s: the renaming changed the name, role or question of slot %d", c.id, i)
		}
		if len(a.Clues) != len(b.Clues) {
			t.Fatalf("%s: the renaming changed the number of clues of slot %d", c.id, i)
		}
		for _, w := range b.Clues {
			if slices.Contains(a.Clues, w) {
				t.Fatalf("%s: a clue of slot %d was not renamed", c.id, i)
			}
		}
	}
}

// V112 on the real tree, the positive case (amendment 33): an event that is the practice edition
// with its declared clue literals renamed in every occurrence is not refused at the slots that
// declare clues (no E_c ⊇ P_c, no Q2-1), and is still refused at the slots with no clue (P_c is
// empty).
func TestPracticeClues_TheRealTreeWithItsCluesRenamedIsRefusedOnlyWithoutClues(t *testing.T) {
	in := rpRealInputs(t)
	all, declaring := rpSlotsOf(in)
	rpSameSet(t, "the answer slots whose practice edition declares clues", declaring, rpDeclaring)
	got := map[rpSlot]int{}
	renamed := 0
	for _, c := range in {
		raw, tmpl, n := rpRenameClues(t, c)
		renamed += n
		ev, err := edition.ParseSpec(raw)
		if err != nil {
			t.Fatalf("%s: the renamed edition.yaml does not parse: %v", c.id, err)
		}
		rpSameSlots(t, c, ev)
		rpRefused(t, c.id, ev.CheckPracticeClues(c.id, c.qs, tmpl, c.raw, c.tmpl), got)
	}
	if renamed == 0 {
		t.Fatal("no clue was renamed: the synthetic event is the practice edition itself, and the positive case says nothing")
	}
	var want []rpSlot
	for _, s := range all {
		if !slices.Contains(declaring, s) {
			want = append(want, s)
		}
	}
	rpCompare(t, got, want, rpRenamedRefusals)
}
