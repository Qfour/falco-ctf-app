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
//     (dest-host and lookup-name of 51, until PR 6; the four of 50 declare clues since PR 5-2).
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
// The text of B18's refusal tells the two reasons apart (PR 4e, amendment 33): a violation is
// matched by its rule, challenge, question and the text of the reason its input gives
// (rpMsgNoClue, rpMsgHolds).
//
// B20 (PR 4e) is asked at the same entry. Both events keep every line of the practice edition at
// its line number (the renaming changes words, not lines), so a literal record that holds a clue
// word of an answer is at the practice's place in both: B20 refuses the event once per answer slot
// with clues and file that holds such a record (rpWantRecords, from the input: the lines of the
// practice's template that hold no mark and hold a declared clue as a token; rpRecordRefusals = 2,
// process-tree.tsv of 50 for first-shell and for cred-file). The records are moved in the
// rewrite of the challenges (PR 5-1, 5-2), which turns these.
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

// The numbers of refusals each test expects (amendment 33's (B)): of B18, and of B20 (the same in
// both tests).
const (
	rpSelfRefusals    = 6
	rpRenamedRefusals = 2
	rpRecordRefusals  = 4
)

// rpRecords are the refusals of B20 that the input gives (rpWantRecords), pinned: the clue of
// each of the four questions of 50 is on a literal record of process-tree.tsv (PR 5-1, PR 5-2).
var rpRecords = []rpRecord{
	{rpSlot{cid: crossIRA, qid: "first-shell"}, "process-tree.tsv"},
	{rpSlot{cid: crossIRA, qid: "cred-file"}, "process-tree.tsv"},
	{rpSlot{cid: crossIRA, qid: "bundle-file"}, "process-tree.tsv"},
	{rpSlot{cid: crossIRA, qid: "survey-file"}, "process-tree.tsv"},
}

// The texts of B18's refusal of an answer slot, one per reason (PR 4e): an empty P_c (the practice
// declares no clue of the question), and an E_c that holds P_c. Neither holds the other.
const (
	rpMsgNoClue = "the practice edition's answer of the same question has no clue word"
	rpMsgHolds  = "the clue words of the event's answer hold every clue word of the practice edition's answer of the same question"
)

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
// challenge, or whose text is not the reason the input gives (holds: the slots whose clues the
// event holds, rpMsgHolds; any other slot's, rpMsgNoClue) fails the test, as does a text that
// holds both reasons' (the two would not be told apart).
func rpRefused(t *testing.T, cid string, err error, holds []rpSlot, into map[rpSlot]int) {
	t.Helper()
	for _, v := range crossViolationList(t, err, edition.RulePracticeClues) {
		s := rpSlot{cid: cid, qid: v.QID}
		want, other := rpMsgNoClue, rpMsgHolds
		if slices.Contains(holds, s) {
			want, other = rpMsgHolds, rpMsgNoClue
		}
		if v.CID != cid || v.QID == "" || !strings.Contains(v.Msg, want) || strings.Contains(v.Msg, other) {
			t.Errorf("%s: a violation of B18 that is not its refusal of the slot for the reason its input gives (%q): %v", cid, want, v)
			continue
		}
		into[s]++
	}
}

// rpRecord is a refusal of B20: an answer slot and a file of the event.
type rpRecord struct {
	slot rpSlot
	file string
}

func (r rpRecord) String() string { return r.slot.String() + " " + r.file }

// rpIsTokenRune is a rune of a token of a template ([A-Za-z0-9._:/-], ADR-0056 B7).
func rpIsTokenRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:/-", r)
}

// rpWantRecords is the refusals of B20 that the inputs give when the event keeps every line of the
// practice edition at its line number (the two tests' events): for each answer slot that declares
// clues, each file of the practice's template with a line that holds no mark and holds one of the
// slot's clues as a token (a literal record; the lines of the blocks and their clue lines, which
// B20 does not compare, hold marks). From the input only, never from a violation. A marked line
// outside the blocks and the clue lines that holds a clue would be compared by B20 too and missed
// here: the test then fails (the comparison is exact), it does not pass.
func rpWantRecords(in []rpInput) []rpRecord {
	var out []rpRecord
	for _, c := range in {
		for _, sl := range c.spec.Slots {
			if sl.Role != edition.RoleAnswer || len(sl.Clues) == 0 {
				continue
			}
			for _, f := range c.tmpl {
				if rpHoldsRecord(string(f.Data), sl.Clues) {
					out = append(out, rpRecord{rpSlot{cid: c.id, qid: sl.Question}, f.Name})
				}
			}
		}
	}
	return out
}

// rpHoldsRecord reports whether a line of data holds no mark and holds one of clues as a token.
func rpHoldsRecord(data string, clues []string) bool {
	for _, ln := range strings.Split(data, "\n") {
		if strings.Contains(ln, edition.MarkOpen) {
			continue
		}
		for _, tok := range strings.FieldsFunc(ln, func(r rune) bool { return !rpIsTokenRune(r) }) {
			if slices.Contains(clues, tok) {
				return true
			}
		}
	}
	return false
}

// rpRecordsRefused adds the refusals of B20 in err (of challenge cid) to into, counting each. A
// violation of B20 of another challenge, or that names no question or no file, fails the test.
func rpRecordsRefused(t *testing.T, cid string, err error, into map[rpRecord]int) {
	t.Helper()
	for _, v := range crossViolationList(t, err, edition.RuleClueRecordPosition) {
		if v.CID != cid || v.QID == "" || v.File == "" {
			t.Errorf("%s: a violation of B20 that does not name its question and file: %v", cid, v)
			continue
		}
		into[rpRecord{rpSlot{cid: cid, qid: v.QID}, v.File}]++
	}
}

// rpCompareRecords fails the test unless B20 refused each record of want once and nothing else,
// and want is the pinned rpRecords (rpRecordRefusals of them).
func rpCompareRecords(t *testing.T, got map[rpRecord]int, want []rpRecord) {
	t.Helper()
	key := func(in []rpRecord) []string {
		var out []string
		for _, r := range in {
			out = append(out, r.String())
		}
		slices.Sort(out)
		return out
	}
	if g, w := key(want), key(rpRecords); !slices.Equal(g, w) || len(want) != rpRecordRefusals {
		t.Fatalf("the input gives the refusals of B20 %q; the test pins %q (%d)", g, w, rpRecordRefusals)
	}
	total := 0
	for r, k := range got {
		total += k
		if !slices.Contains(want, r) {
			t.Errorf("%v: B20 refused it %d times; want not at all", r, k)
		}
	}
	for _, r := range want {
		if got[r] != 1 {
			t.Errorf("%v: B20 refused it %d times; want once", r, got[r])
		}
	}
	if total != rpRecordRefusals {
		t.Errorf("B20 refused %d times; want %d", total, rpRecordRefusals)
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

// V112 on the real tree: compared with itself, the practice edition is refused by B18 once per
// answer slot, for the reason its input gives (rpDeclaring: E_c ⊇ P_c; the others: P_c is empty),
// and by B20 once per answer slot with clues and file of a literal record of a clue (rpRecords).
func TestPracticeClues_TheRealTreeAgainstItselfIsRefusedOncePerAnswerSlot(t *testing.T) {
	in := rpRealInputs(t)
	all, declaring := rpSlotsOf(in)
	rpSameSet(t, "the answer slots of the real tree", all, rpAnswerSlots)
	rpSameSet(t, "the answer slots whose practice edition declares clues", declaring, rpDeclaring)
	got, records := map[rpSlot]int{}, map[rpRecord]int{}
	for _, c := range in {
		err := c.spec.CheckPracticeClues(c.id, c.qs, c.tmpl, c.raw, c.tmpl)
		rpRefused(t, c.id, err, declaring, got)
		rpRecordsRefused(t, c.id, err, records)
	}
	rpCompare(t, got, all, rpSelfRefusals)
	rpCompareRecords(t, records, rpWantRecords(in))
}

// rpFresh is the i-th fresh word of the renaming: one token ([A-Za-z0-9._:/-]) that no input holds
// (rpRenameClues checks it). It is 12 hex digits, of the kind of the clue columns of the real tree
// (random hex ids of 12 digits): a word of another kind in the answer's place would be refused by
// E2 (e8) (4) (amendment 34: the answer's word alone of its kind), and the synthetic event would
// then not be compared at all.
func rpFresh(i int) string { return fmt.Sprintf("b18eb18e%04x", i) }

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
// with its declared clue literals renamed in every occurrence is not refused by B18 at the slots
// that declare clues (no E_c ⊇ P_c, no Q2-1), and is still refused at the slots with no clue (P_c
// is empty, its own text). It is the practice's template with only the clue words changed, so
// B20 refuses it at the literal records of the clues, which it keeps at their line numbers
// (rpRecords, as the comparison with itself: PR 4e turned this test's B20 from nothing to these).
func TestPracticeClues_TheRealTreeWithItsCluesRenamedIsRefusedOnlyWithoutClues(t *testing.T) {
	in := rpRealInputs(t)
	all, declaring := rpSlotsOf(in)
	rpSameSet(t, "the answer slots whose practice edition declares clues", declaring, rpDeclaring)
	got, records := map[rpSlot]int{}, map[rpRecord]int{}
	renamed := 0
	for _, c := range in {
		raw, tmpl, n := rpRenameClues(t, c)
		renamed += n
		ev, err := edition.ParseSpec(raw)
		if err != nil {
			t.Fatalf("%s: the renamed edition.yaml does not parse: %v", c.id, err)
		}
		rpSameSlots(t, c, ev)
		verr := ev.CheckPracticeClues(c.id, c.qs, tmpl, c.raw, c.tmpl)
		// No slot is refused for holding the practice's clues: a refusal of B18 here is P_c's.
		rpRefused(t, c.id, verr, nil, got)
		rpRecordsRefused(t, c.id, verr, records)
	}
	rpCompareRecords(t, records, rpWantRecords(in))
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
