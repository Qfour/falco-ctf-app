package edition_test

// ADR-0056 D10 B18 (amendment 30, A7-x PR 4b) and V112: the clue words of an event answer do not
// hold those of the practice answer of the same question. The event is rowsymmetry_test.go's
// two-step edition (when's clues alpha and sh; B17 and B19 accept it). The practice edition
// is of the same shape with clue words of its own and, in some cases, slot names of its own (B18
// matches the answers by question, q1). Every value is a placeholder.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// pcPractice is a practice edition of the shape of the event: its answer slot is named answer
// (its marks renamed in the template), declares clues (rsOpts's: "" is alpha and sh) and its
// clue lines hold words.
type pcPractice struct {
	answer string
	o      rsOpts
	words  []string
}

// files is the practice's edition.yaml and template.
func (p pcPractice) files() ([]byte, []edition.BundleFile) {
	spec := rsSpec(p.o)
	block, clues := rsBlock(), rsClues(p.words, nil)
	if p.answer != "when" {
		spec = strings.Replace(spec, "  - name: when\n", "  - name: "+p.answer+"\n", 1)
		block = strings.ReplaceAll(block, "{{ctf:when", "{{ctf:"+p.answer)
	}
	return []byte(spec), []edition.BundleFile{{Name: "a.log", Data: []byte(block)}, {Name: "b.log", Data: []byte(clues)}}
}

// pcCheck applies B18 to the event and the practice edition given by its edition.yaml and
// template.
func pcCheck(t *testing.T, practiceSpec []byte, practiceTemplate []edition.BundleFile) error {
	t.Helper()
	ev := rsCheck(t, rsSpec(rsOpts{}), rsBlock(), rsClues(rsClueWords, nil))
	if ev.err != nil {
		t.Fatalf("the event is not accepted by B17 and B19: %v", ev.err)
	}
	return ev.spec.CheckPracticeClues(rsCID, rsQuestions(), ev.tmpl, practiceSpec, practiceTemplate)
}

// pcWords is rsClueWords with the answer's clue line holding words.
func pcWords(words string) []string {
	w := slices.Clone(rsClueWords)
	w[0] = words
	return w
}

// pcSameSecond are clue lines whose second clue column holds one word in every line: a practice
// edition with the first column as its one clue column holds to E2 (e4) with them.
var pcSameSecond = []string{
	"container alpha proc same",
	"container beta proc same",
	"container gamma proc same",
	"container delta proc same",
	"container omega proc same",
	"container iota proc same",
	"container kappa proc same",
	"container lambda proc same",
	"container sigma proc same",
}

// V112's two green cases: a practice combination with one word swapped (the event, which B19
// accepts, holds one of its two words), with the slots named as the event's and named otherwise.
func TestPracticeClues_Accepts(t *testing.T) {
	swapped := pcWords("container alpha proc zeta")
	cases := []struct {
		name string
		p    pcPractice
	}{
		{"one word of the practice's combination swapped", pcPractice{answer: "when", o: rsOpts{clues: "[alpha, zeta]"}, words: swapped}},
		{"the same, the practice's answer slot named otherwise", pcPractice{answer: "pwhen", o: rsOpts{clues: "[alpha, zeta]"}, words: swapped}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec, tmpl := c.p.files()
			if err := pcCheck(t, spec, tmpl); err != nil {
				t.Errorf("CheckPracticeClues = %v; want it accepted", err)
			}
		})
	}
}

// V112 (1) and (2), and the comparison by question: each is refused by B18, once, at q1, by the
// text of its reason (PR 4e: an E_c that holds P_c, rpMsgHolds; an empty P_c, rpMsgNoClue; never
// both), and the violation names no word.
func TestPracticeClues_RefusesAnEventThatHoldsThePracticesClues(t *testing.T) {
	cases := []struct {
		name string
		p    pcPractice
		msg  string
	}{
		{"(1) the practice's combination itself", pcPractice{answer: "when", words: rsClueWords}, rpMsgHolds},
		{"(1) the same, the practice's answer slot named otherwise (B18 matches by question)", pcPractice{answer: "pwhen", words: rsClueWords}, rpMsgHolds},
		{"(2) the event holds the practice's combination and one word more", pcPractice{answer: "when", o: rsOpts{clues: "[alpha]"}, words: pcSameSecond}, rpMsgHolds},
		// In no block (E2 (e1) asks a block's group for clues): P_c is empty, and held.
		{"a practice answer with no clue word (fail-closed: held by every event)", pcPractice{answer: "when", o: rsOpts{noClues: true, noBlocks: true}, words: rsClueWords}, rpMsgNoClue},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec, tmpl := c.p.files()
			err := pcCheck(t, spec, tmpl)
			vs := sbViolations(err)
			if len(vs) != 1 || vs[0].Rule != edition.RulePracticeClues || vs[0].QID != "q1" || vs[0].CID != rsCID {
				t.Fatalf("violations = %v, want one of B18 at %s q1", err, rsCID)
			}
			other := rpMsgNoClue
			if c.msg == rpMsgNoClue {
				other = rpMsgHolds
			}
			if !strings.Contains(vs[0].Msg, c.msg) || strings.Contains(vs[0].Msg, other) {
				t.Errorf("the refusal = %q; want the text of its reason (%q) alone", vs[0].Msg, c.msg)
			}
			rsNoValue(t, err)
		})
	}
}

// pcRooted is the clue lines with " user root" after each: a word every row of the group holds.
func pcRooted(words []string) []string {
	out := slices.Clone(words)
	for i := range out {
		out[i] += " user root"
	}
	return out
}

// Q2-1 (amendment 32, security's condition), the architect's example: the practice declares the
// clues alpha, sh and root (root on its answer's clue line only); the event declares alpha and sh,
// and every row of its group (a line of
// the block and its clue line) holds root, a word it does not declare. The event's declared clue
// words do not hold the practice's (root is not one of them), so the comparison of the declared
// words alone passes; but a grep with the practice's clues on the event's rows leaves the answer's
// row alone (1, below 2 x attempts = 2): refused, once, naming no word. With the practice's clues
// alpha and root, the rows that hold both are the answer's and line 2's: 2, the threshold, and the
// event is accepted. (V112 (2), the event's declared clues holding the practice's and one more,
// stays refused by the comparison of the declared words: TestPracticeClues_RefusesAnEventThatHolds
// ThePracticesClues. Q2-1 alone would let it pass, as B19 leaves the threshold for a part of the
// event's clues, so both are asked.)
func TestPracticeClues_Q21APracticeClueThatEveryEventRowHolds(t *testing.T) {
	ev := rsCheck(t, rsSpec(rsOpts{}), rsBlock(), rsClues(pcRooted(rsClueWords), nil))
	if ev.err != nil {
		t.Fatalf("the event is not accepted by B17 and B19: %v", ev.err)
	}
	check := func(clues string, words []string) error {
		t.Helper()
		spec, tmpl := pcPractice{answer: "pwhen", o: rsOpts{clues: clues}, words: words}.files()
		return ev.spec.CheckPracticeClues(rsCID, rsQuestions(), ev.tmpl, spec, tmpl)
	}
	// The practice's clue lines hold root on the answer's only: a clue column of root in every line
	// has empty variable parts, which E2 (e8) (2) refuses (amendment 34), and the practice would
	// then be unreadable to B18 rather than compared. Q* is the same: the practice's answer row holds
	// alpha, sh and root.
	practiceRooted := []string{
		"container alpha proc sh user root",
		"container beta proc sh user www",
		"container alpha proc init user nobody",
		"container beta proc init user www",
		"container gamma proc cron user daemon",
		"container gamma proc ntpd user guest",
		"container kappa proc sshd user mail",
		"container kappa proc tty user news",
		"container sigma proc lpd user games",
	}
	err := check("[alpha, sh, root]", practiceRooted)
	vs := sbViolations(err)
	if len(vs) != 1 || vs[0].Rule != edition.RulePracticeClues || vs[0].QID != "q1" || !strings.Contains(vs[0].Msg, "(Q2-1)") || !strings.Contains(vs[0].Msg, "are 1, below") {
		t.Fatalf("violations = %v, want one of B18 at q1, Q2-1, 1 row", err)
	}
	rsNoValue(t, err)

	// The practice's clue columns are alpha's and root's, so its other clue lines keep sh (E2 (e4)).
	alphaRoot := []string{
		"container alpha proc sh user root",
		"container beta proc sh user www",
		"container gamma proc sh user nobody",
		"container delta proc sh user www",
		"container omega proc sh user root",
		"container iota proc sh user guest",
		"container kappa proc sh user mail",
		"container lambda proc sh user news",
		"container sigma proc sh user games",
	}
	if err := check("[alpha, root]", alphaRoot); err != nil {
		t.Errorf("2 rows hold the practice's clues on the event's answer row (the threshold): %v; want it accepted", err)
	}
}

// Q2-1 with no practice clue word on the event's answer row (Q* empty): every row of the block
// holds Q*, 9 of a threshold of 2, and B18 says nothing (no grep with the practice's clues
// narrows the event's group).
func TestPracticeClues_Q21NoPracticeClueOnTheEventsAnswerRow(t *testing.T) {
	spec, tmpl := pcPractice{answer: "pwhen", o: rsOpts{clues: "[zeta, eta]"}, words: []string{
		"container zeta proc eta",
		"container beta proc sh",
		"container alpha proc init",
		"container beta proc init",
		"container gamma proc cron",
		"container gamma proc ntpd",
		"container kappa proc sshd",
		"container kappa proc tty",
		"container sigma proc lpd",
	}}.files()
	if err := pcCheck(t, spec, tmpl); err != nil {
		t.Errorf("CheckPracticeClues = %v; want it accepted", err)
	}
}

// An answer written on two lines of the practice edition (no block: E2 lets it be) has two
// combinations; the event's answer combination holds one of them, though not their union: B18
// refuses (one grep for each line).
func TestPracticeClues_OneLineOfThePracticesAnswerIsEnough(t *testing.T) {
	spec := strings.Replace(rsSpec(rsOpts{noBlocks: true, clues: "[alpha, sh, gamma, delta]"}), "  - name: when\n", "  - name: pwhen\n", 1)
	tmpl := []edition.BundleFile{{Name: "p.log", Data: []byte("first {{ctf:pwhen}} alpha sh\nsecond {{ctf:pwhen}} gamma delta\n")}}
	err := pcCheck(t, []byte(spec), tmpl)
	if vs := sbViolations(err); len(vs) != 1 || vs[0].Rule != edition.RulePracticeClues || vs[0].QID != "q1" {
		t.Errorf("violations = %v, want one of B18 at q1", err)
	}
	// No line's combination held (sh stays a word of the template, on a line of no answer, for E2):
	// accepted.
	one := strings.Replace(string(tmpl[0].Data), "first {{ctf:pwhen}} alpha sh\n", "first {{ctf:pwhen}} alpha gamma\nnote sh\n", 1)
	if err := pcCheck(t, []byte(spec), []edition.BundleFile{{Name: "p.log", Data: []byte(one)}}); err != nil {
		t.Errorf("no line's combination is held by the event's: %v; want it accepted", err)
	}
}

// Fail-closed: a practice edition B18 cannot read is one violation of B18, never a pass.
func TestPracticeClues_RefusesWhatItCannotRead(t *testing.T) {
	goodSpec, goodTmpl := pcPractice{answer: "when", o: rsOpts{clues: "[alpha, zeta]"}, words: pcWords("container alpha proc zeta")}.files()
	noClueSpec, _ := pcPractice{answer: "when", o: rsOpts{noClues: true}, words: rsClueWords}.files()
	if err := pcCheck(t, goodSpec, goodTmpl); err != nil {
		t.Fatalf("the practice edition of the cases is refused as it is: %v", err)
	}
	cases := []struct {
		name string
		spec []byte
		tmpl []edition.BundleFile
		msg  string
	}{
		{"no edition.yaml", nil, goodTmpl, "no edition.yaml that can be read"},
		{"an edition.yaml that does not parse", []byte("x: y\n"), goodTmpl, "does not parse"},
		{"no template", goodSpec, nil, "has no template"},
		// K - 1 (7): the one question has 1 attempt, K = max(4 x attempts, 8) = 8 (amendment 29).
		{"a practice edition that does not hold to E2 (decoys below K)", []byte(strings.Replace(string(goodSpec), "    decoys: 8\n", "    decoys: 7\n", 1)), goodTmpl, "does not hold to E2"},
		{"a practice edition whose group in a block declares no clue (E2 (e1))", noClueSpec, goodTmpl, "does not hold to E2"},
		{"a practice template with a mark opener that is not a mark", goodSpec, append(slices.Clone(goodTmpl), edition.BundleFile{Name: "c.log", Data: []byte("broken {{ctf: mark\n")}), "that is not a mark"},
		// The practice's answer slot is of q2, not of the event's q1: the practice edition has no
		// answer slot of q1. It is refused at E2 (CheckQuestions, given the event's questions, asks
		// for an answer slot of q1 and has no q2), before B18 compares; so the branch of B18 for a
		// question the practice has no answer slot of is not reached by a practice that holds to E2.
		{"a practice edition whose answer slot is of another question than the event's (no answer slot of q1)", []byte(strings.Replace(string(goodSpec), "    question: q1\n", "    question: q2\n", 1)), goodTmpl, "does not hold to E2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := pcCheck(t, c.spec, c.tmpl)
			vs := sbViolations(err)
			if len(vs) != 1 || vs[0].Rule != edition.RulePracticeClues || !strings.Contains(fmt.Sprint(err), c.msg) {
				t.Errorf("violations = %v, want one of B18 that says %q", err, c.msg)
			}
			rsNoValue(t, err)
		})
	}
}

// pcAdd is a change of a template: the file name with data added after the template's files.
func pcAdd(name, data string) func([]edition.BundleFile) []edition.BundleFile {
	return func(f []edition.BundleFile) []edition.BundleFile {
		return append(f, edition.BundleFile{Name: name, Data: []byte(data)})
	}
}

// pcEach is a change of a template: suffix added at the end of every line of the file name (a new
// slice of bytes: the file's old bytes are not written). TestPracticeClues_B20TheBlockCaseHolds
// ClueWordsAtOneLineNumber holds it to have been made.
func pcEach(name, suffix string) func([]edition.BundleFile) []edition.BundleFile {
	return func(f []edition.BundleFile) []edition.BundleFile {
		for i := range f {
			if f[i].Name == name {
				f[i].Data = []byte(strings.ReplaceAll(string(f[i].Data), "\n", suffix+"\n"))
			}
		}
		return f
	}
}

// pcRecordCheck is B20's case (amendment 33, A7-x PR 4e): the event and the practice edition of
// TestPracticeClues_Accepts's first case (B18 accepts the pair: E_c = {alpha, sh}, P_c = {alpha,
// zeta}), each template changed by its edits. It returns the files B20 refused, and fails the
// test on any other violation, on a violation of B20 that names a line, and on a message that
// names a word.
func pcRecordCheck(t *testing.T, evEdits, prEdits []func([]edition.BundleFile) []edition.BundleFile) []string {
	t.Helper()
	ev := rsCheck(t, rsSpec(rsOpts{}), rsBlock(), rsClues(rsClueWords, nil))
	if ev.err != nil {
		t.Fatalf("the event is not accepted by B17 and B19: %v", ev.err)
	}
	spec, prTmpl := pcPractice{answer: "pwhen", o: rsOpts{clues: "[alpha, zeta]"}, words: pcWords("container alpha proc zeta")}.files()
	evTmpl := slices.Clone(ev.tmpl)
	for _, e := range evEdits {
		evTmpl = e(evTmpl)
	}
	for _, e := range prEdits {
		prTmpl = e(prTmpl)
	}
	err := ev.spec.CheckPracticeClues(rsCID, rsQuestions(), evTmpl, spec, prTmpl)
	rsNoValue(t, err)
	if err != nil {
		for _, w := range []string{"zeta", "rec-"} {
			if strings.Contains(err.Error(), w) {
				t.Errorf("the error names a word of the template (%s): %v", w, err)
			}
		}
	}
	var files []string
	for _, v := range sbViolations(err) {
		if v.Rule != edition.RuleClueRecordPosition || v.CID != rsCID || v.QID != "q1" || v.File == "" || v.Line != 0 {
			t.Errorf("a violation that is not B20's at q1 naming a file and no line: %v", v)
			continue
		}
		files = append(files, v.File)
	}
	return files
}

// The practice's literal records (c.log): its clue word zeta on the second of three lines.
const pcRecords = "rec-a x\nrec-b zeta\nrec-c x\n"

// V112's B20 (amendment 33, A7-x PR 4e): a record of the event that holds a clue word of its
// answer, at the line number of a record of the practice that holds the practice's, from the first
// or from the last of the lines outside the blocks and their clue lines, is refused, naming the
// event's file. The files compared are namesakes, or, for an event file the practice has no
// namesake of, every file of the practice (amendment 34, A7-x PR 4f: before it, only the
// practice's files the event has no namesake of, so a copy of the records into another file while
// the practice's name was kept passed). An event file of a name of its own whose records meet an
// unrelated practice file's at one line number is refused: the fixed expectation (fail-closed).
func TestPracticeClues_B20ARecordAtThePracticesLineNumber(t *testing.T) {
	type edits = []func([]edition.BundleFile) []edition.BundleFile
	cases := []struct {
		name   string
		ev, pr edits
		want   []string
	}{
		{"the practice's template with the clue word alone changed (red)",
			edits{pcAdd("c.log", "rec-a x\nrec-b sh\nrec-c x\n")}, edits{pcAdd("c.log", pcRecords)}, []string{"c.log"}},
		{"the record moved to another line (green)",
			edits{pcAdd("c.log", "rec-b sh\nrec-a x\nrec-c x\n")}, edits{pcAdd("c.log", pcRecords)}, nil},
		{"a line put before the record: the same number from the last (red)",
			edits{pcAdd("c.log", "rec-0 x\nrec-a x\nrec-b sh\nrec-c x\n")}, edits{pcAdd("c.log", pcRecords)}, []string{"c.log"}},
		{"a line put after the record: the same number from the first (red)",
			edits{pcAdd("c.log", "rec-a x\nrec-b sh\nrec-c x\nrec-d x\n")}, edits{pcAdd("c.log", pcRecords)}, []string{"c.log"}},
		{"the event's clue word on a record of a line number of no practice record (green)",
			edits{pcAdd("c.log", "rec-a sh\nrec-b x\nrec-c x\nrec-d x\nrec-e x\n")}, edits{pcAdd("c.log", pcRecords)}, nil},
		{"the copy under another name: compared with every file of the practice (red)",
			edits{pcAdd("d.log", "rec-a x\nrec-b sh\nrec-c x\n")}, edits{pcAdd("c.log", pcRecords)}, []string{"d.log"}},
		// Amendment 34: the event keeps the practice's c.log (its record moved) and copies the records
		// to d.log at the practice's line numbers. The rule of amendment 33 compared d.log with the
		// practice's files the event has no namesake of (none here), and passed it.
		{"the practice's name kept, the records copied to another file (red)",
			edits{pcAdd("c.log", "rec-b sh\nrec-a x\nrec-c x\n"), pcAdd("d.log", "rec-a x\nrec-b sh\nrec-c x\n")},
			edits{pcAdd("c.log", pcRecords)}, []string{"d.log"}},
		{"an event file of a name of its own that meets an unrelated practice file by chance (red, the fixed expectation)",
			edits{pcAdd("c.log", "rec-b sh\nrec-a x\nrec-c x\n"), pcAdd("e.log", "note-1 x\nnote-2 sh\nnote-3 x\nnote-4 x\n")},
			edits{pcAdd("c.log", pcRecords)}, []string{"e.log"}},
		{"files of both editions are compared with their namesakes only (green)",
			edits{pcAdd("c.log", "rec-b sh\nrec-a x\nrec-c x\n"), pcAdd("d.log", "rec-a x\nrec-c x\nrec-d x\n")},
			edits{pcAdd("c.log", pcRecords), pcAdd("d.log", "rec-b zeta\nrec-a x\nrec-c x\n")}, nil},
		// The blocks (a.log) hold a clue word on every line, and the answer's clue lines (b.log)
		// hold alpha on the first line, in both editions: the renderer orders those lines ((r3),
		// PR 4d), so B20 does not compare them.
		{"a clue word on every line of the blocks and on the clue lines, at one line number in both (green)",
			edits{pcEach("a.log", " sh")}, edits{pcEach("a.log", " zeta")}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pcRecordCheck(t, c.ev, c.pr); !slices.Equal(got, c.want) {
				t.Errorf("B20 refused %q; want %q", got, c.want)
			}
		})
	}
}

// The case of the blocks and the clue lines tests something: both editions' clue lines hold a
// clue word of their answer (alpha) on the first line of b.log, and every line of their blocks
// one of theirs (sh, zeta) once changed. A B20 that compared those lines would refuse a.log and
// b.log.
func TestPracticeClues_B20TheBlockCaseHoldsClueWordsAtOneLineNumber(t *testing.T) {
	_, prTmpl := pcPractice{answer: "pwhen", o: rsOpts{clues: "[alpha, zeta]"}, words: pcWords("container alpha proc zeta")}.files()
	ev := rsCheck(t, rsSpec(rsOpts{}), rsBlock(), rsClues(rsClueWords, nil))
	first := func(f []edition.BundleFile, name string) string {
		for _, x := range f {
			if x.Name == name {
				line, _, _ := strings.Cut(string(x.Data), "\n")
				return line
			}
		}
		t.Fatalf("no %s", name)
		return ""
	}
	if !slices.Contains(strings.Fields(first(ev.tmpl, "b.log")), "alpha") || !slices.Contains(strings.Fields(first(prTmpl, "b.log")), "alpha") {
		t.Error("the first clue line of an edition does not hold alpha: the case of the clue lines does not test")
	}
	if !strings.HasSuffix(first(pcEach("a.log", " sh")(slices.Clone(ev.tmpl)), "a.log"), " sh") ||
		!strings.HasSuffix(first(pcEach("a.log", " zeta")(slices.Clone(prTmpl)), "a.log"), " zeta") {
		t.Error("the change of a block did not add the clue word: the case of the blocks does not test")
	}
}
