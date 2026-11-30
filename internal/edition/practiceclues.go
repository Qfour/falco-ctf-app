package edition

// practiceclues.go is D10 B18 (ADR-0056 amendment 27, revised by amendments 28, 30 and 32, A7-x PR
// 4b and 4c; the event only): the clue words that lead to an event answer do not hold the clue
// words that lead to the image's practice answer of the same question, and the practice's clue
// words do not narrow the event's group below the threshold of B19.
//
// What a reader of the repository can take from the public practice edition, and use on an event
// bundle, is the combination of clues that leads to a practice answer (which container and which
// process, say): one grep with it, and the key, and the event answer is reached. So, for every
// question (its id, qid: the catalog fixes it, and E2 ties one answer slot to it, so it is the
// same in the event and in the practice edition; the slots' names may differ), two things are
// asked, and an answer slot that breaks either is refused once:
//
//   - the clue words of the event's answer lines (E_c) do not hold every clue word of the practice
//     edition's answer lines (P_c): an E_c that holds P_c (a superset of it, or the same set) is
//     refused. The words of a line are its combination of (b17-3) (clueCombination: the clues of
//     the slot in the line and in its clue lines, the lines outside every block that share a filler
//     mark with it, one step), read as B17 and B19 read them (readRows). Two sets are compared: the
//     union of the combinations of the answer's lines, and each combination of an event answer
//     line with each of a practice answer line (an answer written in more than one block has more
//     than one line; a combination of one of them is a grep of its own);
//   - Q2-1 (amendment 32, security's condition): E_c is the event's DECLARED clues only, so a
//     practice clue word that every line of the event's group holds as a literal word (the event
//     does not declare it) passes the comparison above, and a grep with the practice's clues still
//     narrows the group. So, for each block of the event's group, Q* = the words of P_c (the
//     union) that are literal words of the answer's line or of its clue line, and the rows of the
//     block (a line of
//     the block and its clue line: the group's rows, all of one shape, E2 and B17) that hold every
//     word of Q* are at least the threshold of B19 (clueSpaceThreshold, 2 x attempts). The union
//     is the strictest: a part of it leaves no fewer rows. An empty Q* (no practice clue word on the
//     event's answer row) leaves every row of the block, which B19's bound c x (2 x attempts - 1)
//     <= K makes at least the threshold. The comparison above is kept beside it: Q2-1 holds the case
//     E_c = P_c (only the answer's row holds every declared clue, (b17-3) (ii)), but not an E_c
//     that holds P_c and one clue more (the event's B19 leaves the threshold for a part of its
//     clues), which V112 (2) refuses. A slot in no block is B17's to refuse; Q2-1 counts the rows of
//     a group's blocks.
//
// The practice edition is read from the image: its edition.yaml (ParseSpec; it holds no key) and
// its template (readPracticeFiles, through the CheckedTable). An input that does not let B18 name
// the practice's clue lines is a violation of B18, never a pass (fail-closed, as B4's completeness
// of its input): the practice edition, its edition.yaml or its template missing or unreadable, an
// edition.yaml that does not parse, a practice edition that does not hold to E2, and a question
// the practice edition has no answer slot for. A P_c that is empty (the practice edition declares
// no clue of the question, or none is on its answer's lines) is held by every E_c, so it is
// refused too: such a practice edition does not say what leads to its answer, and B18 cannot tell
// that the event does not copy it (a practice edition in the form B17 and E2 ask for has clues).
//
// The two reasons of that refusal of an answer slot are told apart in its text (amendment 33, A7-x
// PR 4e): an empty P_c (msgPracticeNoClue) and an E_c that holds P_c (msgEventHoldsPractice).
//
// B20 (amendment 33, A7-x PR 4e; the event only) is asked at the same entry, from the same two
// readings: the lines of a template that are not the lines of a block nor their clue lines (the
// renderer orders those, (r3), PR 4d) are the same in every seat, so a literal record that holds
// a clue word of an answer and sits at the line number of the practice's record of the same
// question is found in the event at the place a reader learnt in the practice edition. So, for
// every question and every file of the event (recordFiles: its lines but those of the blocks and
// their clue lines, numbered from the first and from the last of them), a line that holds a word
// of E_c (the event's declared clues) is not at the number of a line of the practice's file that
// holds a word of P_c (the practice's declared clues), from the first nor from the last. The files
// compared are the practice's file of the same name, or, for an event file whose name the practice
// has no file of, every practice file (recordPairs, as amendment 34 revises it: a renamed copy is
// compared, and so is a copy of the records into another file while the practice's name is kept;
// two files that both editions hold are compared with their namesakes only, and a chance match of
// an event file of a name of its own with an unrelated practice file is refused, fail-closed). A
// record moved to another line number passes; one whose rank among the records is kept while lines
// are put in between is not caught here (R1 reads the content). A violation names the event's
// file, never a line number or a word.
//
// It is not a render file: it holds no key and no answer and draws nothing. A violation names the
// rule, the challenge and the question (and B20's, the event's file), never a word of a template
// or a clue.

import (
	"errors"
	"fmt"
	"maps"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// RulePracticeClues is D10 B18 (amendment 30): the clue words of an event answer do not hold the
// clue words of the practice answer of the same question.
const RulePracticeClues = "B18"

// RuleClueRecordPosition is D10 B20 (amendment 33, A7-x PR 4e): a line of the event outside the
// blocks and their clue lines that holds a clue word of an answer is not at the line number of a
// line of the practice edition that holds a clue word of the practice's answer of the same
// question.
const RuleClueRecordPosition = "B20"

// The texts of B18's refusal of an answer slot, one per reason (amendment 33, PR 4e).
const (
	// msgPracticeNoClue is an empty P_c, which every E_c holds (fail-closed).
	msgPracticeNoClue = "the practice edition's answer of the same question has no clue word (it declares no clue, or none is on its answer's lines), so B18 cannot tell that the event does not copy what leads to it (fail-closed: a practice edition in the form B17 and E2 ask for has clues)"
	// msgEventHoldsPractice is an E_c that holds a P_c that is not empty.
	msgEventHoldsPractice = "the clue words of the event's answer hold every clue word of the practice edition's answer of the same question (a grep with the practice's clues would reach the event's answer)"
	// msgRecordPosition is B20's.
	msgRecordPosition = "a line of the event's file that holds a clue word of its answer is at the line number of a line of the practice edition's file that holds a clue word of the practice's answer of the same question, counted from the first or from the last of the file's lines outside the blocks and their clue lines (such a record is the same in every seat, so the place read in the practice edition leads to it: move it to another line)"
)

// answerClues is the clue combinations of an answer slot's lines (each line that holds its mark)
// and their union, and the clues the slot declares (B20 reads them).
type answerClues struct {
	lines    []map[string]bool
	union    map[string]bool
	declared map[string]bool
}

// holds reports whether the event's clue words e hold the practice's p: the union holds the union,
// or one line's combination holds one line's.
func (e *answerClues) holds(p *answerClues) bool {
	if holdsAll(e.union, p.union) {
		return true
	}
	for _, el := range e.lines {
		for _, pl := range p.lines {
			if holdsAll(el, pl) {
				return true
			}
		}
	}
	return false
}

// answerCluesOf is the answerClues of every answer slot of an edition read by readRows, by the
// question of the slot.
func (s *Spec) answerCluesOf(rows *editionRows) map[string]*answerClues {
	out := make(map[string]*answerClues)
	for i := range s.Slots {
		sl := &s.Slots[i]
		if sl.Role != RoleAnswer {
			continue
		}
		clues := clueSet(sl)
		ac := &answerClues{union: make(map[string]bool), declared: clues}
		for _, ln := range rows.x.bySlot[sl.Name] {
			m := clueCombination(ln, clues, rows.gi, rows.x)
			ac.lines = append(ac.lines, m)
			maps.Copy(ac.union, m)
		}
		out[sl.Question] = ac
	}
	return out
}

// practiceRows is Q2-1 for the event's answer slot sl and the practice's clue words p: the fewest,
// over the blocks of sl's group, of the rows of the block (a line and its clue line) that hold
// every word of Q* (the words of p that are literal words of the block's answer line or of its
// clue line), and
// whether sl's group has a block.
func (r *editionRows) practiceRows(sl *Slot, p map[string]bool) (int, bool) {
	least, found := 0, false
	for _, bc := range r.clues {
		if bc == nil || bc.f.group != sl.Name {
			continue
		}
		a := bc.f.answer
		q := make(map[string]bool)
		for w := range p {
			if bc.rows[a].words[w] || bc.lines[a].words[w] {
				q[w] = true
			}
		}
		n := 0
		for j := range bc.rows {
			if rowHolds(bc.rows[j], bc.lines[j], q) {
				n++
			}
		}
		if !found || n < least {
			least, found = n, true
		}
	}
	return least, found
}

// recordFile is one file of a template as B20 reads it: its lines but the lines of the blocks and
// their clue lines, in the order of the file (lines[i] is the (i+1)-th of them from the first, and
// the (len(lines)-i)-th from the last).
type recordFile struct {
	name  string
	lines []*rowLine
}

// recordFiles is every file of the template of r, in the order of the template, as B20 reads it.
// A file all of whose lines are of a block or clue lines is kept, with no lines (its name pairs).
func (r *editionRows) recordFiles() []recordFile {
	clue := make(map[*rowLine]bool)
	for _, bc := range r.clues {
		if bc == nil {
			continue
		}
		for _, l := range bc.lines {
			clue[l] = true
		}
	}
	var out []recordFile
	at := make(map[string]int)
	for _, ln := range r.x.lines {
		i, ok := at[ln.at.file]
		if !ok {
			i = len(out)
			at[ln.at.file] = i
			out = append(out, recordFile{name: ln.at.file})
		}
		if !ln.inBlock && !clue[ln] {
			out[i].lines = append(out[i].lines, ln)
		}
	}
	return out
}

// recordPairs is, for each file of event (pairs[i] is event[i]'s), the files of practice that B20
// compares it with (amendment 34, A7-x PR 4f): the practice's file of the same name, or, when the
// practice has none, every file of the practice (so a renamed copy is caught, and so is a copy of
// the records into another file while the practice's name is kept). Two files that both editions
// hold are compared with their namesakes only; an event file of a name of its own is compared with
// every practice file, and a chance match of its records with an unrelated practice file is
// refused (fail-closed: the author moves the record).
func recordPairs(event, practice []recordFile) [][]*recordFile {
	byName := make(map[string]*recordFile, len(practice))
	all := make([]*recordFile, 0, len(practice))
	for i := range practice {
		p := &practice[i]
		byName[p.name] = p
		all = append(all, p)
	}
	pairs := make([][]*recordFile, len(event))
	for i, f := range event {
		if p := byName[f.name]; p != nil {
			pairs[i] = []*recordFile{p}
			continue
		}
		pairs[i] = all
	}
	return pairs
}

// cluePlaces is the numbers, from the first (head) and from the last (tail) of f's lines, 0-based,
// of the lines of f that hold a word of words as a literal word.
func cluePlaces(f *recordFile, words map[string]bool) (head, tail map[int]bool) {
	head, tail = make(map[int]bool), make(map[int]bool)
	for i, ln := range f.lines {
		for w := range words {
			if ln.words[w] {
				head[i], tail[len(f.lines)-1-i] = true, true
				break
			}
		}
	}
	return head, tail
}

// sharesPlace reports whether a line of e that holds a word of ew and a line of p that holds a
// word of pw have one number, from the first or from the last.
func sharesPlace(e, p *recordFile, ew, pw map[string]bool) bool {
	eh, et := cluePlaces(e, ew)
	ph, pt := cluePlaces(p, pw)
	for i := range eh {
		if ph[i] {
			return true
		}
	}
	for i := range et {
		if pt[i] {
			return true
		}
	}
	return false
}

// recordPlaceFiles is B20 for one question: the files of event (in its order, each once) in which
// a line that holds a word of ew (the event's declared clues) shares a place with a line that holds
// a word of pw (the practice's) in a file of practice it is compared with (pairs, recordPairs).
// An empty ew or pw has no line to compare, and gives nothing (an empty P_c is B18's to refuse).
func recordPlaceFiles(event []recordFile, pairs [][]*recordFile, ew, pw map[string]bool) []string {
	if len(ew) == 0 || len(pw) == 0 {
		return nil
	}
	var out []string
	for i := range event {
		for _, p := range pairs[i] {
			if sharesPlace(&event[i], p, ew, pw) {
				out = append(out, event[i].name)
				break
			}
		}
	}
	return out
}

// CheckPracticeClues applies B18 and B20 to the event edition of challenge cid (s: its
// edition.yaml; qs: its questions, the ones CheckQuestions is given; template: its template/) and
// the image's practice edition of the same challenge (practiceSpec: the bytes of its edition.yaml,
// nil when it is missing or could not be read; practiceTemplate: its template/). It returns nil, or
// an errors.Join of *Violation (at most maxViolations listed: an input B18 cannot read is one
// violation of B18 and nothing is compared; else the answer slots of the event in the order of its
// edition.yaml, for each one violation of B18 at most, then one of B20 for each file of the event
// that breaks it). It reads no file.
func (s *Spec) CheckPracticeClues(cid string, qs []catalog.Question, template []BundleFile, practiceSpec []byte, practiceTemplate []BundleFile) error {
	if s == nil {
		return errors.New("edition: the spec is missing")
	}
	refuse := func(msg, qid string) *Violation {
		return newSpecViolation(RulePracticeClues, msg, 0, cid, qid, "", "", nil)
	}
	event, why, _ := s.readRows(cid, qs, template)
	if event == nil {
		return refuse(why+", so B18 cannot name the clue lines of its answers", "")
	}
	if practiceSpec == nil {
		return refuse("the image's practice edition of the challenge has no edition.yaml that can be read, so B18 cannot name the clue lines of its answers (fail-closed)", "")
	}
	if len(practiceTemplate) == 0 {
		return refuse("the image's practice edition of the challenge has no template, so B18 cannot name the clue lines of its answers (fail-closed)", "")
	}
	ps, err := ParseSpec(practiceSpec)
	if err != nil {
		return refuse("the edition.yaml of the image's practice edition of the challenge does not parse (E1), so B18 cannot name the clue lines of its answers (fail-closed)", "")
	}
	practice, why, _ := ps.readRows(cid, qs, practiceTemplate)
	if practice == nil {
		return refuse("in the image's practice edition of the challenge, "+why+", so B18 cannot name the clue lines of its answers (fail-closed)", "")
	}
	ev, pr := s.answerCluesOf(event), ps.answerCluesOf(practice)
	evFiles := event.recordFiles()
	pairs := recordPairs(evFiles, practice.recordFiles())
	var c collector
	for i := range s.Slots {
		sl := &s.Slots[i]
		if sl.Role != RoleAnswer {
			continue
		}
		p, ok := pr[sl.Question]
		switch {
		case !ok:
			// A guard: readRows gave both editions to CheckQuestions with the same qs, which asks
			// each for an answer slot of every question an event answer slot can name, so a
			// practice that got here has one. Kept, fail-closed, for a caller that is not that.
			c.add(refuse("the image's practice edition has no answer slot of the question, so B18 cannot compare its clue words (fail-closed)", sl.Question))
		case len(p.union) == 0:
			// Held by every E_c (holds); its own text, so that the two reasons are told apart.
			c.add(refuse(msgPracticeNoClue, sl.Question))
		case ev[sl.Question].holds(p):
			c.add(refuse(msgEventHoldsPractice, sl.Question))
		default:
			q, found := findQuestion(qs, sl.Question)
			n, blocked := event.practiceRows(sl, p.union)
			switch {
			case !found:
				// E2 (readRows) holds every answer slot to a question of qs; kept, fail-closed.
				c.add(refuse("the answer slot names no question of the challenge, so B18 cannot take the threshold of Q2-1 (fail-closed)", sl.Question))
			case blocked && n < clueSpaceThreshold(q):
				c.add(refuse(fmt.Sprintf("the rows of a block of the event's answer (a line and its clue line) that hold every clue word of the practice edition's answer that is on the event's answer row are %d, below the threshold of B19, 2 x attempts (%d): a grep with the practice's clues leaves fewer candidates than the threshold (Q2-1)", n, clueSpaceThreshold(q)), sl.Question))
			}
		}
		if !ok {
			continue
		}
		// B20, whatever B18 said of the slot: another rule, of other lines.
		for _, name := range recordPlaceFiles(evFiles, pairs, ev[sl.Question].declared, p.declared) {
			v := newSpecViolation(RuleClueRecordPosition, msgRecordPosition, 0, cid, sl.Question, "", "", nil)
			v.File = shownName(name)
			c.add(v)
		}
	}
	return c.err()
}
