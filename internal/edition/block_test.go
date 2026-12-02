package edition_test

// ADR-0056 D10 "the order of the lines" (amendment 28 as revised, A7-x PR 2), V113 and V4's
// block part: the renderer orders the lines of a block by their times, keeps the column of a
// block's group apart between seats (r1) and the times of a block apart within a seat (r2), and
// B7 reads a group in a block as the set of its lines ((1), (2), (o1) to (o3)), never by
// position. The example is rdDoc with where's group (a path answer and rdDecoys decoys, 1000
// paths) in a block of c.txt, a time filler of its own on each line. Every value is a placeholder.
//
// V113's other two negative cases are PR 1's: two lines that share a time slot are refused by E2
// (TestCheckBlocksAndClues_Refusals, "two lines share a time slot"), and S < 2N(K + 1) by B8 (a2)
// (TestCheckSeatSpace_AGroupInABlockNeedsTwiceTheSeatsTimesTheGroup).

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/bits"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

const (
	bkFile = "c.txt"
	// bkDay is the window of the time fillers: a day, so that two lines of a seat are drawn one
	// time rarely (and drawn again when they are, r2).
	bkDay = "{from: 0, to: 86400}"
	// bkLines is the number of lines of the block: where's answer and its rdDecoys decoys.
	bkLines = rdDecoys + 1
)

// bkLine is a line of the block for the i-th slot of where's group (the answer first).
type bkLine func(i int, slot string) string

// The lines of the block end with a key of their own (key-1 ...), the filler each shares with its
// clue line in k.txt (ADR-0056 amendment 31, E2 (e2)): bkTemplate writes the clue lines.

// bkPlain is the lines of a group that no clue tells apart: one signature for all.
func bkPlain(i int, slot string) string {
	return fmt.Sprintf("{{ctf:tick-%d}} {{ctf:%s}} host {{ctf:key-%d}}", i+1, slot, i+1)
}

// bkClued is the lines of a group with a literal word of each line's own (the shape the (o3)
// before PR 4c could tell apart: B17 refuses such a block, B7 is what is looked at here).
func bkClued(i int, slot string) string {
	return fmt.Sprintf("{{ctf:tick-%d}} {{ctf:%s}} pod-%d {{ctf:key-%d}}", i+1, slot, i, i+1)
}

// bkFilled is bkPlain with a path filler of its own (pf-1 ...) as the third word of each line.
func bkFilled(i int, slot string) string {
	return fmt.Sprintf("{{ctf:tick-%d}} {{ctf:%s}} {{ctf:pf-%d}} {{ctf:key-%d}}", i+1, slot, i+1, i+1)
}

// bkDoc is rdDoc with where's clues (editiontest.Clues), the time fillers tick-1 .. tick-<bkLines>
// of window, the keys key-1 .. key-<bkLines> (bkSharedKeys: E2 holds the keys, at one word of every
// line of the block, to one declaration), the path fillers pf-1 .. pf-<bkLines> when paths is set,
// and where's group in a block of c.txt's lines 2 to bkLines + 1 when blocked is set.
func bkDoc(window string, blocked, paths bool) specDoc {
	return bkDocKeys(window, blocked, paths, bkSharedKeys)
}

// bkOwnKeys is the vocabulary of key-j: 7 words of its own, so that no two keys of a seat meet.
// It is for an edition WITHOUT the block only (E2 refuses keys declared otherwise at one word of
// the lines of a block): a render whose keys are drawn as they come, and still differ.
func bkOwnKeys(j int) string {
	words := make([]string, 7)
	for i := range words {
		words[i] = fmt.Sprintf("k%d-%d", j, i)
	}
	return "[[" + strings.Join(words, ", ") + "]]"
}

// bkSharedKeys is the vocabulary of every key: editiontest.KeyVocab's 26 words (E2 (e5): at least
// the block's bkLines keys), so that keys drawn as they come meet in a seat, and the renderer has
// to draw them apart.
func bkSharedKeys(int) string { return editiontest.KeyVocab }

// bkDocKeys is bkDoc with the vocabulary of key-j vocab(j).
func bkDocKeys(window string, blocked, paths bool, vocab func(j int) string) specDoc {
	d := rdDoc().with(slotWhere, func(s *specSlot) { s.clues = editiontest.Clues("where") })
	if blocked {
		d = d.withBlocks(fmt.Sprintf("[{file: %s, from: 2, to: %d}]", bkFile, bkLines+1))
	}
	for j := 1; j <= bkLines; j++ {
		d = sbWithFillers(d, sbTick(fmt.Sprintf("tick-%d", j), window))
		d = sbWithFillers(d, specSlot{name: fmt.Sprintf("key-%d", j), role: "filler", format: "name", vocab: vocab(j)})
		if paths {
			d = sbWithFillers(d, specSlot{name: fmt.Sprintf("pf-%d", j), role: "filler", format: "path", vocab: specVocab("[opt]", "[y]", specWords("e", 10))})
		}
	}
	return d
}

// bkTemplate is a.txt, a line `<slot>={{ctf:<slot>}}` for every slot that is not of where's group
// nor a filler of the block, c.txt: the line `begin`, then a line of line for each slot of
// where's group (the answer first, then its decoys), and k.txt: the clue line of each key (its
// clue columns editiontest.ClueTuple's words).
func bkTemplate(spec *edition.Spec, line bkLine) []edition.BundleFile {
	ofBlock := func(name string) bool {
		return strings.HasPrefix(name, "tick-") || strings.HasPrefix(name, "pf-") || strings.HasPrefix(name, "key-")
	}
	var a []string
	group := []string{"where"}
	for _, s := range spec.Slots {
		if s.Name != "where" && !ofBlock(s.Name) {
			a = append(a, fmt.Sprintf("%s={{ctf:%s}}", s.Name, s.Name))
		}
	}
	for _, d := range spec.ImpliedDecoys {
		if d.DecoyOf == "where" {
			group = append(group, d.Name)
		} else {
			a = append(a, fmt.Sprintf("%s={{ctf:%s}}", d.Name, d.Name))
		}
	}
	c := []string{"begin"}
	var k []string
	for i, s := range group {
		c = append(c, line(i, s))
		w1, w2 := editiontest.ClueTuple("where", i)
		k = append(k, fmt.Sprintf("clue {{ctf:key-%d}} %s %s", i+1, w1, w2))
	}
	return []edition.BundleFile{sbFile("a.txt", a), sbFile(bkFile, c), sbFile("k.txt", k)}
}

// bkRender renders d with the template of line for the seats.
func bkRender(t *testing.T, d specDoc, line bkLine, seats ...string) (*edition.Spec, []edition.BundleFile, *edition.Rendered) {
	t.Helper()
	spec := rdSpec(t, d)
	tmpl := bkTemplate(spec, line)
	r := rdRender(t, edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: tmpl,
		Key: rdKey(t, rdKeyText), Seats: seats, Previous: edition.NoPreviousSeats(),
	})
	return spec, tmpl, r
}

// bkAnswers is the answer rows of a render as B7 reads them.
func bkAnswers(r *edition.Rendered) edition.SeatAnswers {
	out := edition.SeatAnswers{}
	for _, row := range r.Rows {
		if out[row.Seat] == nil {
			out[row.Seat] = map[string]string{}
		}
		out[row.Seat][row.QID] = row.Value
	}
	return out
}

func bkCheck(spec *edition.Spec, tmpl []edition.BundleFile, bundles []*edition.Bundle, answers edition.SeatAnswers) error {
	return edition.CheckDecoySpread(demoCID, spec, rdQuestions(), tmpl, bundles, answers)
}

// bkBlock is the bkLines lines of the block of a bundle (c.txt after `begin`), each as its 4 words
// (the time, the column, the third word, the key).
func bkBlock(t *testing.T, b *edition.Bundle) [][]string {
	t.Helper()
	for _, f := range b.Files {
		if f.Name != bkFile {
			continue
		}
		lines := strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
		if len(lines) != bkLines+1 || lines[0] != "begin" {
			t.Fatalf("seat %s: %s has %d lines, want begin and %d", b.Seat, bkFile, len(lines), bkLines)
		}
		var out [][]string
		for _, ln := range lines[1:] {
			fs := strings.Fields(ln)
			if len(fs) != 4 {
				t.Fatalf("seat %s: a line of the block has %d words, want 4", b.Seat, len(fs))
			}
			out = append(out, fs)
		}
		return out
	}
	t.Fatalf("seat %s has no %s", b.Seat, bkFile)
	return nil
}

// bkWithBlock is a copy of b with the block's lines replaced: a bundle the renderer did not make.
func bkWithBlock(b *edition.Bundle, block [][]string) *edition.Bundle {
	out := &edition.Bundle{Seat: b.Seat, CID: b.CID}
	for _, f := range b.Files {
		if f.Name == bkFile {
			lines := []string{"begin"}
			for _, fs := range block {
				lines = append(lines, strings.Join(fs, " "))
			}
			f = sbFile(bkFile, lines)
		}
		out.Files = append(out.Files, f)
	}
	return out
}

// bkCopy is a deep copy of a block.
func bkCopy(block [][]string) [][]string {
	out := make([][]string, len(block))
	for i, fs := range block {
		out[i] = slices.Clone(fs)
	}
	return out
}

// bkRank is the index of the line whose column holds v, or -1.
func bkRank(block [][]string, v string) int {
	for i, fs := range block {
		if fs[1] == v {
			return i
		}
	}
	return -1
}

// bkWantOne fails unless err is one B7 violation, of the seat, whose message says what.
func bkWantOne(t *testing.T, err error, seat, what string, r *edition.Rendered) {
	t.Helper()
	specWantRules(t, err, edition.RuleDecoySpread)
	vs := rdViolations(err)
	if len(vs) != 1 || vs[0].Seat != seat || vs[0].QID != "q2" || !strings.Contains(vs[0].Msg, what) {
		t.Fatalf("violations = %v, want one of %s, q2, saying %q", err, seat, what)
	}
	rdNoLeak(t, what, err, rdSecretValues(r))
}

// V113: the renderer orders the lines of a block by their times, strictly, in every seat, and
// the answer's line is not at one place: 20 seats do not all have it at one rank (so two seats
// differ). B7 passes the render.
func TestBlock_TheRenderOrdersTheLinesAndTheAnswersRankVaries(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, rdSeatNames(20)...)
	answers := bkAnswers(r)
	ranks := map[int]int{}
	for _, b := range r.Bundles {
		block := bkBlock(t, b)
		for i := 1; i < len(block); i++ {
			if block[i-1][0] >= block[i][0] {
				t.Errorf("seat %s: line %d of the block is not after line %d in time", b.Seat, i+1, i)
			}
		}
		rank := bkRank(block, answers[b.Seat]["q2"])
		if rank < 0 {
			t.Fatalf("seat %s: the answer is not in the column of the block", b.Seat)
		}
		ranks[rank]++
	}
	if len(ranks) < 2 {
		t.Errorf("the answer's line has one rank in all 20 seats (%v): the order does not hide it", ranks)
	}
	if err := bkCheck(spec, tmpl, r.Bundles, answers); err != nil {
		t.Errorf("B7 on the render: %v", err)
	}
}

// V4 (block part): the columns of the block in 8 seats, bkLines values each, meet in no subset of
// 2 seats or more.
func TestBlock_V4TheColumnsOfEightSeatsMeetInNoSubset(t *testing.T) {
	_, _, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, rdSeatNames(8)...)
	var cols []map[string]bool
	for _, b := range r.Bundles {
		col := map[string]bool{}
		for _, fs := range bkBlock(t, b) {
			col[fs[1]] = true
		}
		if len(col) != bkLines {
			t.Errorf("seat %s: the column has %d values, want %d", b.Seat, len(col), bkLines)
		}
		cols = append(cols, col)
	}
	subsets := 0
	for mask := 0; mask < 1<<len(cols); mask++ {
		if bits.OnesCount(uint(mask)) < 2 {
			continue
		}
		subsets++
		var common map[string]bool
		for i := range cols {
			if mask&(1<<i) == 0 {
				continue
			}
			if common == nil {
				common = maps.Clone(cols[i])
				continue
			}
			for v := range common {
				if !cols[i][v] {
					delete(common, v)
				}
			}
		}
		if len(common) != 0 {
			t.Errorf("the seats of %08b have %d values of the column in common", mask, len(common))
		}
	}
	if subsets != 247 {
		t.Fatalf("%d subsets were looked at, want 247", subsets)
	}
}

// V113 (r1): a renderer that keeps each slot apart between seats, and not the group, is red. Its
// output is made here: the same seats rendered without the block (U2 by slot), each block then put
// in the order of its times. 50 seats take 500 values of 1000 paths, so two seats' columns meet;
// B7 names it, while the render with the block (r1) passes (B8 (a2): 2 x 50 x bkLines = 1000).
func TestBlock_R1AnAssignmentBySlotIsRed(t *testing.T) {
	seats := rdSeatNames(50)
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, seats...)
	if err := bkCheck(spec, tmpl, r.Bundles, bkAnswers(r)); err != nil {
		t.Fatalf("the render with the block: %v", err)
	}
	// Without the block the keys are drawn as they come: of words of their own (bkOwnKeys), so they
	// still differ, and the list holds the columns' meeting and no key's (B7's list is bounded).
	_, _, bySlot := bkRender(t, bkDocKeys(bkDay, false, false, bkOwnKeys), bkPlain, seats...)
	var ordered []*edition.Bundle
	for _, b := range bySlot.Bundles {
		block := bkBlock(t, b)
		slices.SortStableFunc(block, func(x, y []string) int { return strings.Compare(x[0], y[0]) })
		// and its clue lines in the order of their keys ((r3)), so that only the columns differ
		// from what the renderer with the block makes.
		ordered = append(ordered, bkWithFile(bkWithBlock(b, block), "k.txt", bkByKey(bkFileLines(t, b, "k.txt"))))
	}
	err := bkCheck(spec, tmpl, ordered, bkAnswers(bySlot))
	specWantRules(t, err, edition.RuleDecoySpread)
	if !strings.Contains(err.Error(), "an earlier seat holds a value of the column") {
		t.Errorf("the columns of two seats meet and B7 does not say so: %v", err)
	}
	rdNoLeak(t, "an assignment by slot", err, rdSecretValues(bySlot))
}

// V113 (B7 (1)): K counts the decoys' values in the column only. A block whose decoys are K - 1
// distinct values is red though a path filler of each line gives bkLines more paths; with K
// distinct it passes. The answer in the column twice, or not at all, is red too. (q2 has 2
// attempts: K = max(4 x attempts, 8) = 8, amendment 29.)
func TestBlock_B7CountsTheColumnOnly(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, true), bkFilled, "seat-a")
	answers := bkAnswers(r)
	own := rdBundle(t, r, "seat-a")
	ans := answers["seat-a"]["q2"]
	base := bkBlock(t, own)
	at := bkRank(base, ans)
	if at < 0 {
		t.Fatal("the answer is not in the column")
	}
	with := func(decoys, fillers []string) *edition.Bundle {
		block := bkCopy(base)
		d := 0
		for i := range block {
			block[i][2] = fillers[i]
			if i != at {
				block[i][1] = decoys[d]
				d++
			}
		}
		return bkWithBlock(own, block)
	}
	fillers := make([]string, bkLines)
	for i := range fillers {
		fillers[i] = fmt.Sprintf("/f/%d", i)
	}
	// pad is the decoys of the column: ds, then its last one again up to rdDecoys.
	pad := func(ds ...string) []string {
		for len(ds) < rdDecoys {
			ds = append(ds, ds[len(ds)-1])
		}
		return ds
	}
	if err := bkCheck(spec, tmpl, []*edition.Bundle{with(pad("/d/0", "/d/1", "/d/2", "/d/3", "/d/4", "/d/5", "/d/6", "/d/7"), fillers)}, answers); err != nil {
		t.Errorf("8 distinct decoys (K): %v", err)
	}
	bkWantOne(t, bkCheck(spec, tmpl, []*edition.Bundle{with(pad("/d/0", "/d/0", "/d/1", "/d/1", "/d/2", "/d/3", "/d/4", "/d/5", "/d/6"), fillers)}, answers),
		"seat-a", "holds 7 distinct decoy tokens", r)
	twice := []string{ans}
	for i := 1; i < rdDecoys; i++ {
		twice = append(twice, fmt.Sprintf("/d/%d", i))
	}
	bkWantOne(t, bkCheck(spec, tmpl, []*edition.Bundle{with(twice, fillers)}, answers),
		"seat-a", "answer 2 times", r)
	gone := bkCopy(base)
	gone[at][1] = "/d/9"
	vs := rdViolations(bkCheck(spec, tmpl, []*edition.Bundle{bkWithBlock(own, gone)}, answers))
	if len(vs) != 1 || !strings.Contains(vs[0].Msg, "answer 0 times") {
		t.Errorf("the answer out of the column: violations %v, want one, 'answer 0 times'", vs)
	}
}

// V113 (o1) (o2): a block the renderer did not order (its lines in the reverse order of their
// times), a block with two lines of one time, and a block with a literal word changed are red,
// one violation each.
func TestBlock_O1O2AnUnorderedOrChangedBlockIsRed(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a")
	answers := bkAnswers(r)
	own := rdBundle(t, r, "seat-a")
	base := bkBlock(t, own)

	reversed := bkCopy(base)
	slices.Reverse(reversed)
	bkWantOne(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithBlock(own, reversed)}, answers), "seat-a", "strictly ascending", r)

	tie := bkCopy(base)
	tie[1][0] = tie[0][0]
	bkWantOne(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithBlock(own, tie)}, answers), "seat-a", "strictly ascending", r)

	word := bkCopy(base)
	word[3][2] = "hast"
	bkWantOne(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithBlock(own, word)}, answers), "seat-a", "signatures", r)
}

// V113 (o3), as amendment 31 revised it (PR 4c): the answer on a decoy's line (the two values of
// the column swapped, the times and the keys kept) is red, whether a word of the lines tells them
// apart or not: the line that holds the answer has a decoy's key, not the key of the answer's clue
// line. (The (o3) before PR 4c compared the signature of the answer's line, so the swap in lines
// no clue word tells apart, the two-step shape, said nothing: that case was green, and is red now.)
// The render itself is green.
func TestBlock_O3TheAnswerOnADecoysLine(t *testing.T) {
	for _, c := range []struct {
		name string
		line bkLine
	}{
		{"lines a word tells apart", bkClued},
		{"lines no word tells apart (the two-step shape)", bkPlain},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), c.line, "seat-a")
			answers := bkAnswers(r)
			own := rdBundle(t, r, "seat-a")
			if err := bkCheck(spec, tmpl, []*edition.Bundle{own}, answers); err != nil {
				t.Fatalf("B7 on the render: %v", err)
			}
			block := bkBlock(t, own)
			at := bkRank(block, answers["seat-a"]["q2"])
			other := (at + 1) % len(block)
			block[at][1], block[other][1] = block[other][1], block[at][1]
			err := bkCheck(spec, tmpl, []*edition.Bundle{bkWithBlock(own, block)}, answers)
			bkWantOne(t, err, "seat-a", "has another key than the answer's clue line", r)
		})
	}
}

// bkFileLines is the lines of the file name of a bundle.
func bkFileLines(t *testing.T, b *edition.Bundle, name string) []string {
	t.Helper()
	for _, f := range b.Files {
		if f.Name == name {
			return strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
		}
	}
	t.Fatalf("seat %s has no %s", b.Seat, name)
	return nil
}

// bkWithFile is a copy of b with the file name's lines replaced: a bundle the renderer did not
// make.
func bkWithFile(b *edition.Bundle, name string, lines []string) *edition.Bundle {
	out := &edition.Bundle{Seat: b.Seat, CID: b.CID}
	for _, f := range b.Files {
		if f.Name == name {
			f = sbFile(name, lines)
		}
		out.Files = append(out.Files, f)
	}
	return out
}

// V113 (o3) (PR 4c, security's condition): the answer's clue line is found by the words of its
// clue columns, not by its line number (after (r3) it is at no fixed line of k.txt). A bundle with
// a second line of the clue lines' shape and the answer's words (a decoy's clue line, its key
// kept, given them) is red, and so is one where no line has them (a word of the answer's clue line
// changed). Each names (o3), and (o5) too, since the lines at the places of the clue lines are no
// longer the template's; no violation names a value.
func TestBlock_O3FindsTheAnswersClueLineByItsWords(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a")
	answers := bkAnswers(r)
	own := rdBundle(t, r, "seat-a")
	k := bkFileLines(t, own, "k.txt")
	w1, w2 := editiontest.ClueTuple("where", 0)
	a := bkClueAt(t, k, 0)
	// The bundle keeps the template's number of tokens (B7 reads nothing else of the layout, and no
	// literal outside the blocks, spread.go CheckDecoySpread): a decoy's clue words made the answer's.
	twice := slices.Clone(k)
	other := (a + 1) % len(twice)
	fs := strings.Fields(twice[other])
	fs[2], fs[3] = w1, w2
	twice[other] = strings.Join(fs, " ")
	bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(own, "k.txt", twice)}, answers), "seat-a", r,
		"has 2 lines of the shape of the block's clue lines", bkO5)
	none := slices.Clone(k)
	none[a] = strings.Replace(none[a], " "+w1+" ", " "+w1+"z ", 1)
	bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(own, "k.txt", none)}, answers), "seat-a", r,
		"has 0 lines of the shape of the block's clue lines", bkO5)
}

// The keys (amendment 32, security's condition): each key of the block is on one line of the
// block and on one clue line. The answer's key put on a decoy's line of the block too is red, and
// so is a clue line's key put on the next clue line too (a decoy's clue line, so the answer's line
// and its clue line still agree and (o3) alone would pass both); the second also breaks the strict
// order of the keys of the clue lines, (o4).
func TestBlock_EachKeyIsOnOneLineOfTheBlockAndOneClueLine(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a")
	answers := bkAnswers(r)
	own := rdBundle(t, r, "seat-a")
	block := bkBlock(t, own)
	at := bkRank(block, answers["seat-a"]["q2"])
	if at < 0 {
		t.Fatal("the answer is not in the column")
	}
	dup := bkCopy(block)
	dup[(at+1)%len(dup)][3] = block[at][3]
	bkWantOne(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithBlock(own, dup)}, answers), "seat-a", "two lines of the block hold one key", r)

	k := bkFileLines(t, own, "k.txt")
	j := 1
	if bkClueAt(t, k, 0) == j {
		j = 2
	}
	fs := strings.Fields(k[j])
	fs[1] = strings.Fields(k[j-1])[1]
	clues := slices.Clone(k)
	clues[j] = strings.Join(fs, " ")
	bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(own, "k.txt", clues)}, answers), "seat-a", r,
		"two clue lines of the block's group hold one key", bkO4)
}

// The messages of (o4) and (o5) (amendment 33, PR 4d), as the tests look for them.
const (
	bkO4 = "are not in the strictly ascending order of their keys at the places of the template's clue lines ((o4)"
	bkO5 = "are not the template's clue lines (the multiset of their signatures, the marks put out of sight and the clue columns kept, differs) ((o5))"
)

// bkClueAt is the index in k (the lines of a bundle's k.txt) of the clue line of the j-th line of
// where's group (0: the answer's), found by the words of its clue columns; exactly one line has
// them.
func bkClueAt(t *testing.T, k []string, j int) int {
	t.Helper()
	w1, w2 := editiontest.ClueTuple("where", j)
	at := -1
	for i, ln := range k {
		if fs := strings.Fields(ln); len(fs) == 4 && fs[0] == "clue" && fs[2] == w1 && fs[3] == w2 {
			if at >= 0 {
				t.Fatalf("two lines of k.txt are the clue line of line %d of the group", j)
			}
			at = i
		}
	}
	if at < 0 {
		t.Fatalf("no line of k.txt is the clue line of line %d of the group", j)
	}
	return at
}

// bkByKey is the clue lines k (each `clue <key> <w1> <w2>`) in the byte order of their keys, as
// the renderer puts them ((r3)).
func bkByKey(k []string) []string {
	out := slices.Clone(k)
	slices.SortStableFunc(out, func(x, y string) int { return strings.Compare(strings.Fields(x)[1], strings.Fields(y)[1]) })
	return out
}

// bkWantAll fails unless err is B7 violations of the seat and q2, as many as whats, each saying
// one of whats and each of whats said: a case that breaks more than one rule names them all, and
// nothing else.
func bkWantAll(t *testing.T, err error, seat string, r *edition.Rendered, whats ...string) {
	t.Helper()
	specWantRules(t, err, edition.RuleDecoySpread)
	vs := rdViolations(err)
	said := make([]bool, len(whats))
	for _, v := range vs {
		hit := false
		for i, w := range whats {
			if strings.Contains(v.Msg, w) {
				said[i], hit = true, true
			}
		}
		if v.Seat != seat || v.QID != "q2" || !hit {
			t.Errorf("violation %v is not one of %s, q2, saying one of %q", v, seat, whats)
		}
	}
	for i, w := range whats {
		if !said[i] {
			t.Errorf("no violation says %q: %v", w, err)
		}
	}
	if len(vs) != len(whats) {
		t.Errorf("%d violations, want %d: %v", len(vs), len(whats), err)
	}
	rdNoLeak(t, strings.Join(whats, "; "), err, rdSecretValues(r))
}

// V113 (r3) (amendment 33, PR 4d): the renderer puts the clue lines of the block's group, between
// the places the template gives them, in the strictly ascending order of their keys, in every
// seat; the answer's clue line is not at one place (20 seats do not all have it at one rank, so two
// seats differ), and it holds the key of the block's line that holds the answer. The order draws
// nothing: a template that lists the clue lines in the reverse order gives the same bundles, byte
// for byte, and the same answers (so the template's order, which is public, does not show). B7
// passes the render.
func TestBlock_R3TheClueLinesAreInTheOrderOfTheirKeys(t *testing.T) {
	seats := rdSeatNames(20)
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, seats...)
	answers := bkAnswers(r)
	ranks := map[int]int{}
	for _, b := range r.Bundles {
		k := bkFileLines(t, b, "k.txt")
		if len(k) != bkLines {
			t.Fatalf("seat %s: k.txt has %d lines, want %d", b.Seat, len(k), bkLines)
		}
		for i := 1; i < len(k); i++ {
			if strings.Fields(k[i-1])[1] >= strings.Fields(k[i])[1] {
				t.Errorf("seat %s: the key of clue line %d is not after the key of clue line %d", b.Seat, i+1, i)
			}
		}
		for j := range k {
			bkClueAt(t, k, j) // every clue line is there once
		}
		a := bkClueAt(t, k, 0)
		ranks[a]++
		block := bkBlock(t, b)
		at := bkRank(block, answers[b.Seat]["q2"])
		if at < 0 || block[at][3] != strings.Fields(k[a])[1] {
			t.Errorf("seat %s: the answer's clue line does not hold the key of the block's line that holds the answer", b.Seat)
		}
	}
	if len(ranks) < 2 {
		t.Errorf("the answer's clue line has one place in all 20 seats (%v): the order does not hide it", ranks)
	}
	if err := bkCheck(spec, tmpl, r.Bundles, answers); err != nil {
		t.Errorf("B7 on the render: %v", err)
	}

	reversed := slices.Clone(tmpl)
	for i, f := range reversed {
		if f.Name == "k.txt" {
			lines := strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
			slices.Reverse(lines)
			reversed[i] = sbFile("k.txt", lines)
		}
	}
	again := rdRender(t, edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: reversed,
		Key: rdKey(t, rdKeyText), Seats: seats, Previous: edition.NoPreviousSeats(),
	})
	for i, b := range r.Bundles {
		if !rdSameBundle(b, again.Bundles[i]) {
			t.Errorf("seat %s: the template's order of the clue lines shows in the bundle", b.Seat)
		}
	}
	if !slices.Equal(r.Rows, again.Rows) {
		t.Error("the template's order of the clue lines changes the answers: (r3) draws something")
	}
}

// (r3) with the clue lines in the block's own file and in another, each between lines that are no
// clue line: c.txt holds 3 of them after the block, k.txt the others, a line `gap <n>` before
// each. The places are read in the byte order of the files (c.txt, then k.txt), then of the lines:
// the keys are strictly ascending in that order, the other lines stay where they are, and B7 passes
// the render.
func TestBlock_R3OrdersTheClueLinesBetweenTheirPlacesInSeveralFiles(t *testing.T) {
	spec := rdSpec(t, bkDoc(bkDay, true, false))
	var a, c, k []string
	for _, f := range bkTemplate(spec, bkPlain) {
		lines := strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
		switch f.Name {
		case "a.txt":
			a = lines
		case bkFile:
			c = lines
		case "k.txt":
			k = lines
		}
	}
	if len(c) != bkLines+1 || len(k) != bkLines {
		t.Fatalf("the template has %d lines in %s and %d in k.txt, want %d and %d", len(c), bkFile, len(k), bkLines+1, bkLines)
	}
	gap := 0
	withGaps := func(dst []string, lines []string) []string {
		for _, ln := range lines {
			dst = append(dst, fmt.Sprintf("gap %d", gap), ln)
			gap++
		}
		return dst
	}
	c = withGaps(c, k[:3])
	tmpl := []edition.BundleFile{sbFile("a.txt", a), sbFile(bkFile, c), sbFile("k.txt", withGaps(nil, k[3:]))}
	r := rdRender(t, edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: tmpl,
		Key: rdKey(t, rdKeyText), Seats: rdSeatNames(20), Previous: edition.NoPreviousSeats(),
	})
	ranks := map[int]int{}
	w1, w2 := editiontest.ClueTuple("where", 0)
	ansTuple := w1 + " " + w2
	for _, b := range r.Bundles {
		var keys []string
		n := 0
		for _, name := range []string{bkFile, "k.txt"} {
			lines := bkFileLines(t, b, name)
			from := 0
			if name == bkFile {
				from = bkLines + 1
			}
			for i := from; i < len(lines); i++ {
				fs := strings.Fields(lines[i])
				if (i-from)%2 == 0 {
					if lines[i] != fmt.Sprintf("gap %d", n) {
						t.Fatalf("seat %s: line %d of %s is %q, want gap %d (a line that is no clue line moved)", b.Seat, i+1, name, lines[i], n)
					}
					n++
					continue
				}
				if len(fs) != 4 || fs[0] != "clue" {
					t.Fatalf("seat %s: line %d of %s is not a clue line", b.Seat, i+1, name)
				}
				if fs[2]+" "+fs[3] == ansTuple {
					ranks[len(keys)]++
				}
				keys = append(keys, fs[1])
			}
		}
		if len(keys) != bkLines || n != bkLines {
			t.Fatalf("seat %s: %d clue lines and %d gap lines, want %d and %d", b.Seat, len(keys), n, bkLines, bkLines)
		}
		for i := 1; i < len(keys); i++ {
			if keys[i-1] >= keys[i] {
				t.Errorf("seat %s: the keys of the clue lines are not strictly ascending in the order of their places", b.Seat)
			}
		}
	}
	if len(ranks) < 2 {
		t.Errorf("the answer's clue line has one place in all 20 seats (%v)", ranks)
	}
	if err := bkCheck(spec, tmpl, r.Bundles, bkAnswers(r)); err != nil {
		t.Errorf("B7 on the render: %v", err)
	}
}

// V113 (o4) (o5) (amendment 33, PR 4d): clue lines the renderer did not order are red: the
// reverse of the order of their keys, and the template's order (in each of 5 seats where it is not
// the order of the keys), one (o4) each. A clue line dropped from its places (a decoy's, another
// line of the same number of words put at the end of k.txt, so the layout is kept) is red by (o5)
// (and the decoy's clue line is not found, the keys' rule); one put twice (a decoy's clue line
// over the next one) is red by (o4) and (o5) (and the keys' rule). No violation names a value.
func TestBlock_O4O5ClueLinesNotOrderedDroppedOrTwiceAreRed(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, rdSeatNames(5)...)
	answers := bkAnswers(r)
	own := r.Bundles[0]
	k := bkFileLines(t, own, "k.txt")

	reversed := slices.Clone(k)
	slices.Reverse(reversed)
	bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(own, "k.txt", reversed)}, answers), own.Seat, r, bkO4)

	tested := 0
	for _, b := range r.Bundles {
		lines := bkFileLines(t, b, "k.txt")
		asTemplate := make([]string, len(lines))
		for j := range lines {
			asTemplate[j] = lines[bkClueAt(t, lines, j)]
		}
		if slices.Equal(asTemplate, lines) {
			continue
		}
		tested++
		bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(b, "k.txt", asTemplate)}, answers), b.Seat, r, bkO4)
	}
	if tested == 0 {
		t.Error("in no seat is the template's order of the clue lines another than the order of their keys: the case does not test")
	}

	a := bkClueAt(t, k, 0)
	decoyMissing := "lines of the shape of the block's clue lines that hold the words of the clue columns of a decoy's clue line"
	d := (a + 1) % len(k)
	dropped := append(slices.Delete(slices.Clone(k), d, d+1), "clue zz zz zz")
	bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(own, "k.txt", dropped)}, answers), own.Seat, r, bkO5, decoyMissing)

	i := 0
	for i == a || i+1 == a {
		i++
	}
	twice := slices.Clone(k)
	twice[i] = twice[i+1]
	bkWantAll(t, bkCheck(spec, tmpl, []*edition.Bundle{bkWithFile(own, "k.txt", twice)}, answers), own.Seat, r, bkO4, bkO5, decoyMissing)
}

// Amendment 33, security's condition (R1, 2026-11-30): the keys of a block are of one declaration,
// or the order of the clue lines ((r3)) would say which key is the answer's. E2 refuses a block
// whose answer's key (key-1, on the answer's line) is declared otherwise than the decoys' keys:
// another vocabulary, and the same words in another order (the draw is of the list, so another
// order is another draw); the renderer refuses it with E2 before it draws. With one declaration
// for every key the edition holds to E2.
func TestBlock_TheKeysOfABlockAreOfOneDeclaration(t *testing.T) {
	words := strings.Split(strings.Trim(editiontest.KeyVocab, "[]"), ", ")
	if len(words) < bkLines {
		t.Fatalf("KeyVocab has %d words", len(words))
	}
	other := make([]string, len(words))
	for i, w := range words {
		other[i] = "a" + w
	}
	permuted := slices.Clone(words)
	slices.Reverse(permuted)
	for _, c := range []struct{ name, answerKey string }{
		{"another vocabulary", "[[" + strings.Join(other, ", ") + "]]"},
		{"the same words in another order", "[[" + strings.Join(permuted, ", ") + "]]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			vocab := func(j int) string {
				if j == 1 {
					return c.answerKey
				}
				return editiontest.KeyVocab
			}
			spec := rdSpec(t, bkDocKeys(bkDay, true, false, vocab))
			tmpl := bkTemplate(spec, bkPlain)
			err := spec.CheckBlocksAndClues(demoCID, tmpl)
			vs := sbViolations(err)
			if len(vs) == 0 {
				t.Fatal("E2 accepts a block whose answer's key is declared otherwise than the decoys' keys")
			}
			for _, v := range vs {
				if v.Rule != edition.RuleSpecQuestion || !strings.Contains(v.Msg, "is declared otherwise than the slot at the same word") {
					t.Errorf("violation %v, want E2's 'declared otherwise'", v)
				}
			}
			_, rerr := edition.Render(edition.RenderInput{
				CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: tmpl,
				Key: rdKey(t, rdKeyText), Seats: []string{"seat-a"}, Previous: edition.NoPreviousSeats(),
			})
			specWantRules(t, rerr, edition.RuleSpecQuestion)
		})
	}
	if one := rdSpec(t, bkDocKeys(bkDay, true, false, bkSharedKeys)); one.CheckBlocksAndClues(demoCID, bkTemplate(one, bkPlain)) != nil {
		t.Error("keys of one declaration are refused")
	}
}

// E2 (e7) (amendment 33, PR 4d): a clue line of a block holds no mark of an answer or of a decoy,
// since (r3) moves the clue lines and B7 reads such a mark at its place. The mark of who's answer
// (a group in no block) at the end of every clue line (one slot, so the clue lines keep one shape,
// (e4)) is refused, once a clue line; the renderer refuses it with E2.
func TestBlock_AClueLineWithTheMarkOfAGroupIsRefused(t *testing.T) {
	spec := rdSpec(t, bkDoc(bkDay, true, false))
	tmpl := slices.Clone(bkTemplate(spec, bkPlain))
	for i, f := range tmpl {
		if f.Name != "k.txt" {
			continue
		}
		lines := strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
		for j := range lines {
			lines[j] += " {{ctf:who}}"
		}
		tmpl[i] = sbFile("k.txt", lines)
	}
	vs := sbViolations(spec.CheckBlocksAndClues(demoCID, tmpl))
	if len(vs) != bkLines {
		t.Errorf("%d violations, want %d (one a clue line): %v", len(vs), bkLines, vs)
	}
	for _, v := range vs {
		if v.Rule != edition.RuleSpecQuestion || !strings.Contains(v.Msg, "(e7)") || v.File != "k.txt" {
			t.Errorf("violation %v, want E2 (e7) on k.txt", v)
		}
	}
	_, err := edition.Render(edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: tmpl,
		Key: rdKey(t, rdKeyText), Seats: []string{"seat-a"}, Previous: edition.NoPreviousSeats(),
	})
	specWantRules(t, err, edition.RuleSpecQuestion)
}

// The renderer draws the keys of a block apart in a seat (amendment 32, PR 4c): with the bkLines
// keys of one vocabulary of 26 words, each of 30 seats rendered with the block has bkLines keys
// that differ, and B7 passes them. Rendered without the block, the same keys are drawn as they
// come, and a seat has two lines with one key (the case tests something: 30 seats without a meeting
// would be a chance below 1 in 10^11).
func TestBlock_TheRenderDrawsTheKeysOfABlockApart(t *testing.T) {
	seats := rdSeatNames(30)
	spec, tmpl, r := bkRender(t, bkDocKeys(bkDay, true, false, bkSharedKeys), bkPlain, seats...)
	for _, b := range r.Bundles {
		keys := map[string]bool{}
		for _, fs := range bkBlock(t, b) {
			keys[fs[3]] = true
		}
		if len(keys) != bkLines {
			t.Errorf("seat %s: the %d lines of the block have %d keys, want %d", b.Seat, bkLines, len(keys), bkLines)
		}
	}
	if err := bkCheck(spec, tmpl, r.Bundles, bkAnswers(r)); err != nil {
		t.Errorf("B7 on the render: %v", err)
	}
	_, _, plain := bkRender(t, bkDocKeys(bkDay, false, false, bkSharedKeys), bkPlain, seats...)
	met := false
	for _, b := range plain.Bundles {
		keys := map[string]bool{}
		for _, fs := range bkBlock(t, b) {
			keys[fs[3]] = true
		}
		met = met || len(keys) < bkLines
	}
	if !met {
		t.Error("without the block no seat has two lines with one key: the case does not show that the renderer draws the keys apart")
	}
}

// E2 (e5) (amendment 32): keys of a vocabulary of 6 words for a block of bkLines lines cannot be
// drawn apart in a seat, so the edition is refused by E2, and the renderer refuses it with E2
// before it draws.
func TestBlock_KeysOfASpaceBelowTheBlockAreRefused(t *testing.T) {
	small := func(int) string { return "[[ka, kb, kc, kd, ke, kf]]" }
	spec := rdSpec(t, bkDocKeys(bkDay, true, false, small))
	tmpl := bkTemplate(spec, bkPlain)
	v := sbWantOne(t, spec.CheckBlocksAndClues(demoCID, tmpl), edition.RuleSpecQuestion)
	if !strings.Contains(v.Msg, "(e5)") {
		t.Errorf("E2 = %v; want (e5)", v)
	}
	_, err := edition.Render(edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: tmpl,
		Key: rdKey(t, rdKeyText), Seats: []string{"seat-a"}, Previous: edition.NoPreviousSeats(),
	})
	specWantRules(t, err, edition.RuleSpecQuestion)
	if wide := rdSpec(t, bkDocKeys(bkDay, true, false, bkSharedKeys)); wide.CheckBlocksAndClues(demoCID, bkTemplate(wide, bkPlain)) != nil {
		t.Errorf("keys of 26 words for a block of %d lines are refused", bkLines)
	}
}

// V113 (r2): times that cannot all differ (bkLines lines, a window of 3 seconds) fail the render (E3,
// fail-closed); a window of 12 seconds makes the times meet often and is drawn again, and every
// block is in the strictly ascending order of its times.
func TestBlock_R2TimesOfABlockAreDrawnApart(t *testing.T) {
	spec := rdSpec(t, bkDoc("{from: 0, to: 3}", true, false))
	_, err := edition.Render(edition.RenderInput{
		CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: bkTemplate(spec, bkPlain),
		Key: rdKey(t, rdKeyText), Seats: []string{"seat-a"}, Previous: edition.NoPreviousSeats(),
	})
	specWantRules(t, err, edition.RuleSpecRender)
	if !strings.Contains(err.Error(), "could not be drawn") {
		t.Errorf("the times that must meet: %v", err)
	}
	spec, tmpl, r := bkRender(t, bkDoc("{from: 0, to: 12}", true, false), bkPlain, rdSeatNames(30)...)
	for _, b := range r.Bundles {
		block := bkBlock(t, b)
		for i := 1; i < len(block); i++ {
			if block[i-1][0] >= block[i][0] {
				t.Errorf("seat %s: two lines of the block are not in strictly ascending time", b.Seat)
			}
		}
	}
	if err := bkCheck(spec, tmpl, r.Bundles, bkAnswers(r)); err != nil {
		t.Errorf("B7 on the render of a narrow window: %v", err)
	}
}

// V113, the revision's case, kept as a negative case for good: B7 by position (the form before
// blocks, which a template without a block still gets) passes two bundles that the block form
// refuses. (a) Seat b holds seat a's answer in its column, on a line where seat a holds another
// value: by position the two seats differ everywhere, but their columns meet, and two seats that
// compare their columns learn something of a role. (b) A block in the reverse order of its times:
// by position every value is one of the group's, and only (o2) sees that the order is not the
// renderer's. Reading by position must not be what judges a block.
func TestBlock_ReadingByPositionMissesWhatTheBlockFormSees(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a", "seat-b")
	byPosition := rdSpec(t, bkDoc(bkDay, false, false))
	answers := bkAnswers(r)
	a, b := rdBundle(t, r, "seat-a"), rdBundle(t, r, "seat-b")
	blockA, blockB := bkBlock(t, a), bkBlock(t, b)
	ansA := answers["seat-a"]["q2"]
	skip := []int{0, bkRank(blockA, ansA), bkRank(blockB, answers["seat-b"]["q2"])}
	j := 0
	for slices.Contains(skip, j) {
		j++
	}
	blockB[j][1] = ansA
	pair := []*edition.Bundle{a, bkWithBlock(b, blockB)}
	if err := edition.CheckDecoySpread(demoCID, byPosition, rdQuestions(), tmpl, pair, nil); err != nil {
		t.Fatalf("(a) by position the pair passes (the case does not show the miss): %v", err)
	}
	bkWantOne(t, bkCheck(spec, tmpl, pair, answers), "seat-b", "an earlier seat holds a value of the column", r)

	reversed := bkCopy(blockA)
	slices.Reverse(reversed)
	alone := []*edition.Bundle{bkWithBlock(a, reversed)}
	if err := edition.CheckDecoySpread(demoCID, byPosition, rdQuestions(), tmpl, alone, nil); err != nil {
		t.Fatalf("(b) by position the reversed block passes (the case does not show the miss): %v", err)
	}
	bkWantOne(t, bkCheck(spec, tmpl, alone, answers), "seat-a", "strictly ascending", r)
}

// B7 does not run on a block it cannot read or without the answers: a block whose file the
// template does not have (E2 refuses it) and a render's bundles with no answers are refused, not
// passed.
func TestBlock_B7RefusesWhatItCannotRead(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a", "seat-b")
	err := bkCheck(spec, tmpl, r.Bundles, nil)
	specWantRules(t, err, edition.RuleDecoySpread)
	if !strings.Contains(err.Error(), "have no value") {
		t.Errorf("no answers: %v", err)
	}
	moved := rdSpec(t, bkDoc(bkDay, false, false).withBlocks(fmt.Sprintf("[{file: d.txt, from: 2, to: %d}]", bkLines+1)))
	err = bkCheck(moved, tmpl, r.Bundles, bkAnswers(r))
	specWantRules(t, err, edition.RuleDecoySpread)
	if !strings.Contains(err.Error(), "do not hold to E2") {
		t.Errorf("a block of a file the template does not have: %v", err)
	}
	rdNoLeak(t, "a block B7 cannot read", err, rdSecretValues(r))
}

// The digest of a practice render with a block is the digest of the ordered bytes: PracticeOutput
// writes the digest of the files it holds, and their block is in the order of its times.
func TestBlock_ThePracticeDigestIsOfTheOrderedBytes(t *testing.T) {
	spec := rdSpec(t, bkDoc(bkDay, true, false))
	p, err := edition.RenderPractice(demoCID, spec, rdQuestions(), bkTemplate(spec, bkPlain))
	if err != nil {
		t.Fatalf("RenderPractice: %v", err)
	}
	pf, err := edition.PracticeOutput(p)
	if err != nil {
		t.Fatalf("PracticeOutput: %v", err)
	}
	if !rdSameBundle(&edition.Bundle{Seat: edition.AnySeat, CID: demoCID, Files: pf.Evidence}, p.Bundles[0]) {
		t.Fatal("the practice files are not the render's bundle")
	}
	block := bkBlock(t, p.Bundles[0])
	for i := 1; i < len(block); i++ {
		if block[i-1][0] >= block[i][0] {
			t.Errorf("the practice block is not in strictly ascending time at line %d", i+1)
		}
	}
	if want := "*\t" + demoCID + "\t" + edition.BundleDigest(pf.Evidence) + "\n"; !strings.Contains(string(pf.Digests), want) {
		t.Errorf("the digests file does not hold the digest of the ordered bundle")
	}
}

// The answers RenderEvent's self check hands B7 are the rows it writes (seatAnswersOfRows): with
// all of them B7 passes the render, and with one seat's answer of the block's question taken out
// it refuses that seat (fail-closed), naming no value.
func TestBlock_TheSelfChecksAnswersAreTheRows(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a", "seat-b")
	all := edition.SeatAnswersOfRowsForTest(r.Rows)[demoCID]
	if err := bkCheck(spec, tmpl, r.Bundles, all); err != nil {
		t.Fatalf("B7 with the answers of the rows: %v", err)
	}
	delete(all["seat-b"], "q2")
	bkWantOne(t, bkCheck(spec, tmpl, r.Bundles, all), "seat-b", "have no value", r)
}

// SeatAnswers holds plaintext answers: it prints as a fixed string under every fmt verb and under
// encoding/json, alone, through a pointer, as a field, in a map and in a slice. Reading it is
// not changed (B7 reads the map).
func TestSeatAnswers_PrintsNoValue(t *testing.T) {
	const secret = "/SECRET-answer/0001"
	a := edition.SeatAnswers{"seat-a": {"q2": secret}}
	type holder struct{ A edition.SeatAnswers }
	for name, v := range map[string]any{
		"the value":   a,
		"a pointer":   &a,
		"in a struct": holder{A: a},
		"in a map":    map[string]edition.SeatAnswers{demoCID: a},
		"in a slice":  []edition.SeatAnswers{a},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, "SECRET") {
				t.Errorf("%s under %s prints a value: %q", name, verb, out)
			}
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Errorf("%s: json.Marshal: %v", name, err)
		}
		if strings.Contains(string(b), "SECRET") {
			t.Errorf("%s: json.Marshal prints a value: %s", name, b)
		}
	}
	if a.String() != a.GoString() || !strings.Contains(a.String(), "redacted") {
		t.Errorf("String %q and GoString %q, want one fixed string that says it is redacted", a.String(), a.GoString())
	}
	if a["seat-a"]["q2"] != secret {
		t.Error("the value cannot be read back: the redaction is of printing only")
	}
}

// R2's question (review of #698): an answer slot or a decoy written both in its block and on a
// line outside it (so that some of a question's marks would be read by position and the others
// in the block, and K counted twice or in part) is not an edition: E2 refuses it (a mark of a
// group that has a block is on no line outside its blocks), the renderer refuses it with E2, and
// B7 refuses to run on it. A second answer slot of one question is CheckQuestions's (E2:
// exactly one answer slot per per-seat question).
func TestBlock_AGroupBothInAndOutOfItsBlockIsRefused(t *testing.T) {
	spec, tmpl, r := bkRender(t, bkDoc(bkDay, true, false), bkPlain, "seat-a")
	for _, mark := range []string{"where", "where-d1"} {
		t.Run(mark, func(t *testing.T) {
			mixed := slices.Clone(tmpl)
			mixed[0] = edition.BundleFile{Name: mixed[0].Name, Data: append(slices.Clone(mixed[0].Data), []byte("again={{ctf:"+mark+"}}\n")...)}
			sbWantOne(t, spec.CheckBlocksAndClues(demoCID, mixed), edition.RuleSpecQuestion)
			_, err := edition.Render(edition.RenderInput{
				CID: demoCID, Questions: rdQuestions(), Spec: spec, Template: mixed,
				Key: rdKey(t, rdKeyText), Seats: []string{"seat-a"}, Previous: edition.NoPreviousSeats(),
			})
			specWantRules(t, err, edition.RuleSpecQuestion)
			err = bkCheck(spec, mixed, r.Bundles, bkAnswers(r))
			specWantRules(t, err, edition.RuleDecoySpread)
			if !strings.Contains(err.Error(), "do not hold to E2") {
				t.Errorf("B7 on the mixed template: %v", err)
			}
		})
	}
}
