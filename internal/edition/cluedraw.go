package edition

// cluedraw.go is the core of the tool of ADR-0056 amendment 36 (4h, A7-x PR 4h-1): the draw of
// `scoreboard edition clue-draw`, in memory (drawClueEditions). The salt's file, the edition root's
// reading, the output's writing are cluedrawio.go's (4h-2: DrawClues and MakeClueSalt, which
// cmd/scoreboard's `edition clue-draw` and `edition clue-salt` call): the output tree and its map
// (clue-draw-map.tsv) are the answers themselves, kept as the flags are (never in the public repo),
// and a salt is made anew for each event. The
// K+1 words of a clue column were written by hand, and a hand leaves a habit in their shape and in
// the answer's rank (2026-12-01: challenge 50's stair of ids and median answer, challenge 51's
// addresses). E2 (e8) refuses the shapes; no check can refuse a rank in one edition (a public
// exclusion helps a guess), so the values are drawn here, uniformly (security-engineer's
// conditions, 2026-12-01):
//
//   - every clue column of every block of the challenge is drawn, all its K+1 words, the answer's
//     included. The kind is the column's: hex digits of one length (8 to 64) and one case give
//     that many digits of that case; IPv4 addresses keep each word's /24 and draw its last octet
//     from the octets that are not round (drawableLastOctets: not 0, 1, 254, 255 nor a multiple of
//     10; amendment 38, fix F-M3, decided as a rule and not by looking at a result), so the sizes of
//     the column's groups of /8, /16, /24 and kind are kept. Any other
//     column (names, a hex id with a prefix, an address with a port) is refused: not the tool's;
//   - a drawn word is no word of the edition root (of any challenge in it) and no other drawn
//     word: the values are drawn uniformly from the free ones;
//   - after the values, a uniform permutation puts them on the clue lines, so which value the
//     answer's clue line gets is the tool's too. Nothing here reads which line is the answer's or
//     sorts a value (cluedraw_source_test.go holds this file to it);
//   - the edition with the drawn words is held to E2 (CheckQuestions, CheckBlocksAndClues,
//     CheckClueGroups). When every refusal is one of (e8)'s or of its groups' for the challenge
//     (clueDrawRedrawable), every column is drawn again; any other refusal stops the tool, and
//     after ClueDrawMaxAttempts draws it gives up (a *Violation: exit 1);
//   - the values are HMAC-SHA256 keyed by the salt over the challenge, the column, the draw's
//     number and the column's old words (clueStream): the same salt and input give the same
//     output, byte for byte. The salt is given as bytes; nothing here makes, reads or shows it.
//
// A word is a maximal run of ASCII letters and digits with single dots between them (clueRuns):
// an address is a word in `address:port` and in a URL, not at the head of a longer address.
// Every run that is an old word is replaced, in the challenge's edition.yaml and template; such a
// run in another challenge of the root refuses the draw, unless that challenge is given (also):
// its files are replaced too and held to E2 as they are (a refusal of it stops the tool). Each
// replaced file is held to its input (clueReplaced) and the clue columns to the drawn words.
//
// The output is the files of a new tree (clueDrawFiles): <cid>/edition.yaml and <cid>/template/
// of each challenge replaced, and ClueDrawMapFileName (old word, new word). No error and no report
// holds a word or the salt.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

const (
	// ClueDrawMaxAttempts is how many draws drawClueEditions makes before it gives up.
	ClueDrawMaxAttempts = 64
	// ClueDrawMapFileName is the table of the old and the new words, at the top of the output.
	ClueDrawMapFileName = "clue-draw-map.tsv"
	clueDrawMapHeader   = "# falco-ctf clue-draw-map v1 (cid, block, word, old, new)"
	clueDrawLabel       = "falco-ctf clue-draw v1"
	// clueDrawTries bounds the draws of one word: a space with no free value left is refused.
	clueDrawTries = 4096
	// minClueDrawSalt is the shortest salt drawClueEditions takes, in bytes.
	minClueDrawSalt = 32
)

// The kinds of a column the tool draws.
const (
	clueDrawHex = iota + 1
	clueDrawAddress
)

// clueDrawRefusals are the texts of E2's refusals that a draw changes: (e8) on the words of a
// column, and its groups. A refusal of a column's place or of a block's clues is not one. Each is
// a public rule decided by the edition's values alone, and a refusal draws every column's values
// and placing anew (security-engineer, 2026-12-01 and 2026-12-02, #720); a check that reads the
// answer is added here only once the ADR has made it a public rule, and under R1. The groups of
// amendment 37 (msgClueKindMixedKinds, msgClueKindAddressMixed) are among them: a draw of a hex
// column gives one kind, so it changes the first; an address keeps its /24, so no draw changes the
// second, and a column of mixed /24s is refused at the limit (it is written again before a draw).
// The round octet of amendment 38 (msgClueKindAddressRound) is one too: a drawn octet is never
// round (drawableLastOctets), so a draw changes it. A column of mixed kinds (msgClueKindAddressPart,
// fix F-M2) is not, nor one of mixed shapes (msgClueKindEndpointPart): the tool draws a column of
// one kind only.
var clueDrawRefusals = []string{
	msgClueKindTime, msgClueKindEmpty, msgClueKindNumber, msgClueKindShortHex, msgClueKindSteppedHex,
	msgClueKindStepButOne, msgClueKindSameStep, msgClueKindSameDigits, msgClueKindAnswerKind,
	msgClueKindMixedKinds, msgClueKindAddressTwice, msgClueKindAddressStepped, msgClueKindAddressButOne,
	msgClueKindAddressRun, msgClueKindAddressGroup, msgClueKindAddressMixed, msgClueKindAddressRound,
}

// ClueColumnReport is one drawn column: its block and word (indexes), its kind, the words drawn
// and the places they were replaced at. No word.
type ClueColumnReport struct {
	Block  int
	Word   int
	Words  int
	Places int
	Kind   string
}

// clueStream is the values of one column's draw: HMAC-SHA256(salt, msg ‖ counter), 8 bytes at a
// time. msg is the label, the challenge, the column, the draw's number and the column's old words,
// joined by a NUL (no part holds one).
type clueStream struct {
	salt []byte
	msg  []byte
	buf  []byte
	ctr  uint64
}

func newClueStream(salt []byte, cid string, c drawColumn, draw int) *clueStream {
	parts := append([]string{clueDrawLabel, cid, strconv.Itoa(c.block), strconv.Itoa(c.word), strconv.Itoa(draw)}, c.old...)
	return &clueStream{salt: salt, msg: []byte(strings.Join(parts, "\x00"))}
}

func (s *clueStream) next() uint64 {
	if len(s.buf) < 8 {
		m := hmac.New(sha256.New, s.salt)
		m.Write(s.msg)
		m.Write(binary.BigEndian.AppendUint64(nil, s.ctr))
		s.buf, s.ctr = m.Sum(nil), s.ctr+1
	}
	v := binary.BigEndian.Uint64(s.buf)
	s.buf = s.buf[8:]
	return v
}

// below is uniform on [0, n), n > 0: a value above the largest multiple of n is drawn again.
func (s *clueStream) below(n uint64) uint64 {
	top := math.MaxUint64 - (math.MaxUint64%n+1)%n
	for {
		if v := s.next(); v <= top {
			return v % n
		}
	}
}

// drawColumn is one clue column to draw: its block, its word (the index of the clue column), its
// words on the clue lines in their order, its kind and a hex column's digits.
type drawColumn struct {
	block  int
	word   int
	old    []string
	kind   int
	digits string
}

func (c drawColumn) where() string { return fmt.Sprintf("blocks[%d] word %d", c.block, c.word) }

func (c drawColumn) kindName() string {
	if c.kind == clueDrawAddress {
		return "ipv4-keep-24"
	}
	return "hex" + strconv.Itoa(len(c.old[0]))
}

// clueDrawKind is the kind the tool draws words of for these words: every one an IPv4 address
// (parseIPv4), or every one hex digits of one length (8 to 64) and one case, a letter among them
// (with the digits of that case); 0 for any other column.
func clueDrawKind(words []string) (int, string) {
	addr := true
	for _, w := range words {
		if _, ok := parseIPv4(w); !ok {
			addr = false
		}
	}
	if addr {
		return clueDrawAddress, ""
	}
	lower, upper := false, false
	for _, w := range words {
		if len(w) != len(words[0]) || len(w) < 8 || len(w) > 64 || !isHexDigits(w) {
			return 0, ""
		}
		lower = lower || strings.ContainsAny(w, "abcdef")
		upper = upper || strings.ContainsAny(w, "ABCDEF")
	}
	switch {
	case lower && !upper:
		return clueDrawHex, "0123456789abcdef"
	case upper && !lower:
		return clueDrawHex, "0123456789ABCDEF"
	}
	return 0, ""
}

// clueDrawColumns is the clue columns of an edition, block by block, each in the order of its clue
// lines (the reading E2 has: blockCluesOf, clueColumnWords). An edition whose clue lines cannot be
// read, a column of no kind the tool draws and a word twice in the columns are an *InputError.
func clueDrawColumns(spec *Spec, tmpl []BundleFile) ([]drawColumn, error) {
	forms, err := spec.blockForms(tmpl)
	if err != nil {
		return nil, inputErr("the blocks of the edition cannot be read")
	}
	x, bad := newRowIndex(tmpl, forms)
	if bad != "" {
		return nil, inputErr("a file of the template has a " + MarkOpen + " that is not a mark")
	}
	clues, ok := blockCluesOf(forms, spec.newGroupIndex(), x)
	if !ok || len(clues) == 0 {
		return nil, inputErr("the edition has no block whose clue lines can be read (E2 (e1) to (e3)): there is no clue column to draw")
	}
	var out []drawColumn
	seen := map[string]bool{}
	for i, bc := range clues {
		for _, col := range bc.cols {
			c := drawColumn{block: i, word: col}
			words, ok := clueColumnWords(bc, col)
			if !ok {
				return nil, inputErr("the clue column of " + c.where() + " holds a mark (E2 (e4))")
			}
			c.old = words
			if c.kind, c.digits = clueDrawKind(words); c.kind == 0 {
				return nil, inputErr("the clue column of " + c.where() + " is not the tool's: it draws hex ids of one length (8 to 64) and one case, and IPv4 addresses, and nothing else")
			}
			for _, w := range words {
				if seen[w] {
					return nil, inputErr("a word of the clue column of " + c.where() + " is in the clue columns twice: the tool gives each word one new word")
				}
				seen[w] = true
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// draw is the column's new words of one draw: first a value for each old word (hex: as many
// digits; an address: the old word's /24 and a last octet that is not round, drawableLastOctets:
// amendment 38), each free, not drawn
// already and of the column's kind as E2 reads a word (drawn again otherwise, so uniform on those
// values), then a uniform permutation that puts them on the clue lines. A word with no such value
// in clueDrawTries is an *InputError.
//
// E2's clueKind reads a hex word of digits and at most 3 letters after them as a number, and (e8)
// (4) refuses the answer's word of a kind of its own: such a value is no value of a hex column, or
// the draws E2 refuses would leave it on a decoy only, and its kind would tell a decoy.
func (c drawColumn) draw(s *clueStream, free func(string) bool) ([]string, error) {
	vals := make([]string, 0, len(c.old))
	for _, w := range c.old {
		v, ok := "", false
		for try := 0; try < clueDrawTries && !ok; try++ {
			v = c.value(s, w)
			ok = free(v) && !slices.Contains(vals, v) && (c.kind == clueDrawAddress || clueKind(v) == clueKindHex)
		}
		if !ok {
			return nil, inputErr("the clue column of " + c.where() + " has too few free values to draw")
		}
		vals = append(vals, v)
	}
	for i := len(vals) - 1; i > 0; i-- {
		j := s.below(uint64(i + 1))
		vals[i], vals[j] = vals[j], vals[i]
	}
	return vals, nil
}

func (c drawColumn) value(s *clueStream, old string) string {
	if c.kind == clueDrawAddress {
		a, _ := parseIPv4(old)
		octets := drawableLastOctets()
		a = a&^0xff | octets[s.below(uint64(len(octets)))]
		return fmt.Sprintf("%d.%d.%d.%d", a>>24, a>>16&0xff, a>>8&0xff, a&0xff)
	}
	b := make([]byte, len(old))
	for i := range b {
		b[i] = c.digits[s.below(16)]
	}
	return string(b)
}

// clueRuns is the [start, end) of the words of data: the maximal runs of ASCII letters and digits
// and of the dots that have one of those on both sides.
func clueRuns(data []byte) [][2]int {
	alnum := func(i int) bool { return i >= 0 && i < len(data) && (isDigit(data[i]) || isASCIILetter(data[i])) }
	var out [][2]int
	start := -1
	for i := 0; i <= len(data); i++ {
		in := alnum(i) || (start >= 0 && i < len(data) && data[i] == '.' && alnum(i+1))
		switch {
		case in && start < 0:
			start = i
		case !in && start >= 0:
			out = append(out, [2]int{start, i})
			start = -1
		}
	}
	return out
}

// replaceRuns is data with every run that is a key of m replaced by its value, in one pass; counts
// (when not nil) adds the places of each key.
func replaceRuns(data []byte, m map[string]string, counts map[string]int) []byte {
	var out bytes.Buffer
	last := 0
	for _, r := range clueRuns(data) {
		w := string(data[r[0]:r[1]])
		nw, ok := m[w]
		if !ok {
			continue
		}
		out.Write(data[last:r[0]])
		out.WriteString(nw)
		last = r[1]
		if counts != nil {
			counts[w]++
		}
	}
	out.Write(data[last:])
	return out.Bytes()
}

// clueReplaced holds a replaced file to its input (requirement 8 of amendment 36): as many lines,
// the inverse replacement gives the input back byte for byte (only the runs of the old words
// changed, each to its new word), and, for a template file, the same marks in the same order.
func clueReplaced(before, after []byte, m map[string]string, template bool) error {
	inv := make(map[string]string, len(m))
	for o, n := range m {
		inv[n] = o
	}
	if bytes.Count(before, []byte("\n")) != bytes.Count(after, []byte("\n")) || !bytes.Equal(replaceRuns(after, inv, nil), before) {
		return inputErr("the replacement of the clue words changed more than those words")
	}
	if !template {
		return nil
	}
	a, errA := ScanMarks(before)
	b, errB := ScanMarks(after)
	if errA != nil || errB != nil || !slices.EqualFunc(a, b, func(x, y TemplatePart) bool { return x.Slot == y.Slot }) {
		return inputErr("a clue word is in the name of a mark of the template")
	}
	return nil
}

// replaceEdition is ed with the runs of m replaced in its edition.yaml and in each template file.
func replaceEdition(ed *eventEdition, m map[string]string, counts map[string]int) (*eventEdition, error) {
	out := &eventEdition{specData: replaceRuns(ed.specData, m, counts)}
	if err := clueReplaced(ed.specData, out.specData, m, false); err != nil {
		return nil, err
	}
	for _, f := range ed.template {
		d := replaceRuns(f.Data, m, counts)
		if err := clueReplaced(f.Data, d, m, true); err != nil {
			return nil, err
		}
		out.template = append(out.template, BundleFile{Name: f.Name, Data: d})
	}
	return out, nil
}

// clueDrawE2 is E2 on an edition, as `edition check` holds one: E1 (ParseSpec), CheckQuestions,
// CheckBlocksAndClues and CheckClueGroups.
func clueDrawE2(cid string, qs []catalog.Question, ed *eventEdition) error {
	spec, err := ParseSpec(ed.specData)
	if err != nil {
		return err
	}
	return errors.Join(spec.CheckQuestions(cid, qs), spec.CheckBlocksAndClues(cid, ed.template), spec.CheckClueGroups(cid, qs, ed.template))
}

// clueDrawRedrawable reports whether err has a refusal and every refusal in it is one a draw
// changes: a *Violation of E2 for cid whose text is one of clueDrawRefusals. Anything else (another
// rule, another challenge, a count of the violations not listed) is not.
func clueDrawRedrawable(err error, cid string) bool {
	n, ok := 0, true
	var walk func(error)
	walk = func(e error) {
		switch x := e.(type) {
		case *Violation:
			n++
			ok = ok && x.Rule == RuleSpecQuestion && x.CID == cid && slices.Contains(clueDrawRefusals, x.Msg)
		case interface{ Unwrap() []error }:
			for _, p := range x.Unwrap() {
				walk(p)
			}
		default:
			ok = false
		}
	}
	walk(err)
	return ok && n > 0
}

// clueDrawn is what drawClueEditions gives: the draws made (the number of the draw it stopped at,
// ClueDrawMaxAttempts when it gave up), and, when a draw passed, the files of the output
// (clueDrawFiles) and the report of each column.
type clueDrawn struct {
	draws   int
	files   []outputFile
	columns []ClueColumnReport
}

// drawClueEditions is the draw of `edition clue-draw`, as the header of this file says, in memory:
// salt is the salt's bytes, cid the challenge whose clue columns are drawn and alsoIDs the other
// challenges whose files are replaced with it (--also); ids and eds are the edition root (every
// challenge of it, in order) and qs the questions of cid and of each of alsoIDs. Its caller has
// held the input to E2 (nothing of an also, and nothing of cid but what a draw changes, is
// refused). A salt shorter than minClueDrawSalt, and a cid or an also that is not in eds or is
// given twice (the cid as an also too), are an *InputError, before any draw. It reads and writes
// no file; the errors are the kinds the command turns into exit codes.
func drawClueEditions(salt []byte, cid string, alsoIDs []string, ids []string, eds map[string]*eventEdition, qs map[string][]catalog.Question) (clueDrawn, error) {
	var out clueDrawn
	if len(salt) < minClueDrawSalt {
		return out, inputErr(fmt.Sprintf("the salt is shorter than %d bytes", minClueDrawSalt))
	}
	scope := append([]string{cid}, alsoIDs...)
	for i, id := range scope {
		if eds[id] == nil || slices.Contains(scope[:i], id) {
			return out, inputErr("cid and each also are challenges of the edition root, each given once")
		}
	}
	spec, err := ParseSpec(eds[cid].specData)
	if err != nil {
		return out, err
	}
	cols, err := clueDrawColumns(spec, eds[cid].template)
	if err != nil {
		return out, err
	}
	old := map[string]bool{}
	for _, c := range cols {
		for _, w := range c.old {
			old[w] = true
		}
	}
	// taken is every word of the root; a word of the columns elsewhere needs its challenge in scope.
	taken := map[string]bool{}
	for _, id := range ids {
		holds := false
		for _, data := range append([][]byte{eds[id].specData}, bundleData(eds[id].template)...) {
			for _, r := range clueRuns(data) {
				w := string(data[r[0]:r[1]])
				taken[w], holds = true, holds || old[w]
			}
		}
		switch also := slices.Contains(scope[1:], id); {
		case also && !holds:
			return out, inputErr("--also " + id + ": no file of its edition holds a word of the drawn columns")
		case !also && holds && id != scope[0]:
			return out, inputErr("a word of the drawn columns is a word of the edition of " + id + " too: give --also " + id + " to replace it there as well, or write it otherwise")
		}
	}
	var last error
	for out.draws = 1; out.draws <= ClueDrawMaxAttempts; out.draws++ {
		m := map[string]string{}
		drawn := map[string]bool{}
		free := func(w string) bool { return !taken[w] && !drawn[w] }
		for _, c := range cols {
			vals, err := c.draw(newClueStream(salt, cid, c, out.draws), free)
			if err != nil {
				return out, err
			}
			for j, w := range c.old {
				m[w], drawn[vals[j]] = vals[j], true
			}
		}
		next := map[string]*eventEdition{}
		counts := map[string]int{}
		var stop error
		for _, id := range scope {
			if next[id], err = replaceEdition(eds[id], m, counts); err != nil {
				return out, err
			}
			if id != cid {
				stop = errors.Join(stop, clueDrawE2(id, qs[id], next[id]))
			}
		}
		if stop != nil {
			return out, stop
		}
		if err := clueDrawE2(cid, qs[cid], next[cid]); err != nil {
			if !clueDrawRedrawable(err, cid) {
				return out, err
			}
			last = err
			continue
		}
		if err := clueColumnsHold(next[cid], cols, m); err != nil {
			return out, err
		}
		var cr []ClueColumnReport
		for _, c := range cols {
			places := 0
			for _, w := range c.old {
				places += counts[w]
			}
			cr = append(cr, ClueColumnReport{Block: c.block, Word: c.word, Words: len(c.old), Places: places, Kind: c.kindName()})
		}
		out.files, out.columns = clueDrawFiles(cid, scope, next, cols, m), cr
		return out, nil
	}
	out.draws = ClueDrawMaxAttempts
	limit := newSpecViolation(RuleSpecQuestion, fmt.Sprintf("every one of the %d draws of the clue columns was refused by E2's (e8) or its groups (the last draw's refusals follow): a column that no draw passes is written otherwise (ADR-0056 amendment 36, the tool (4h))", ClueDrawMaxAttempts), 0, cid, "", "", "", nil)
	return out, errors.Join(limit, last)
}

func bundleData(files []BundleFile) [][]byte {
	out := make([][]byte, 0, len(files))
	for _, f := range files {
		out = append(out, f.Data)
	}
	return out
}

// clueColumnsHold holds the replaced edition's clue columns to the draw: the same columns, each
// clue line's word the new word of its old one.
func clueColumnsHold(ed *eventEdition, cols []drawColumn, m map[string]string) error {
	spec, err := ParseSpec(ed.specData)
	if err != nil {
		return err
	}
	now, err := clueDrawColumns(spec, ed.template)
	if err != nil {
		return err
	}
	ok := len(now) == len(cols)
	for i := 0; ok && i < len(cols); i++ {
		ok = now[i].block == cols[i].block && now[i].word == cols[i].word && len(now[i].old) == len(cols[i].old)
		for j := 0; ok && j < len(cols[i].old); j++ {
			ok = now[i].old[j] == m[cols[i].old[j]]
		}
	}
	if !ok {
		return inputErr("the clue columns of the replaced edition do not hold the drawn words")
	}
	return nil
}

// clueDrawFiles is the output tree: the replaced edition of each challenge of scope, and the map.
func clueDrawFiles(cid string, scope []string, next map[string]*eventEdition, cols []drawColumn, m map[string]string) []outputFile {
	var files []outputFile
	for _, id := range scope {
		files = append(files, outputFile{Path: id + "/" + SpecFileName, Data: next[id].specData})
		for _, f := range next[id].template {
			files = append(files, outputFile{Path: id + "/" + TemplateDirName + "/" + f.Name, Data: f.Data})
		}
	}
	var b strings.Builder
	b.WriteString(clueDrawMapHeader + "\n")
	for _, c := range cols {
		for _, w := range c.old {
			fmt.Fprintf(&b, "%s\tblocks[%d]\t%d\t%s\t%s\n", cid, c.block, c.word, w, m[w])
		}
	}
	return append(files, outputFile{Path: ClueDrawMapFileName, Data: []byte(b.String())})
}
