package edition_test

// ADR-0056 amendment 36, the tool (4h), its core (A7-x PR 4h-1): the draw of `edition clue-draw` in
// memory (edition.DrawClueFilesForTest, the test door to drawClueEditions) on editiontest's clue
// fixture. The word of a run is read here with a regular expression of its own (cdRun), not with
// the tool's function, and E2 with the checks `edition check` calls. The salt's file, the edition
// root on disk and the output tree are 4h-2's, and so are their tests. Every value, the salts
// included, is a placeholder.

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

var (
	// cdHex is a stair of ids that E2 (e8) refuses; cdAddr addresses each in a /24 of its own (of
	// one /16) and cdAddrOne addresses of one /24, whose groups (amendment 37) E2 passes; cdNames a
	// column the tool does not draw.
	cdHex     = []string{"a1b2c3d4e5f1", "a1b2c3d4e5f2", "a1b2c3d4e5f3", "a1b2c3d4e5f4", "a1b2c3d4e5f5", "a1b2c3d4e5f6", "a1b2c3d4e5f7", "a1b2c3d4e5f8", "a1b2c3d4e5f9"}
	cdAddr    = []string{"10.0.3.1", "10.0.17.1", "10.0.29.1", "10.0.41.1", "10.0.52.1", "10.0.66.1", "10.0.71.1", "10.0.88.1", "10.0.93.1"}
	cdAddrOne = []string{"192.0.2.10", "192.0.2.33", "192.0.2.71", "192.0.2.140", "192.0.2.201", "192.0.2.222", "192.0.2.5", "192.0.2.97", "192.0.2.164"}
	cdNames   = []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india"}
	cdRun     = regexp.MustCompile(`[A-Za-z0-9]+(\.[A-Za-z0-9]+)*`)
)

// cdExtra are records outside the clue lines that hold words of the column, one with a port.
func cdExtra(w []string) []string {
	return []string{"parent " + w[0] + " child " + w[4], "dst " + w[2] + ":25 via " + w[0]}
}

// cdEdition is the clue fixture's edition (ClueSpec, ClueBlock, ClueLines) of the column words and
// the extra lines, in memory.
func cdEdition(words, extra []string) edition.ClueEditionForTest {
	return edition.ClueEditionForTest{Spec: []byte(editiontest.ClueSpec(words)), Template: []edition.BundleFile{
		{Name: "a.log", Data: []byte(editiontest.ClueBlock(len(words)))},
		{Name: "b.log", Data: []byte(editiontest.ClueLines(words, extra))},
	}}
}

// cdSalt is the i-th salt of the tests: 32 bytes of 0x51 + i.
func cdSalt(i int) []byte { return bytes.Repeat([]byte{byte(0x51 + i)}, 32) }

// cdQuestions is q1 of the attempts (the clue fixture's question: a timestamp of a 3600 s window,
// rsQuestionsOf) for each challenge given.
func cdQuestions(attempts int, cids ...string) map[string][]catalog.Question {
	qs := map[string][]catalog.Question{}
	for _, cid := range cids {
		qs[cid] = rsQuestionsOf(attempts)
	}
	return qs
}

// cdDraw draws the clue fixture of the column words (cdExtra's records), alone in the root, with q1
// of the attempts and salt i.
func cdDraw(words []string, attempts, salt int) (map[string]string, []edition.ClueColumnReport, int, error) {
	root := map[string]edition.ClueEditionForTest{editiontest.ClueCID: cdEdition(words, cdExtra(words))}
	return edition.DrawClueFilesForTest(cdSalt(salt), editiontest.ClueCID, nil, root, cdQuestions(attempts, editiontest.ClueCID))
}

// cdMap is the map file's old -> new, in its order.
func cdMap(t *testing.T, files map[string]string) (map[string]string, []string) {
	t.Helper()
	m := map[string]string{}
	var order []string
	for _, l := range strings.Split(strings.TrimSuffix(files[edition.ClueDrawMapFileName], "\n"), "\n")[1:] {
		f := strings.Split(l, "\t")
		if len(f) != 5 || f[0] != editiontest.ClueCID {
			t.Fatalf("a line of the map is not cid, block, word, old, new")
		}
		m[f[3]] = f[4]
		order = append(order, f[3])
	}
	return m, order
}

// cdReplace is data with every run (cdRun) that is a key of m replaced by its value.
func cdReplace(data string, m map[string]string) string {
	return cdRun.ReplaceAllStringFunc(data, func(w string) string {
		if n, ok := m[w]; ok {
			return n
		}
		return w
	})
}

// cdHolds fails unless the output of one draw of the fixture (its input in, words, the attempts) is
// the challenge's edition and the map, the input with the column's words replaced one to one and
// nothing else, holds to E2, and has the new words on the clue lines; it returns the new words in
// the order of the clue lines.
func cdHolds(t *testing.T, in edition.ClueEditionForTest, out map[string]string, words []string, attempts int) []string {
	t.Helper()
	m, order := cdMap(t, out)
	if !slices.Equal(order, words) {
		t.Fatalf("the map's old words are not the column's, in its order")
	}
	inv := map[string]string{}
	for o, n := range m {
		if slices.Contains(words, n) || inv[n] != "" {
			t.Fatalf("a new word is an old word or two old words have one")
		}
		inv[n] = o
	}
	cid := editiontest.ClueCID
	inputs := map[string]string{edition.SpecFileName: string(in.Spec)}
	for _, f := range in.Template {
		inputs[edition.TemplateDirName+"/"+f.Name] = string(f.Data)
	}
	paths := []string{edition.ClueDrawMapFileName}
	for rel := range inputs {
		paths = append(paths, cid+"/"+rel)
	}
	if got := slices.Sorted(maps.Keys(out)); !slices.Equal(got, slices.Sorted(slices.Values(paths))) {
		t.Fatalf("the output's files are %v, want the challenge's edition and the map", got)
	}
	for _, rel := range []string{edition.SpecFileName, edition.TemplateDirName + "/a.log", edition.TemplateDirName + "/b.log"} {
		src := inputs[rel]
		if got := out[cid+"/"+rel]; got == src && rel != edition.TemplateDirName+"/a.log" || cdReplace(got, inv) != src || cdReplace(src, m) != got {
			t.Errorf("%s: the output is not the input with the column's words replaced, and only them", rel)
		}
	}
	spec, err := edition.ParseSpec([]byte(out[cid+"/"+edition.SpecFileName]))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := []edition.BundleFile{{Name: "a.log", Data: []byte(out[cid+"/template/a.log"])}, {Name: "b.log", Data: []byte(out[cid+"/template/b.log"])}}
	qs := rsQuestionsOf(attempts)
	if err := errors.Join(spec.CheckQuestions(cid, qs), spec.CheckBlocksAndClues(cid, tmpl), spec.CheckClueGroups(cid, qs, tmpl)); err != nil {
		t.Errorf("the output does not hold to E2: %v", err)
	}
	var col []string
	for _, l := range strings.Split(out[cid+"/template/b.log"], "\n")[:len(words)] {
		col = append(col, strings.Fields(l)[5])
	}
	for j, w := range words {
		if col[j] != m[w] {
			t.Errorf("clue line %d does not hold the new word of its old one", j)
		}
	}
	return col
}

// The same salt and input give the same bytes; the output is the input with the column's words
// replaced (in every record, the one with a port too) and holds to E2, though the input's stair
// does not; another salt gives other words, and the answer's word at another rank among them.
func TestDrawClueEditions_HexColumnIsDrawnTheSameForOneSaltAndHoldsToE2(t *testing.T) {
	var outs [2]map[string]string
	for i := range outs {
		out, cols, draws, err := cdDraw(cdHex, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(cols) != 1 || cols[0] != (edition.ClueColumnReport{Block: 0, Word: 5, Words: 9, Places: 14, Kind: "hex12"}) || draws < 1 {
			t.Errorf("the report is %+v (draws %d)", cols, draws)
		}
		outs[i] = out
	}
	if !maps.Equal(outs[0], outs[1]) {
		t.Fatal("two draws of one salt and one input are not the same bytes")
	}
	in := cdEdition(cdHex, cdExtra(cdHex))
	ranks := map[int]bool{}
	for i := range 8 {
		out := outs[0]
		if i > 0 {
			var err error
			if out, _, _, err = cdDraw(cdHex, 1, i); err != nil {
				t.Fatal(err)
			}
		}
		col := cdHolds(t, in, out, cdHex, 1)
		for _, w := range col {
			if len(w) != 12 || strings.Trim(w, "0123456789abcdef") != "" || strings.Trim(w, "0123456789") == "" {
				t.Errorf("a new word is not 12 lower-case hex digits with a letter")
			}
		}
		sorted := slices.Sorted(slices.Values(col))
		ranks[slices.Index(sorted, col[0])] = true
	}
	if len(ranks) < 2 {
		t.Error("eight salts put the answer's word at one rank: the position is not drawn")
	}
}

// An address keeps its /24 and draws a last octet that is not round (amendment 38: not 0, 1, 254,
// 255 nor a multiple of 10); `address:port` is replaced too. Both shapes of the groups that tell
// nothing (amendment 37) are drawn: each in a /24 of its own, and all in one /24. The inputs hold
// round octets (cdAddr's .1, cdAddrOne's .10 and .140), which E2 refuses and the draw replaces.
func TestDrawClueEditions_AddressColumnKeepsEachSlash24(t *testing.T) {
	for _, words := range [][]string{cdAddr, cdAddrOne} {
		for salt := range 8 {
			cdKeepsSlash24(t, words, salt)
		}
	}
}

func cdKeepsSlash24(t *testing.T, words []string, salt int) {
	t.Helper()
	files, _, _, err := cdDraw(words, 1, salt)
	if err != nil {
		t.Fatal(err)
	}
	col := cdHolds(t, cdEdition(words, cdExtra(words)), files, words, 1)
	slash24 := func(ws []string, drawn bool) []string {
		var out []string
		for _, w := range ws {
			a := netip.MustParseAddr(w).As4()
			if drawn && edition.RoundLastOctetForTest(a[3]) {
				t.Errorf("a new address ends in a round octet (amendment 38)")
			}
			out = append(out, fmt.Sprintf("%d.%d.%d", a[0], a[1], a[2]))
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(slash24(col, true), slash24(words, false)) {
		t.Error("the /24s of the column are not the input's")
	}
}

// Three /24s of three addresses each: every draw is refused by the groups (the /24s are a partition
// neither of one group nor of a group for each word, amendment 37, and a draw keeps each /24), and
// the tool gives up after its limit with a rule's refusal and no output. The refusal names no
// word: no address of the column's /24s, the old words or the drawn ones.
func TestDrawClueEditions_GivesUpAfterTheLimit(t *testing.T) {
	files, cols, draws, err := cdDraw([]string{"10.0.1.5", "10.0.1.77", "10.0.1.200", "10.0.2.9", "10.0.2.66", "10.0.2.180", "10.0.3.14", "10.0.3.99", "10.0.3.250"}, 2, 2)
	var v *edition.Violation
	if !errors.As(err, &v) || draws != edition.ClueDrawMaxAttempts || !strings.Contains(err.Error(), "draws") {
		t.Fatalf("the draw = %v (draws %d), want the limit's refusal after %d draws", err, draws, edition.ClueDrawMaxAttempts)
	}
	if files != nil || cols != nil {
		t.Error("a draw that gave up has an output")
	}
	if regexp.MustCompile(`10\.0\.[0-9]+\.[0-9]+`).MatchString(err.Error()) {
		t.Error("the refusal names an address of the column")
	}
}

// E2's refusal of an also's replaced edition (q1 of 5 attempts wants more decoys than its 8) stops
// the first draw and is returned as it is: a rule's refusal, no output, and no word of the column,
// old or drawn (no run of 12 hex digits), in its text.
func TestDrawClueEditions_StopsAtAnAlsosRefusalAndNamesNoWord(t *testing.T) {
	qs := cdQuestions(1, editiontest.ClueCID)
	qs[editiontest.ClueOtherCID] = rsQuestionsOf(5)
	root := map[string]edition.ClueEditionForTest{editiontest.ClueCID: cdEdition(cdHex, cdExtra(cdHex)), editiontest.ClueOtherCID: cdEdition(cdNames, []string{"from " + cdHex[3]})}
	files, _, draws, err := edition.DrawClueFilesForTest(cdSalt(0), editiontest.ClueCID, []string{editiontest.ClueOtherCID}, root, qs)
	var v *edition.Violation
	if !errors.As(err, &v) || draws != 1 || files != nil {
		t.Fatalf("the draw = %v (draws %d), want the also's refusal at the first draw and no output", err, draws)
	}
	if regexp.MustCompile(`[0-9a-f]{12}`).MatchString(err.Error()) {
		t.Error("the refusal names a word of the column")
	}
}

// What the core refuses is an input error, with no output: a column it does not draw, a word of
// the column in another challenge's edition not given as also (which, given, is replaced there
// too), and an also whose edition holds no word of the column.
func TestDrawClueEditions_RefusesWhatItCannotDraw(t *testing.T) {
	hexEd := cdEdition(cdHex, cdExtra(cdHex))
	shared := cdEdition(cdNames, []string{"from " + cdHex[3]})
	qs := cdQuestions(1, editiontest.ClueCID, editiontest.ClueOtherCID)
	for _, c := range []struct {
		name    string
		root    map[string]edition.ClueEditionForTest
		alsoIDs []string
	}{
		{"a column of names", map[string]edition.ClueEditionForTest{editiontest.ClueCID: cdEdition(cdNames, cdExtra(cdNames))}, nil},
		{"a shared word without also", map[string]edition.ClueEditionForTest{editiontest.ClueCID: hexEd, editiontest.ClueOtherCID: shared}, nil},
		{"an also that holds no word", map[string]edition.ClueEditionForTest{editiontest.ClueCID: hexEd, editiontest.ClueOtherCID: cdEdition(cdNames, cdExtra(cdNames))}, []string{editiontest.ClueOtherCID}},
	} {
		var in *edition.InputError
		if files, _, _, err := edition.DrawClueFilesForTest(cdSalt(0), editiontest.ClueCID, c.alsoIDs, c.root, qs); !errors.As(err, &in) || files != nil {
			t.Errorf("%s: %v, want an *InputError and no output", c.name, err)
		}
	}
	files, _, _, err := edition.DrawClueFilesForTest(cdSalt(0), editiontest.ClueCID, []string{editiontest.ClueOtherCID},
		map[string]edition.ClueEditionForTest{editiontest.ClueCID: hexEd, editiontest.ClueOtherCID: shared}, qs)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cdMap(t, files)
	if got := files[editiontest.ClueOtherCID+"/template/b.log"]; !strings.Contains(got, "from "+m[cdHex[3]]+"\n") || strings.Contains(got, cdHex[3]) {
		t.Error("the word in the other challenge given as also was not replaced")
	}
}

// A salt shorter than 32 bytes and a call outside its contract (a cid or an also not in the root,
// the cid as an also, an also twice) are an input error before any draw; the same call with a salt
// of 32 bytes and the right scope draws.
func TestDrawClueEditions_RefusesAShortSaltAndAScopeNotInTheRoot(t *testing.T) {
	root := map[string]edition.ClueEditionForTest{editiontest.ClueCID: cdEdition(cdHex, cdExtra(cdHex)), editiontest.ClueOtherCID: cdEdition(cdNames, []string{"from " + cdHex[3]})}
	qs := cdQuestions(1, editiontest.ClueCID, editiontest.ClueOtherCID)
	other := []string{editiontest.ClueOtherCID}
	for _, c := range []struct {
		name    string
		salt    []byte
		cid     string
		alsoIDs []string
	}{
		{"an empty salt", []byte{}, editiontest.ClueCID, other},
		{"a salt of 31 bytes", cdSalt(0)[:31], editiontest.ClueCID, other},
		{"a cid not in the root", cdSalt(0), "03-clue", nil},
		{"an also not in the root", cdSalt(0), editiontest.ClueCID, []string{editiontest.ClueOtherCID, "03-clue"}},
		{"the cid as an also", cdSalt(0), editiontest.ClueCID, []string{editiontest.ClueOtherCID, editiontest.ClueCID}},
		{"an also twice", cdSalt(0), editiontest.ClueCID, []string{editiontest.ClueOtherCID, editiontest.ClueOtherCID}},
	} {
		var in *edition.InputError
		if files, _, draws, err := edition.DrawClueFilesForTest(c.salt, c.cid, c.alsoIDs, root, qs); !errors.As(err, &in) || files != nil || draws != 0 {
			t.Errorf("%s: %v (draws %d), want an *InputError before any draw", c.name, err, draws)
		}
	}
	if salt := cdSalt(0); len(salt) != 32 {
		t.Fatalf("the salt has %d bytes, want 32", len(salt))
	}
	if _, _, _, err := edition.DrawClueFilesForTest(cdSalt(0), editiontest.ClueCID, other, root, qs); err != nil {
		t.Fatalf("a salt of 32 bytes: %v", err)
	}
}

// cdHexWords is n words of length l, each a letter and digits (distinct).
func cdHexWords(n, l int, letter string) []string {
	out := make([]string, n)
	for j := range out {
		out[j] = letter + fmt.Sprintf("%0*d", l-1, 37*j+11)
	}
	return out
}

// The kinds of a column: hex of one length (8 to 64) and one case is drawn as hex of that length
// and case, with a letter in each word (a word of digits alone among them is drawn so too); a
// length of 7 or 65, both cases and digits alone are not the tool's.
func TestDrawClueEditions_KindsOfAColumn(t *testing.T) {
	mixed := cdHexWords(9, 12, "f")
	mixed[8] = strings.ToUpper(mixed[8])
	withDigits := cdHexWords(9, 12, "f")
	withDigits[3] = "123456789012"
	var digitsOnly []string
	for j := range 9 {
		digitsOnly = append(digitsOnly, fmt.Sprintf("%012d", 37*j+11))
	}
	for _, c := range []struct {
		name   string
		words  []string
		kind   string // "" = refused
		digits string
	}{
		{"upper-case hex of 12", cdHexWords(9, 12, "F"), "hex12", "0123456789ABCDEF"},
		{"hex of 8", cdHexWords(9, 8, "f"), "hex8", "0123456789abcdef"},
		{"hex of 64", cdHexWords(9, 64, "f"), "hex64", "0123456789abcdef"},
		{"a word of digits alone among hex", withDigits, "hex12", "0123456789abcdef"},
		{"hex of 7", cdHexWords(9, 7, "f"), "", ""},
		{"hex of 65", cdHexWords(9, 65, "f"), "", ""},
		{"both cases", mixed, "", ""},
		{"digits alone", digitsOnly, "", ""},
	} {
		files, cols, _, err := cdDraw(c.words, 1, 3)
		if c.kind == "" {
			var in *edition.InputError
			if !errors.As(err, &in) || !strings.Contains(err.Error(), "not the tool's") || files != nil {
				t.Errorf("%s: %v, want the input error of a column that is not the tool's", c.name, err)
			}
			continue
		}
		if err != nil || len(cols) != 1 || cols[0].Kind != c.kind {
			t.Errorf("%s: %v, columns %+v, want one column of %s", c.name, err, cols, c.kind)
			continue
		}
		for _, w := range cdHolds(t, cdEdition(c.words, cdExtra(c.words)), files, c.words, 1) {
			if len(w) != len(c.words[0]) || strings.Trim(w, c.digits) != "" || strings.Trim(w, "0123456789") == "" {
				t.Errorf("%s: a new word is not of the column's length and case with a letter", c.name)
			}
		}
	}
}

// Two clue columns (the clue lines `container <word> proc <word> daemon`, both words declared
// clues of the answer) that hold one word between them are refused: each word gets one new word.
func TestDrawClueEditions_RefusesAWordInTwoColumns(t *testing.T) {
	first, second := cdHexWords(9, 12, "a"), cdHexWords(9, 12, "b")
	second[4] = first[6]
	spec := strings.Replace(editiontest.ClueSpec(first), fmt.Sprintf("clues: [%q]", first[0]), fmt.Sprintf("clues: [%q, %q]", first[0], second[0]), 1)
	var lines strings.Builder
	for j := range first {
		fmt.Fprintf(&lines, "at {{ctf:c%d}} key {{ctf:k%d}} container %s proc %s daemon\n", j, j, first[j], second[j])
	}
	root := map[string]edition.ClueEditionForTest{editiontest.ClueCID: {Spec: []byte(spec), Template: []edition.BundleFile{
		{Name: "a.log", Data: []byte(editiontest.ClueBlock(len(first)))},
		{Name: "b.log", Data: []byte(lines.String())},
	}}}
	var in *edition.InputError
	if files, _, _, err := edition.DrawClueFilesForTest(cdSalt(0), editiontest.ClueCID, nil, root, cdQuestions(1, editiontest.ClueCID)); !errors.As(err, &in) || !strings.Contains(err.Error(), "twice") || files != nil {
		t.Errorf("a word in two clue columns: %v, want the input error of a word twice", err)
	}
}
