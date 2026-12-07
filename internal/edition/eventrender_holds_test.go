package edition_test

// editiontest.Held, the one function the tests of a render's output ask "does this output hold a
// secret of the render?" with (V80), and the cases that fix its strength both ways. A value of the
// render is a short token (4 hex digits is one), the output holds ids (the run id: 32 hex digits of
// crypto/rand; a fingerprint and a scope digest: 64; the name of a temporary: 16), so a plain
// substring search is red by chance (about once in 2,200 renders per value: run 47757826377 of CI).
// A short needle is searched in the text without its ids (editiontest.WithoutHexIDs); a long one,
// the key, in the text as it is. What must stay red: a value anywhere but in an id, and a key
// anywhere, an id's place included.

import (
	"os"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

// heldOne reports whether Held finds the one needle v in text.
func heldOne(text, v string) bool { return len(editiontest.Held(text, []string{v})) != 0 }

// isLowerHex reports whether s is one or more lower-case hex digits.
func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// renderOf is a good render: its event, its record and the values of its answers table.
func renderOf(t *testing.T) (ev *edition.RenderedEvent, record string, values []string) {
	t.Helper()
	f := newRfFix(t)
	ev, err := edition.RenderEvent(f.in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.outFile(edition.EventRenderRecordFileName))
	if err != nil {
		t.Fatal(err)
	}
	return ev, string(b), f.answerValues()
}

// The positive tie of the pattern to the product's form: the ids that WithoutHexIDs scrubs are
// the ones a real render writes. Its record and the line its command prints (the form is
// cmd/scoreboard's renderOK, tested there against the command) lose the run id, the fingerprint
// and the scope digest and keep what names them.
func TestWithoutHexIDs_TakesTheIDsOfARealRecord(t *testing.T) {
	ev, record, _ := renderOf(t)
	scope := edition.ScopeDigest([]string{editiontest.Evade, editiontest.CID})
	got := editiontest.WithoutHexIDs(record)
	if want := "# falco-ctf render-record v2\nrun-id\t<id>\nkey-fingerprint\t<id>\nscope\t<id>\n"; got != want {
		t.Errorf("a real record without its ids is %q, want %q", got, want)
	}
	for _, id := range []string{ev.RunID(), ev.KeyFingerprint(), scope} {
		if strings.Contains(got, id) {
			t.Errorf("the id %q is left in the record without its ids", id)
		}
	}
}

// A short needle that an id holds by chance, at every place of the id, is not held; the same needle
// anywhere else in the text is.
func TestHeld_AnIDThatHoldsAShortValueByChanceIsNotAValue(t *testing.T) {
	_, record, values := renderOf(t)
	short := map[string]bool{"e056": true, "abcd": true}
	for _, v := range values {
		if heldOne(record, v) {
			t.Fatalf("the record of a good render holds the value %q", v)
		}
		if isLowerHex(v) && len(v) < editiontest.RawSearchFrom {
			short[v] = true
		}
	}
	if len(short) < 3 {
		t.Fatalf("no short hex value of the render to put in an id (values %q): the test does not test", values)
	}
	at := func(v string, width, pos int) string {
		return strings.Repeat("0", pos) + v + strings.Repeat("0", width-len(v)-pos)
	}
	// each text has the id of its width only, the value at every place of the id.
	byWidth := map[int]func(v string, pos int) map[string]string{
		16: func(v string, pos int) map[string]string {
			return map[string]string{
				"temporary name":   "left beside --out (remove it): .out.tmp-" + at(v, 16, pos) + "\n",
				"name moved aside": "restore: .practice.old-" + at(v, 16, pos) + "\n",
			}
		},
		32: func(v string, pos int) map[string]string {
			return map[string]string{
				"run id of a record":     "# falco-ctf render-record v2\nrun-id\t" + at(v, 32, pos) + "\n",
				"run id of the one line": "ok run=" + at(v, 32, pos) + " seats=3 challenges=1\n",
			}
		},
		64: func(v string, pos int) map[string]string {
			return map[string]string{
				"fingerprint of a record":     "key-fingerprint\t" + at(v, 64, pos) + "\n",
				"scope digest of a record":    "scope\t" + at(v, 64, pos) + "\n",
				"fingerprint of the one line": "ok run=" + strings.Repeat("1", 32) + " key-fingerprint=" + at(v, 64, pos) + "\n",
			}
		},
	}
	for v := range short {
		for width, build := range byWidth {
			for pos := 0; pos+len(v) <= width; pos++ {
				for what, text := range build(v, pos) {
					if heldOne(text, v) {
						t.Errorf("%s with %q at %d of %d is taken for a value", what, v, pos, width)
					}
				}
			}
		}
	}
}

// A value written into the record is found wherever it is: a line of its own, a field of its own,
// in place of an id, glued to an id (before or after), in the header.
func TestHeld_AValueWrittenInTheRecordIsFound(t *testing.T) {
	_, record, values := renderOf(t)
	lines := strings.Split(strings.TrimSuffix(record, "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[1], "run-id\t") {
		t.Fatalf("the record is %q; want the header and three lines", record)
	}
	runID := strings.TrimPrefix(lines[1], "run-id\t")
	for _, v := range values {
		mutants := map[string]string{
			"a line of its own":       record + v + "\n",
			"a line with a key":       record + "value\t" + v + "\n",
			"a fourth field":          strings.Replace(record, "scope\t", "scope\t"+v+"\t", 1),
			"in place of the run id":  strings.Replace(record, runID, v, 1),
			"glued after the run id":  strings.Replace(record, runID, runID+v, 1),
			"glued before the run id": strings.Replace(record, runID, v+runID, 1),
			"glued after the digest":  strings.Replace(record, lines[3], lines[3]+v, 1),
			"in the header":           strings.Replace(record, "v2", "v2 "+v, 1),
		}
		for what, text := range mutants {
			if text == record {
				t.Fatalf("%s: the mutant is the record: the test does not test", what)
			}
			if !heldOne(text, v) {
				t.Errorf("a record with the value %q %s is not taken for one that holds a value", v, what)
			}
		}
	}
}

// The key is searched in the text as it is: a key (112 hex digits here, 64 the least an event's key
// has) written in the place of an id, or inside one, is found; so is a needle as wide as an id (16,
// 32, 64 hex digits) in the id's place, which is not a value that an id holds by chance.
func TestHeld_AKeyOrALongNeedleInTheSlotOfAnIDIsFound(t *testing.T) {
	key := strings.TrimSuffix(editiontest.KeyText(), "\n")
	if len(key) < 64 || !isLowerHex(key) {
		t.Fatalf("the fixture's key is %d characters: the test needs at least 64 hex digits", len(key))
	}
	run := strings.Repeat("0", 32)
	fp := strings.Repeat("a", 64)
	for _, k := range []string{key, key[:64], key[:32], key[:16]} {
		cases := map[string]string{
			"the key in place of the fingerprint":    "ok run=" + run + " seats=3 challenges=1 key-fingerprint=" + k + "\n",
			"the key in place of the record's":       "key-fingerprint\t" + k + "\n",
			"the key in place of the scope digest":   "scope\t" + k + "\n",
			"the key in place of the run id":         "run-id\t" + k + "\n",
			"the key glued after the fingerprint":    "key-fingerprint\t" + fp + k + "\n",
			"the key beside a temporary's name":      ".out.tmp-0000000000000000 " + k + "\n",
			"the key in place of a temporary's hex":  ".out.tmp-" + k + "\n",
			"the key in a message with no id around": "the key is " + k + "\n",
		}
		for what, text := range cases {
			if got := editiontest.Held(text, []string{k}); len(got) != 1 {
				t.Errorf("%d-digit needle, %s: held %q, want it", len(k), what, got)
			}
		}
	}
	if got := editiontest.Held("key-fingerprint="+fp+"\n", []string{key, "", "e056"}); len(got) != 0 {
		t.Errorf("a text with no key and no value holds %q (an empty needle is never held)", got)
	}
}
