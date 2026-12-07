package edition_test

// The assertion "the render record holds no value of the render" (V80), and the cases that fix
// its strength both ways. A value of the render is a short token (4 hex digits is one), the
// record holds the run id (32 hex digits of crypto/rand), so a plain substring search of the
// record is red by chance (about once in 2,200 renders per value, run 47757826377 of CI). The
// search is made on the record without its ids (editiontest.WithoutHexIDs): the id is not a
// value. What must stay red: a value written anywhere else in the record.

import (
	"os"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

// holdsValue reports whether text holds the value v anywhere but in an id it carries by grammar.
func holdsValue(text, v string) bool {
	return strings.Contains(editiontest.WithoutHexIDs(text), v)
}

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

// renderRecordOf is a good render's record and the values of its answers table.
func renderRecordOf(t *testing.T) (record string, values []string) {
	t.Helper()
	f := newRfFix(t)
	if _, err := edition.RenderEvent(f.in); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.outFile(edition.EventRenderRecordFileName))
	if err != nil {
		t.Fatal(err)
	}
	return string(b), f.answerValues()
}

// The record of a render holds no value, and an id that holds a value by chance (at any place of
// the id: run id, fingerprint, scope digest, a temporary name) does not make a value of it.
func TestHoldsValue_AnIDThatHoldsAValueByChanceIsNotAValue(t *testing.T) {
	record, values := renderRecordOf(t)
	short := map[string]bool{"e056": true}
	for _, v := range values {
		if holdsValue(record, v) {
			t.Fatalf("the record of a good render holds the value %q", v)
		}
		if isLowerHex(v) && len(v) <= 16 {
			short[v] = true
		}
	}
	if len(short) < 2 {
		t.Fatalf("no hex value of the render to put in an id (values %q): the test does not test", values)
	}
	at := func(v string, width, pos int) string {
		return strings.Repeat("0", pos) + v + strings.Repeat("0", width-len(v)-pos)
	}
	for v := range short {
		for pos := 0; pos+len(v) <= 16; pos++ {
			cases := map[string]string{
				"run id of a record":       "# falco-ctf render-record v2\nrun-id\t" + at(v, 32, pos) + "\n",
				"fingerprint of a record":  "key-fingerprint\t" + at(v, 64, pos) + "\n",
				"scope digest of a record": "scope\t" + at(v, 64, pos) + "\n",
				"run id of the one line":   "ok run=" + at(v, 32, pos) + " seats=3 challenges=1 key-fingerprint=" + at(v, 64, pos) + "\n",
				"temporary name":           "left beside --out (remove it): .out.tmp-" + at(v, 16, pos) + "\n",
				"name moved aside":         "restore: .practice.old-" + at(v, 16, pos) + "\n",
			}
			for what, text := range cases {
				if holdsValue(text, v) {
					t.Errorf("%s with %q at %d is taken for a value", what, v, pos)
				}
			}
		}
	}
}

// A value written into the record is found wherever it is: a line of its own, a field of its own,
// in place of an id, glued to an id (before or after), in the header.
func TestHoldsValue_AValueWrittenInTheRecordIsFound(t *testing.T) {
	record, values := renderRecordOf(t)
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
			if !holdsValue(text, v) {
				t.Errorf("a record with the value %q %s is not taken for one that holds a value", v, what)
			}
		}
	}
}
