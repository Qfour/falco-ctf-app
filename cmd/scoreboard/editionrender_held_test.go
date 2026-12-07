package main

// heldIn (editionrender_test.go) is what noSecret and noValue ask: a value in a text, anywhere
// but in an id the text carries by grammar. Both ways: an id that holds a value by chance is not
// a leak (run 47757826377 of CI), and a value printed in the one line of a render, in a message
// beside the temporary's name, or glued to an id is.

import (
	"strings"
	"testing"
)

func TestHeldIn_AnIDThatHoldsAValueByChanceIsNotALeak(t *testing.T) {
	const v = "e056"
	run := "0000000000e05600000000000000000a"
	if len(run) != 32 {
		t.Fatalf("the run id of the test is %d digits, want 32", len(run))
	}
	fp := strings.Repeat("a", 30) + v + strings.Repeat("0", 30)
	for what, text := range map[string]string{
		"the one line of a render": "ok run=" + run + " seats=3 challenges=1 key-fingerprint=" + fp + "\n",
		"a temporary's name":       "left beside --out (remove it): .x.tmp-00e0560000000000\n",
		"a name moved aside":       "restore: .practice.old-0000e05600000000\n",
	} {
		if held := heldIn(text, []string{v}); len(held) != 0 {
			t.Errorf("%s: %q is taken for a leak in %q", what, held, text)
		}
	}
}

func TestHeldIn_AValueInTheTextIsALeak(t *testing.T) {
	const v = "e056"
	run := strings.Repeat("0", 32)
	line := "ok run=" + run + " seats=3 challenges=1 key-fingerprint=" + strings.Repeat("a", 64) + "\n"
	for what, text := range map[string]string{
		"a field of its own":       line + "value " + v + "\n",
		"in a message":             "B8: the answer is " + v + "\n",
		"glued after the run id":   strings.Replace(line, run, run+v, 1),
		"glued before the run id":  strings.Replace(line, run, v+run, 1),
		"in place of the run id":   strings.Replace(line, run, v, 1),
		"glued to a temporary":     "left beside --out (remove it): .x.tmp-0000000000000000" + v + "\n",
		"beside a temporary":       "left beside --out (remove it): .x.tmp-0000000000000000 " + v + "\n",
		"glued to the fingerprint": strings.Replace(line, strings.Repeat("a", 64), strings.Repeat("a", 64)+v, 1),
	} {
		if held := heldIn(text, []string{v}); len(held) != 1 || held[0] != v {
			t.Errorf("%s: %q is held in %q; want %q", what, held, text, v)
		}
	}
	if held := heldIn(line, []string{v, ""}); len(held) != 0 {
		t.Errorf("a line with no value holds %q (an empty needle is never held)", held)
	}
}
