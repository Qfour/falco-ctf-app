package publicface

// ADR-0059 addendum 6 (6): the sets the ADR lists ((5)) are upper bounds, and
// the floor alone would not catch one that loosens (a banned property moved
// out of v17Banned keeps the floor). So each set is written again here as a
// literal, apart from the judge, with the section that lists it, and is held to
// the judge's table as a set: order is free, a row twice is red, a difference
// either way is red. A row changes only with an addendum of the ADR, and then
// here and in the judge together.

import (
	"slices"
	"testing"
)

// v17SetDiff compares the ADR's set with the judge's table; empty means equal.
// An empty set is red: no rows is not a match.
func v17SetDiff(adr, judge []string) []string {
	var out []string
	count := func(side string, rows []string) map[string]bool {
		m := map[string]bool{}
		for _, r := range rows {
			if m[r] {
				out = append(out, side+" holds "+r+" twice")
			}
			m[r] = true
		}
		return m
	}
	a, j := count("the ADR's set", adr), count("the judge's table", judge)
	if len(a) == 0 {
		out = append(out, "the ADR's set is empty")
	}
	for r := range a {
		if !j[r] {
			out = append(out, "the judge's table lacks "+r)
		}
	}
	for r := range j {
		if !a[r] {
			out = append(out, "the judge's table adds "+r)
		}
	}
	slices.Sort(out)
	return out
}

// v17PairRows writes a pair table as rows "text on face".
func v17PairRows(pairs [][2]string) []string {
	var out []string
	for _, p := range pairs {
		out = append(out, p[0]+" on "+p[1])
	}
	return out
}

func TestV17_TheClosedSets(t *testing.T) {
	// Addendum 6 (4): the 16 pairs of tokens.css's contrast rule and the one
	// of docs/portal-ui-design.md.
	var pairs [][2]string
	for _, text := range []string{"--ui-text", "--ui-text-2", "--ui-text-3", "--ui-accent"} {
		for _, face := range []string{"--ui-bg", "--ui-bg-elev", "--ui-surface-1", "--ui-surface-2"} {
			pairs = append(pairs, [2]string{text, face})
		}
	}
	pairs = append(pairs, [2]string{"--ui-on-accent", "--ui-accent"})
	for _, s := range []struct {
		section    string
		adr, judge []string
	}{
		{"addendum 5 (3) (m-4) functions", []string{"var", "calc", "min", "max", "clamp"}, v17Funcs},
		{"addendum 5 (3) (m-3) media features",
			[]string{"min-width", "max-width", "min-height", "max-height", "prefers-reduced-motion"}, v17MediaFeatures},
		{"addendum 6 (1)(5) media words", []string{"and", "reduce", "no-preference"}, v17MediaWords},
		{"addendum 5 (3) (m-7) pseudo-classes", []string{"hover", "focus-visible", "active"}, v17PseudoClasses},
		{"addendum 5 (3) (m-6) display values", []string{"block", "flex", "inline-block", "inline-flex", "grid"}, v17DisplayValues},
		{"addendum 5 (3) (m-6) banned properties (counter-* is the floor's prefix)",
			[]string{"content", "quotes", "position", "overflow", "overflow-x", "overflow-y", "backdrop-filter", "filter",
				"visibility", "opacity", "clip", "clip-path", "transform", "z-index", "background-image", "list-style-image",
				"pointer-events", "text-indent", "mix-blend-mode", "-webkit-text-fill-color"}, v17Banned},
		{"addendum 6 (4) properties that may hold transparent",
			[]string{"border-color", "border-top-color", "border-right-color", "border-bottom-color", "border-left-color",
				"border-block-color", "border-inline-color", "border-block-start-color", "border-block-end-color",
				"border-inline-start-color", "border-inline-end-color"}, v17TransparentProps},
		{"addendum 6 (3) one-byte symbols of a value", []string{",", "/", "*", "+", "(", ")"}, v17ValueSymbols},
		{"addendum 6 (5) one-byte symbols of a selector", []string{"*", ">", ","}, v17SelectorSymbols},
		{"addendum 6 (4) text table",
			[]string{"--ui-text", "--ui-text-2", "--ui-text-3", "--ui-accent", "--ui-on-accent"}, v17TextTokens},
		{"addendum 6 (4) face table",
			[]string{"--ui-bg", "--ui-bg-elev", "--ui-surface-1", "--ui-surface-2", "--ui-accent"}, v17FaceTokens},
		{"addendum 6 (4) pair table", v17PairRows(pairs), v17PairRows(v17Pairs)},
		{"addendum 6 (4) outline numbers", []string{"0", "1px", "2px", "3px", "4px"}, v17OutlineNumbers},
		{"addendum 6 (4) outline var()", []string{"--ui-focus"}, []string{v17OutlineVar}},
		{"addendum 7 (2) outline keywords", []string{"solid"}, v17OutlineKeywords},
	} {
		if d := v17SetDiff(s.adr, s.judge); len(d) != 0 {
			t.Errorf("%s: %v", s.section, d)
		}
	}
	if v17MaxBytes != 8192 {
		t.Errorf("addendum 5 (3) (m-1): the size bound is %d, want 8192", v17MaxBytes)
	}
}

func TestV17_TheSetDiffGoesRed(t *testing.T) {
	adr := []string{"a", "b", "c"}
	for _, tc := range []struct {
		name       string
		adr, judge []string
		red        bool
	}{
		{"control: the same rows in another order", adr, []string{"c", "a", "b"}, false},
		{"the judge lacks a row", adr, []string{"a", "b"}, true},
		{"the judge adds a row", adr, []string{"a", "b", "c", "d"}, true},
		{"the judge holds a row twice", adr, []string{"a", "b", "c", "a"}, true},
		{"the ADR's set holds a row twice", []string{"a", "b", "c", "c"}, adr, true},
		{"both empty", nil, nil, true},
	} {
		if got := len(v17SetDiff(tc.adr, tc.judge)) != 0; got != tc.red {
			t.Errorf("%s: red %v, want %v (%v)", tc.name, got, tc.red, v17SetDiff(tc.adr, tc.judge))
		}
	}
}
