package publicface

// ADR-0059 追補 5 V17 (b)'s planted cases ((7) (b)'s floor), the bounds of its
// tables, and the real file. S7-2 landed the judge before the file (10): while
// the registry held no publicface.css the page linked none and carried no
// class ((m-8) with an empty C). From S7-3b the registry has it, and the judge
// reads the served bytes against the drawn pages (the four / pages and, from
// ADR-0060 S4a, the login page); v17Impl is then held to the rows those bytes
// use (addendum 6 (5)).
// Addendum 6 (5): the planted cases use the fixture tables and names below; the
// real file uses v17Impl and the --ui- names the served tokens.css declares.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
)

// Addendum 6 (5): the planted cases are judged with these fixed tables and
// names, never with the implementation's (v17Impl follows publicface.css and
// loses rows). They keep (2)'s floor (TestV17_TheTables); the use rule is not
// applied to them.
var (
	v17Fixture = v17Tables{
		props: []string{"color-scheme", "color", "background-color", "border", "border-color", "border-style",
			"border-width", "border-radius", "box-sizing", "margin", "margin-block", "margin-inline", "padding",
			"padding-block", "padding-inline", "width", "max-width", "min-height", "display", "flex-direction",
			"flex-wrap", "align-items", "justify-content", "gap", "font-family", "font-size", "font-weight",
			"line-height", "text-align", "text-decoration-line", "outline", "outline-offset"},
		keywords: []string{"auto", "none", "normal", "inherit", "currentcolor", "solid", "border-box", "center",
			"start", "end", "flex-start", "flex-end", "space-between", "stretch", "row", "column", "wrap", "bold",
			"thin", "medium", "thick"}, // addendum 7 (4)
		units: []string{"px", "rem", "em", "ch", "vw", "vh", "dvh", "svh", "%", "fr"},
	}
	v17FixtureNames = []string{"--ui-color-scheme", "--ui-bg", "--ui-bg-elev", "--ui-surface-1", "--ui-surface-2",
		"--ui-border", "--ui-text", "--ui-text-2", "--ui-text-3", "--ui-accent", "--ui-on-accent", "--ui-focus",
		"--ui-scrim", "--ui-space-2", "--ui-space-4", "--ui-tap-min"}
)

// v17Base is a clean stylesheet for v17Pages; the cases add to it. It uses
// only v17FixtureNames and keeps addendum 6 (4)'s pair in every rule.
const v17Base = `/* the planted cases' stylesheet */
html { color-scheme: var(--ui-color-scheme); }
body { margin: 0; background-color: var(--ui-bg); color: var(--ui-text); }
.pf-frame { max-width: 40rem; margin: 0 auto; padding: var(--ui-space-4); }
.pf-frame > h1 { font-size: clamp(1.5rem, 6vw, 2.5rem); }
.pf-when { color: var(--ui-text-2); background-color: var(--ui-bg); }
.pf-act a { display: inline-flex; min-height: var(--ui-tap-min); background-color: var(--ui-accent); color: var(--ui-on-accent); text-decoration-line: none; border: 1px solid; border-color: transparent; }
.pf-act a:hover { background-color: var(--ui-accent); color: var(--ui-on-accent); }
.pf-act a:focus-visible { outline: 2px solid var(--ui-focus); outline-offset: 2px; }
@media (max-width: 30rem) and (prefers-reduced-motion: reduce) { .pf-frame { padding: calc(var(--ui-space-2) * 2); } }
`

// v17Pages are a page without and with the schedule line; only the second has pf-when.
func v17Pages(extra string) [][]byte {
	body := `<main class="pf-frame"><h1>Falco CTF</h1><p>x</p>` + extra + `%s<p class="pf-act"><a href="/login">ログイン</a></p></main>`
	return [][]byte{[]byte(strings.Replace(body, "%s", "", 1)), []byte(strings.Replace(body, "%s", `<p class="pf-when">開催日時: x</p>`, 1))}
}

func TestV17_PlantedCasesCoverEveryRule(t *testing.T) {
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	title := string(v2Pick(t, c.Whole, "card.yaml title", v2Min(2)))
	summary := v2Pick(t, c.Window, "story.yaml.summary", v2Min(20))
	rule := func(decl string) string { return v17Base + ".pf-frame { " + decl + "; }\n" }
	sel := func(s string) string { return v17Base + s + " { margin: 0; }\n" }
	focus := func(decl string) string { return v17Base + ".pf-act a:focus-visible { " + decl + "; }\n" }
	pad := func(n int) string { return v17Base + "/*" + strings.Repeat("x", n-len(v17Base)-4) + "*/" }
	noWhen := strings.Replace(v17Base, ".pf-when { color: var(--ui-text-2); background-color: var(--ui-bg); }\n", "", 1)
	if noWhen == v17Base {
		t.Fatal("the base has no .pf-when rule to remove")
	}
	pages := v17Pages("")
	cases := []struct {
		name, css string
		pages     [][]byte // nil: pages
		want      []string // nil: clean
	}{
		{"control", v17Base, nil, nil},
		{"8192 bytes", pad(v17MaxBytes), nil, nil},
		{"pf-when gone, the page without a schedule only", noWhen, pages[:1], nil},
		{"pf-when gone, both pages: the schedule's page shows it", noWhen, nil, []string{v17PageOnly}},
		{`\63 ontent: x`, rule(`\63 ontent: x`), nil, []string{v17Char, v17Structure}},
		{`content: "x"`, rule(`content: "x"`), nil, []string{v17Char, v17Property}},
		{"color: #fff", rule("color: #fff"), nil, []string{v17Char}},
		{"url(x)", rule("background-color: url(x)"), nil, []string{v17Func}},
		{"URL(x)", rule("background-color: URL(x)"), nil, []string{v17Func}},
		{"rgb(0 0 0)", rule("color: rgb(0 0 0)"), nil, []string{v17Func}},
		{"@import", "@import x;\n" + v17Base, nil, []string{v17AtRule}},
		{"@font-face", v17Base + "@font-face { font-family: x; }\n", nil, []string{v17AtRule}},
		{"@MEDIA", v17Base + "@MEDIA (min-width: 1px) { .pf-frame { margin: 0; } }\n", nil, []string{v17AtRule}},
		{"@media (prefers-color-scheme: light)", v17Base + "@media (prefers-color-scheme: light) { .pf-frame { margin: 0; } }\n", nil, []string{v17Media}},
		{"@media in @media", v17Base + "@media (min-width: 1px) { @media (max-width: 9px) { .pf-frame { margin: 0; } } }\n", nil, []string{v17Structure}},
		{"var(--falco)", rule("color: var(--falco)"), nil, []string{v17Var}},
		{"--x: 1", rule("--x: 1"), nil, []string{v17Custom}},
		{"position: fixed", rule("position: fixed"), nil, []string{v17Property}},
		{"overflow-y: auto", rule("overflow-y: auto"), nil, []string{v17Property}},
		{"backdrop-filter", rule("backdrop-filter: none"), nil, []string{v17Property}},
		{"Position: fixed", rule("Position: fixed"), nil, []string{v17Property}},
		{"text-indent: -100vw", rule("text-indent: -100vw"), nil, []string{v17Property}},
		{"display: none", rule("display: none"), nil, []string{v17Display}},
		{"!important", rule("color: currentcolor !important"), nil, []string{v17Char}},
		{"! important", rule("color: currentcolor ! important"), nil, []string{v17Char}},
		{"color: transparent", rule("color: transparent"), nil, []string{v17Transparent}},
		{"color: red", rule("color: red"), nil, []string{v17Value}},
		{"a unit in capitals", rule("margin: 1PX"), nil, []string{v17Value}},
		{"a nested rule", v17Base + ".pf-frame { .pf-act { color: currentcolor } }\n", nil, []string{v17Structure}},
		{"a comment that does not close", v17Base + "/* x", nil, []string{v17Comment}},
		{"a byte outside ASCII", rule("margin: 0" + string(rune(0xE9))), nil, []string{v17Lex}},
		{"#id", sel("#pf-frame"), nil, []string{v17Char}},
		{"[href]", sel(".pf-act a[href]"), nil, []string{v17Char}},
		{"::before", sel(".pf-frame::before"), nil, []string{v17Selector}},
		{":not()", sel(".pf-frame:not(.pf-act)"), nil, []string{v17Selector, v17Func}},
		{"a sibling combinator", sel(".pf-frame + .pf-act"), nil, []string{v17Selector}},
		{"cyber-modal", sel(".cyber-modal"), nil, []string{v17Selector, v17CSSOnly}},
		{"a class on the page only", v17Base, v17Pages(`<p class="pf-ghost">y</p>`), []string{v17PageOnly}},
		{"a class outside pf- on the page", v17Base, v17Pages(`<p class="cyber-modal">y</p>`), []string{v17PageOutside, v17PageOnly}},
		{"a class in the CSS only", sel(".pf-ghost"), nil, []string{v17CSSOnly}},
		{"no class in the CSS", "html { color-scheme: var(--ui-color-scheme); }\n", [][]byte{[]byte("<p>x</p>")}, []string{v17NoClass}},
		{"no page", v17Base, [][]byte{}, []string{v17NoClass, v17CSSOnly}},
		{"8193 bytes", pad(v17MaxBytes + 1), nil, []string{v17Size}},
		{"a card title in a comment", v17Base + "/* " + title + " */\n", nil, []string{v2Whole}},
		{"ten runes of a Story value in a comment", v17Base + "/* " + string(summary[len(summary)/2-5:len(summary)/2+5]) + " */\n", nil, []string{v2Window}},
		{"/portal in a comment", v17Base + "/* see /portal */\n", nil, []string{v2Literal}},
		{"U+200B in a comment", v17Base + "/* a" + string(rune(0x200B)) + "b */\n", nil, []string{v2Hidden}},
		// Addendum 6 (9): bytes that are not UTF-8, in a comment and outside one.
		{"not UTF-8 in a comment", v17Base + "/* a\xffb */\n", nil, []string{v17Lex}},
		{"not UTF-8 outside a comment", rule("margin: 0\xff"), nil, []string{v17Lex}},
		// Addendum 6 (3): a signed number is red in a value and in a condition.
		{"margin-block: -100vh", rule("margin-block: -100vh"), nil, []string{v17Value}},
		{"margin: -.5rem", rule("margin: -.5rem"), nil, []string{v17Value}},
		{"margin: -0", rule("margin: -0"), nil, []string{v17Value}},
		{"margin: +1px", rule("margin: +1px"), nil, []string{v17Value}},
		{"margin: 0 - 1px", rule("margin: 0 - 1px"), nil, []string{v17Value}},
		{"calc(0px - 100vh)", rule("margin: calc(0px - 100vh)"), nil, []string{v17Value}},
		{"calc(var(--ui-space-4) * -20)", rule("margin: calc(var(--ui-space-4) * -20)"), nil, []string{v17Value}},
		{"min(-100vh, 0px)", rule("margin: min(-100vh, 0px)"), nil, []string{v17Value}},
		{"clamp(-100vh, 0px, 0px)", rule("margin: clamp(-100vh, 0px, 0px)"), nil, []string{v17Value}},
		{"outline-offset: -2px", focus("outline-offset: -2px"), nil, []string{v17Value}},
		{"@media (min-width: -1px)", v17Base + "@media (min-width: -1px) { .pf-frame { margin: 0; } }\n", nil, []string{v17Media}},
		{"calc(1px * -infinity)", rule("margin: calc(1px * -infinity)"), nil, []string{v17Value}},
		{"margin: 0 auto", rule("margin: 0 auto"), nil, nil},
		{"calc(var(--ui-space-2) * 2)", rule("padding: calc(var(--ui-space-2) * 2)"), nil, nil},
		{"calc(1rem + 2px)", rule("padding: calc(1rem + 2px)"), nil, nil},
		// Addendum 6 (4): the pair, the text and face tables, the declared names, outline.
		{"on-accent on bg", rule("color: var(--ui-on-accent); background-color: var(--ui-bg)"), nil, []string{v17ColorPair}},
		{"text on accent", rule("background-color: var(--ui-accent); color: var(--ui-text)"), nil, []string{v17ColorPair}},
		{"color without background-color", rule("color: var(--ui-text)"), nil, []string{v17ColorPair}},
		{"background-color without color", rule("background-color: var(--ui-accent)"), nil, []string{v17ColorPair}},
		{"a second background-color", rule("color: var(--ui-text); background-color: var(--ui-bg); background-color: var(--ui-surface-1)"), nil, []string{v17ColorPair}},
		{"var(--ui-none)", rule("border-color: var(--ui-none)"), nil, []string{v17Var}},
		{"color: var(--ui-scrim)", rule("color: var(--ui-scrim); background-color: var(--ui-bg)"), nil, []string{v17Var}},
		{"color: currentcolor", rule("color: currentcolor; background-color: var(--ui-bg)"), nil, []string{v17Var}},
		{"background-color: var(--ui-text)", rule("color: var(--ui-text); background-color: var(--ui-text)"), nil, []string{v17Var}},
		{"background-color: currentcolor", rule("color: var(--ui-text); background-color: currentcolor"), nil, []string{v17Var}},
		{"outline of --ui-bg", focus("outline: 2px solid var(--ui-bg)"), nil, []string{v17Var}},
		{"background-color: transparent", rule("color: var(--ui-text); background-color: transparent"), nil, []string{v17Transparent}},
		{"outline in .pf-frame", rule("outline: 2px solid var(--ui-focus)"), nil, []string{v17Property}},
		{"outline for :hover, :focus-visible", v17Base + ".pf-act a:hover, .pf-act a:focus-visible { outline: 2px solid var(--ui-focus); }\n", nil, []string{v17Property}},
		{"outline: 5px", focus("outline: 5px solid var(--ui-focus)"), nil, []string{v17Value}},
		{"on-accent on accent", rule("color: var(--ui-on-accent); background-color: var(--ui-accent)"), nil, nil},
		{"text-2 on surface-1", rule("color: var(--ui-text-2); background-color: var(--ui-surface-1)"), nil, nil},
		{"outline and outline-offset for :focus-visible", focus("outline: 2px solid var(--ui-focus); outline-offset: 2px"), nil, nil},
		{"border-color: transparent", rule("border-color: transparent"), nil, nil},
		// Addendum 7 (4): an outline* ident outside {solid}, and whitespace after var(.
		// Here outline-width, outline-style and outline-color are also css-property
		// (the fixture's table lacks them), and var( ) is also the whole value's
		// css-var; TestV17_TheOutlineRules holds the outline rules alone.
		{"outline: thick", focus("outline: thick solid var(--ui-focus)"), nil, []string{v17Value}},
		{"outline: thin", focus("outline: thin solid var(--ui-focus)"), nil, []string{v17Value}},
		{"outline-width: medium", focus("outline-width: medium"), nil, []string{v17Value}},
		{"outline-style: auto", focus("outline-style: auto"), nil, []string{v17Value}},
		{"outline-width: inherit", focus("outline-width: inherit"), nil, []string{v17Value}},
		{"outline-color: currentcolor", focus("outline-color: currentcolor"), nil, []string{v17Value}},
		{"outline of var( --ui-bg)", focus("outline: 2px solid var( --ui-bg)"), nil, []string{v17Var}},
		{"outline of var( )", focus("outline: 2px solid var( )"), nil, []string{v17Var}},
		{"border-width: thick", rule("border-width: thick"), nil, nil},
		{"outline of var( --ui-focus)", focus("outline: 2px solid var( --ui-focus)"), nil, nil},
		{"var( --ui-text) on var( --ui-bg)", rule("color: var( --ui-text); background-color: var( --ui-bg)"), nil, nil},
	}
	got := map[string]bool{}
	for _, tc := range cases {
		pg := tc.pages
		if pg == nil {
			pg = pages
		}
		vs := v17Check([]byte(tc.css), pg, c, v17Fixture, v17FixtureNames)
		rules := map[string]bool{}
		for _, v := range vs {
			rules[v.Rule], got[v.Rule] = true, true
			if !slices.Contains(v17RuleNames, v.Rule) {
				t.Errorf("%s: rule %q is not in v17RuleNames", tc.name, v.Rule)
			}
		}
		if tc.want == nil && len(vs) != 0 {
			t.Errorf("%s: a clean stylesheet was flagged: %v", tc.name, vs)
		}
		for _, w := range tc.want {
			if !rules[w] {
				t.Errorf("%s: want rule %s, got %v", tc.name, w, vs)
			}
		}
	}
	for _, r := range v17RuleNames {
		if !got[r] {
			t.Errorf("no planted case produces rule %s: add one", r)
		}
	}
}

// Addendum 6 (4) and addendum 7 (2)(3): the outline rules alone. Each case
// wants exactly the violations it lists (rule and detail), so another rule
// cannot stand in for the one under test. wide adds outline-width,
// outline-style and outline-color to the fixture's property table, so that
// css-property does not fire (the fixture itself is not changed). noSolid
// lacks solid, which addendum 7 (2) still requires of the keyword table;
// noSolidBase is v17Base without its border's solid, so that the base's
// outline is its only solid.
func TestV17_TheOutlineRules(t *testing.T) {
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	fx := v17Fixture
	wide := v17Tables{append(slices.Clone(fx.props), "outline-width", "outline-style", "outline-color"), fx.keywords, fx.units}
	noSolid := v17Tables{fx.props, slices.DeleteFunc(slices.Clone(fx.keywords), func(k string) bool { return k == "solid" }), fx.units}
	noSolidBase := strings.Replace(v17Base, "border: 1px solid;", "border: 1px;", 1)
	if len(noSolid.keywords) != len(fx.keywords)-1 || strings.Count(noSolidBase, "solid") != 1 {
		t.Fatal("the fixture's keyword table or v17Base changed: rebuild noSolid and noSolidBase")
	}
	focus := func(decl string) string { return v17Base + ".pf-act a:focus-visible { " + decl + "; }\n" }
	for _, tc := range []struct {
		name, css string
		tb        v17Tables
		want      []string // rule + " " + detail, sorted; nil: clean
	}{
		{"control: v17Base with wide", v17Base, wide, nil},
		{"control: noSolidBase with the fixture", noSolidBase, fx, nil},
		{"outline: 2px solid var(--ui-focus) without solid in the keyword table", noSolidBase, noSolid, []string{"css-value outline: solid"}},
		{"outline: thick", focus("outline: thick solid var(--ui-focus)"), wide, []string{"css-value outline: thick"}},
		{"outline-width: medium", focus("outline-width: medium"), wide, []string{"css-value outline-width: medium"}},
		{"outline-style: auto", focus("outline-style: auto"), wide, []string{"css-value outline-style: auto"}},
		{"outline-width: inherit", focus("outline-width: inherit"), wide, []string{"css-value outline-width: inherit"}},
		{"outline-color: currentcolor", focus("outline-color: currentcolor"), wide, []string{"css-value outline-color: currentcolor"}},
		{"outline of var( --ui-bg)", focus("outline: 2px solid var( --ui-bg)"), wide, []string{"css-var outline: var(--ui-bg"}},
		{"outline of var( ): the outline rule and the whole value's", focus("outline: 2px solid var( )"), wide,
			[]string{"css-var outline: var()", "css-var var()"}},
		{"outline-color: var(--ui-focus)", focus("outline-color: var(--ui-focus)"), wide, nil},
	} {
		var got []string
		for _, v := range v17Check([]byte(tc.css), v17Pages(""), c, tc.tb, v17FixtureNames) {
			got = append(got, v.Rule+" "+v.Detail)
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The tables keep (3)'s bounds and addendum 6 (2)'s four more: v17TableFloor
// is the one place of the floor on the three tables (no banned property, no
// counter-*, no name starting with -, color-scheme present; no transparent and
// no upper case among the keywords and units; ...), held both by the
// implementation's tables and by the fixture, and a planted table past each
// bound is red. display's values are a set of the ADR: none is not one of them.
func TestV17_TheTables(t *testing.T) {
	if slices.Contains(v17DisplayValues, "none") {
		t.Error("(m-6): none must not be a display value")
	}
	if n := len(v17Colours); n != 148+19+23 {
		t.Errorf("v17Colours holds %d names, want 148 named + 19 system + 23 deprecated system colours", n)
	}
	for name, tb := range map[string]v17Tables{"v17Impl": v17Impl, "v17Fixture": v17Fixture} {
		if bad := v17TableFloor(tb); len(bad) != 0 {
			t.Errorf("%s is past addendum 6 (2)'s floor: %v", name, bad)
		}
	}
	// A row twice: the sets the ADR lists are held to it by v17SetDiff
	// (TestV17_TheClosedSets, addendum 6 (6)), the three tables by the floor;
	// this loop keeps the sets that (6) does not compare.
	for _, rows := range [][]string{v17Colours, v17FixtureNames, v17RuleNames} {
		if len(slices.Compact(slices.Sorted(slices.Values(rows)))) != len(rows) {
			t.Errorf("a table holds a row twice: %v", rows)
		}
	}
	add := func(rows []string, row string) []string { return append(slices.Clone(rows), row) }
	fx := v17Fixture
	for _, tc := range []struct {
		name string
		tb   v17Tables
	}{
		{"keyword -infinity", v17Tables{fx.props, add(fx.keywords, "-infinity"), fx.units}},
		{"property background", v17Tables{add(fx.props, "background"), fx.keywords, fx.units}},
		{"property all", v17Tables{add(fx.props, "all"), fx.keywords, fx.units}},
		{"property box-shadow", v17Tables{add(fx.props, "box-shadow"), fx.keywords, fx.units}},
		{"property -webkit-x", v17Tables{add(fx.props, "-webkit-x"), fx.keywords, fx.units}},
		{"property of v17Banned", v17Tables{add(fx.props, "z-index"), fx.keywords, fx.units}},
		{"no color-scheme", v17Tables{fx.props[1:], fx.keywords, fx.units}},
		{"keyword red", v17Tables{fx.props, add(fx.keywords, "red"), fx.units}},
		{"keyword canvastext", v17Tables{fx.props, add(fx.keywords, "canvastext"), fx.units}},
		{"keyword pi", v17Tables{fx.props, add(fx.keywords, "pi"), fx.units}},
		{"keyword transparent", v17Tables{fx.props, add(fx.keywords, "transparent"), fx.units}},
		{"keyword in capitals", v17Tables{fx.props, add(fx.keywords, "Auto"), fx.units}},
		{"a keyword twice", v17Tables{fx.props, add(fx.keywords, "auto"), fx.units}},
		{"a unit twice", v17Tables{fx.props, fx.keywords, add(fx.units, "px")}},
		{"a property twice", v17Tables{add(fx.props, "margin"), fx.keywords, fx.units}},
		{"unit in capitals", v17Tables{fx.props, fx.keywords, add(fx.units, "PX")}},
		{"property in capitals", v17Tables{add(fx.props, "Margin"), fx.keywords, fx.units}},
		{"property counter-reset", v17Tables{add(fx.props, "counter-reset"), fx.keywords, fx.units}},
		{"unit transparent", v17Tables{fx.props, fx.keywords, add(fx.units, "transparent")}},
	} {
		if len(v17TableFloor(tc.tb)) == 0 {
			t.Errorf("planted table %q keeps the floor: want red", tc.name)
		}
	}
}

// Addendum 6 (5)'s use rule on planted tables and bytes: a row the bytes do not
// use where the judge reads it is red; a comment, part of a token, a media
// condition's words or display's value is not a use. A violation does not
// change a use: v17Check makes the bytes red.
func TestV17_TheUseRule(t *testing.T) {
	used := v17Tables{
		props: []string{"color-scheme", "margin", "background-color", "color", "max-width", "padding", "font-size",
			"display", "min-height", "text-decoration-line", "border", "border-color", "outline", "outline-offset"},
		keywords: []string{"auto", "none", "solid"},
		units:    []string{"rem", "vw", "px"},
	}
	add := func(rows []string, row string) []string { return append(slices.Clone(rows), row) }
	gapEm := v17Tables{add(used.props, "gap"), used.keywords, add(used.units, "em")}
	for _, tc := range []struct {
		name, css string
		tb        v17Tables
		want      []string // nil: every row is used
	}{
		{"control: the base uses every row", v17Base, used, nil},
		{"a property not used", v17Base, v17Tables{add(used.props, "gap"), used.keywords, used.units}, []string{"property: gap"}},
		{"a keyword not used", v17Base, v17Tables{used.props, add(used.keywords, "center"), used.units}, []string{"keyword: center"}},
		{"bytes with rem only: the em row", ".pf-frame { margin: 1rem; }\n", v17Tables{[]string{"margin"}, nil, []string{"rem", "em"}}, []string{"unit: em"}},
		{"words in a comment only", v17Base + "/* gap: 1em center */\n",
			v17Tables{add(used.props, "gap"), add(used.keywords, "center"), add(used.units, "em")},
			[]string{"keyword: center", "property: gap", "unit: em"}},
		{"a keyword in a media condition only", v17Base, v17Tables{used.props, add(used.keywords, "reduce"), used.units}, []string{"keyword: reduce"}},
		{"a keyword as display's value only", v17Base, v17Tables{used.props, add(used.keywords, "inline-flex"), used.units}, []string{"keyword: inline-flex"}},
		{"a keyword as a property's name only", v17Base, v17Tables{used.props, add(used.keywords, "color"), used.units}, []string{"keyword: color"}},
		// S7-3a3: the use comes from the judge's reading (v17Read), so these
		// follow the judge. A declaration in a comment inside a rule is not read.
		{"a declaration in a comment inside a rule", v17Base + ".pf-frame { margin: 0; /* gap: 1em; */ }\n", gapEm, []string{"property: gap", "unit: em"}},
		// A unit in a clean @media condition is read there (the judge reads units in it).
		{"a unit in a @media condition only", v17Base + "@media (min-width: 1em) { .pf-frame { margin: 0; } }\n",
			v17Tables{used.props, used.keywords, add(used.units, "em")}, nil},
		// A use is decided by a lookup that found its row, and only by that. A
		// violation does not change a use (v17Check makes the bytes red), so
		// each case below uses gap and em, whatever its violation: its own
		// check, the token pass (rgb( is red there only), the @media
		// condition, the selector, or the colour pair at the rule's }.
		{"a declaration red by a signed number", v17Base + ".pf-frame { gap: 1em -1px; }\n", gapEm, nil},
		{"a declaration red by the token pass", v17Base + ".pf-frame { gap: 1em rgb(0 0 0); }\n", gapEm, nil},
		{"a red @media condition", v17Base + "@media (min-width: 1em) and (orientation: x) { .pf-frame { gap: 0; } }\n", gapEm, nil},
		{"a rule with a red selector", v17Base + "#pf-x { gap: 1em; }\n", gapEm, nil},
		{"a clean declaration in a rule red by the pair", v17Base + ".pf-frame { gap: 1em; color: var(--ui-text); }\n", gapEm, nil},
		// A number with a sign is red before the unit table is read: its unit
		// is not a use.
		{"a unit only after a sign", v17Base + ".pf-frame { gap: -1em; }\n", gapEm, []string{"unit: em"}},
	} {
		if got := v17Unused([]byte(tc.css), tc.tb, v17FixtureNames); !slices.Equal(got, tc.want) {
			t.Errorf("%s: unused rows %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestV17_TheRealStylesheet(t *testing.T) {
	names, err := assets.Static().Names()
	if err != nil {
		t.Fatal(err)
	}
	// (m-8)'s drawn pages (ADR-0060 D3): every page the public mode draws, the /
	// page for each schedule of pageSchedules and the login page last.
	var pages [][]byte
	for _, s := range pageSchedules {
		pg, _ := pageFor(t, s.start, s.end)
		pages = append(pages, pg.body)
	}
	login := loginFor(t).body
	pages = append(pages, login)
	// Addendum 6 (4): the real file's var() names are those the served
	// tokens.css declares. The extraction must find the tables' tokens.
	declared := v17DeclaredNames(v17Serve(t, "tokens.css"))
	for _, n := range append(append(slices.Clone(v17TextTokens), v17FaceTokens...), v17OutlineVar) {
		if !slices.Contains(declared, n) {
			t.Errorf("the served tokens.css does not declare %s (it declares %d --ui- names)", n, len(declared))
		}
	}
	registered, linked := slices.Contains(names, v17Name), slices.Contains(pageStylesheets, v17Name)
	switch {
	case registered != linked:
		t.Fatalf("%s: registered %v, linked by the page %v: S7-3 does both in one change", v17Name, registered, linked)
	case !registered:
		// Before S7-3: (m-8) with no file is an empty C, so no drawn page has a class.
		if cls := v17PageClasses(pages); len(pages) != len(pageSchedules)+1 || len(cls) != 0 {
			t.Errorf("no %s, but the %d drawn pages carry classes %v", v17Name, len(pages), cls)
		}
		return
	}
	css := v17Serve(t, v17Name)
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	if vs := v17Check(css, pages, c, v17Impl, declared); len(vs) != 0 {
		t.Fatalf("V17 (b) flags the served %s: %v", v17Name, vs)
	}
	// Addendum 6 (5): v17Impl holds the rows the served bytes use, and no more.
	if unused := v17Unused(css, v17Impl, declared); len(unused) != 0 {
		t.Errorf("v17Impl holds rows the served %s does not use: %v", v17Name, unused)
	}
	// Planted on the real file: (m-8) is the union of the drawn pages (the page
	// without a schedule has no pf-when, and only the login page has pf-alt), a
	// renamed class is red both ways, and a row the bytes do not use is red.
	rules := func(vs []v2Violation) (out []string) {
		for _, v := range vs {
			out = append(out, v.Rule+" "+v.Detail)
		}
		return out
	}
	renamed := []byte(strings.ReplaceAll(string(css), ".pf-when", ".pf-whenx"))
	extra := v17Tables{append(slices.Clone(v17Impl.props), "justify-content"), v17Impl.keywords, v17Impl.units}
	for _, tc := range []struct {
		name      string
		got, want []string
	}{
		{"the page without a schedule and the login page", rules(v17Check(css, [][]byte{pages[0], login}, c, v17Impl, declared)), []string{v17CSSOnly + " pf-when"}},
		{"the / pages without the login page", rules(v17Check(css, pages[:len(pageSchedules)], c, v17Impl, declared)), []string{v17CSSOnly + " pf-alt"}},
		{"the login page alone", rules(v17Check(css, [][]byte{login}, c, v17Impl, declared)), []string{v17CSSOnly + " pf-when"}},
		{"pf-when renamed in the CSS", rules(v17Check(renamed, pages, c, v17Impl, declared)),
			[]string{v17CSSOnly + " pf-whenx", v17PageOnly + " pf-when"}},
		{"a property row the bytes do not use", v17Unused(css, extra, declared), []string{"property: justify-content"}},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("planted on the real file, %s: got %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

// v17Serve is the bytes the public mode serves for a logical name.
func v17Serve(t *testing.T, name string) []byte {
	t.Helper()
	u, err := assets.Static().URL(name)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	New().ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
	if w.Code != http.StatusOK || w.Body.Len() == 0 {
		t.Fatalf("GET %s = %d, %d bytes", u, w.Code, w.Body.Len())
	}
	return w.Body.Bytes()
}
