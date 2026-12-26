package publicface

// ADR-0059 追補 5 V17 (b)'s planted cases ((7) (b)'s floor), the bounds of its
// tables, and the real file. S7-2 lands the judge before the file (10): while
// the registry holds no publicface.css the page links none and carries no
// class ((m-8) with an empty C), and once S7-3 registers it the judge reads
// the served bytes against the four drawn pages, with no change here.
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
	for _, rows := range [][]string{v17MediaFeatures, v17MediaWords, v17Funcs, v17PseudoClasses, v17DisplayValues,
		v17Banned, v17TransparentProps, v17TextTokens, v17FaceTokens, v17OutlineNumbers, v17Colours} {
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
	} {
		if len(v17TableFloor(tc.tb)) == 0 {
			t.Errorf("planted table %q keeps the floor: want red", tc.name)
		}
	}
}

// Addendum 6 (5)'s use rule on planted tables and bytes: a row the bytes do not
// use where the judge reads it is red; a comment, part of a token, a media
// condition or display's value is not a use.
func TestV17_TheUseRule(t *testing.T) {
	used := v17Tables{
		props: []string{"color-scheme", "margin", "background-color", "color", "max-width", "padding", "font-size",
			"display", "min-height", "text-decoration-line", "border", "border-color", "outline", "outline-offset"},
		keywords: []string{"auto", "none", "solid"},
		units:    []string{"rem", "vw", "px"},
	}
	add := func(rows []string, row string) []string { return append(slices.Clone(rows), row) }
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
	} {
		if got := v17Unused(tc.tb, []byte(tc.css)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: unused rows %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestV17_TheRealStylesheet(t *testing.T) {
	names, err := assets.Static().Names()
	if err != nil {
		t.Fatal(err)
	}
	var pages [][]byte
	for _, s := range pageSchedules {
		pg, _ := pageFor(t, s.start, s.end)
		pages = append(pages, pg.body)
	}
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
		if cls := v17PageClasses(pages); len(pages) != len(pageSchedules) || len(cls) != 0 {
			t.Errorf("no %s, but the %d drawn pages carry classes %v", v17Name, len(pages), cls)
		}
		return
	}
	css := v17Serve(t, v17Name)
	if vs := v17Check(css, pages, v2LoadCorpus(t, filepath.Join("..", "..", "..")), v17Impl, declared); len(vs) != 0 {
		t.Errorf("V17 (b) flags the served %s: %v", v17Name, vs)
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
