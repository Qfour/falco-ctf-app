package publicface

// ADR-0059 追補 5 V17 (b)'s planted cases ((7) (b)'s floor), the bounds of its
// tables, and the real file. S7-2 lands the judge before the file (10): while
// the registry holds no publicface.css the page links none and carries no
// class ((m-8) with an empty C), and once S7-3 registers it the judge reads
// the served bytes against the four drawn pages, with no change here.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
)

// v17Base is a clean stylesheet for v17Pages; the cases add to it.
const v17Base = `/* the planted cases' stylesheet */
html { color-scheme: var(--ui-color-scheme); }
body { margin: 0; background-color: var(--ui-bg); color: var(--ui-fg); }
.pf-frame { max-width: 40rem; margin: 0 auto; padding: var(--ui-space-4); }
.pf-frame > h1 { font-size: clamp(1.5rem, 6vw, 2.5rem); }
.pf-when { color: var(--ui-fg-muted); }
.pf-act a { display: inline-flex; min-height: var(--ui-tap-min); background-color: var(--ui-accent); color: var(--ui-on-accent); text-decoration-line: none; border: 1px solid; border-color: transparent; }
.pf-act a:hover, .pf-act a:focus-visible { background-color: var(--ui-accent); }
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
	sel := func(s string) string { return v17Base + s + " { color: currentcolor; }\n" }
	pad := func(n int) string { return v17Base + "/*" + strings.Repeat("x", n-len(v17Base)-4) + "*/" }
	noWhen := strings.Replace(v17Base, ".pf-when { color: var(--ui-fg-muted); }\n", "", 1)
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
	}
	got := map[string]bool{}
	for _, tc := range cases {
		pg := tc.pages
		if pg == nil {
			pg = pages
		}
		vs := v17Check([]byte(tc.css), pg, c)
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

// The tables keep (3)'s bounds: no banned property, no counter-*, no custom
// property, color-scheme present; display without none; no transparent and
// no upper case among the keywords.
func TestV17_TheTables(t *testing.T) {
	for _, p := range v17Properties {
		if slices.Contains(v17Banned, p) || strings.HasPrefix(p, "counter-") || strings.HasPrefix(p, "--") || p != strings.ToLower(p) {
			t.Errorf("(m-6) table holds %q", p)
		}
	}
	if !slices.Contains(v17Properties, "color-scheme") || slices.Contains(v17DisplayValues, "none") {
		t.Error("(m-6): color-scheme must be in the table, none must not be a display value")
	}
	for _, k := range append(slices.Clone(v17Keywords), v17Units...) {
		if k == "transparent" || k != strings.ToLower(k) {
			t.Errorf("the keyword and unit tables hold %q", k)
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
	u, err := assets.Static().URL(v17Name)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	New().ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
	if w.Code != http.StatusOK || w.Body.Len() == 0 {
		t.Fatalf("GET %s = %d, %d bytes", u, w.Code, w.Body.Len())
	}
	if vs := v17Check(w.Body.Bytes(), pages, v2LoadCorpus(t, filepath.Join("..", "..", ".."))); len(vs) != 0 {
		t.Errorf("V17 (b) flags the served %s: %v", v17Name, vs)
	}
}
