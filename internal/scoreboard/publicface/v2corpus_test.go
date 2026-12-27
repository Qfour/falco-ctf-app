package publicface

// ADR-0059 V2's corpus and its planted cases (addendum 3 (7)). The corpus is read
// from this tree with the catalog's own loaders (cards, journeys) and a walk of
// the Stories' yaml nodes; every planted value below is taken from it, so a case
// follows the content as it changes. The real page's cases ((xiv)) are page_test.go.

import (
	"fmt"
	"html"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
)

// v2LoadCorpus reads the corpus. (r-1): every card's title, every challenge id
// and every Story's top-level title. (r-2): every hint, every string scalar value
// of every stories/*/story.yaml and narrative.yaml (no mapping key, no table of
// keys; story.gen.yaml is generated and not read) and, by S6b-1's decision (a),
// the challenge's own shown text: the card's summary and the journey's tagline,
// briefing, steps and question prompts. A part that read nothing is a failure.
func v2LoadCorpus(t *testing.T, root string) v2Corpus {
	t.Helper()
	chal := filepath.Join(root, "challenges")
	cat, err := catalog.Load(chal)
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatalf("attack.Enterprise: %v", err)
	}
	cards, err := catalog.LoadCards(chal, cat, tbl)
	if err != nil {
		t.Fatalf("catalog.LoadCards: %v", err)
	}
	journeys, err := catalog.LoadJourneys(chal, cat)
	if err != nil {
		t.Fatalf("catalog.LoadJourneys: %v", err)
	}
	var c v2Corpus
	win := func(src, text string) { c.Window = append(c.Window, v2Item{src, text}) }
	for _, id := range cat.IDs() {
		c.Whole = append(c.Whole, v2Item{id + " id", id}, v2Item{id + " card.yaml title", cards[id].Title})
		win(id+" card.yaml summary", cards[id].Summary)
		j := journeys[id]
		win(id+" journey.yaml tagline", j.Tagline)
		win(id+" journey.yaml briefing", j.Briefing)
		for i, s := range j.Steps {
			win(fmt.Sprintf("%s journey.yaml steps[%d].label", id, i), s.Label)
			win(fmt.Sprintf("%s journey.yaml steps[%d].detail", id, i), s.Detail)
		}
		for i, h := range j.Hints {
			win(fmt.Sprintf("%s journey.yaml hints[%d]", id, i), h.Text)
		}
		for _, q := range j.Questions {
			win(id+" journey.yaml questions["+q.ID+"].prompt", q.Prompt)
		}
	}
	stories, _ := filepath.Glob(filepath.Join(root, "stories", "*", "story.yaml"))
	narratives, _ := filepath.Glob(filepath.Join(root, "stories", "*", "narrative.yaml"))
	for _, p := range append(slices.Clone(stories), narratives...) {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Content) != 1 {
			t.Fatalf("%s: %v (%d documents)", rel, err, len(doc.Content))
		}
		top := doc.Content[0]
		v2Walk(t, top, rel, 0, win)
		for i := 0; filepath.Base(p) == "story.yaml" && top.Kind == yaml.MappingNode && i+1 < len(top.Content); i += 2 {
			if top.Content[i].Value == "title" {
				c.Whole = append(c.Whole, v2Item{rel + " title", top.Content[i+1].Value})
			}
		}
	}
	count := func(suffix string) (n int) {
		for _, it := range c.Whole {
			if strings.HasSuffix(it.Source, suffix) {
				n++
			}
		}
		return n
	}
	grams := func(part string) (n int) {
		for _, it := range c.Window {
			if strings.Contains(it.Source, part) {
				n += len(hintleak.GramSet(it.Text))
			}
		}
		return n
	}
	for _, it := range c.Whole {
		if len(hintleak.Normalize(it.Text)) == 0 {
			t.Fatalf("(r-1) item %s is empty: it would match every page", it.Source)
		}
	}
	if len(cat) == 0 || count(" id") != len(cat) || count(" card.yaml title") != len(cat) ||
		len(stories) == 0 || count("story.yaml title") != len(stories) || len(narratives) == 0 ||
		grams(" hints[") == 0 || grams("story.yaml") == 0 || grams("narrative.yaml") == 0 {
		t.Fatalf("the corpus read too little: %d challenges, %d story.yaml (%d titles), %d narrative.yaml, windows: hints %d, story.yaml %d, narrative.yaml %d",
			len(cat), len(stories), count("story.yaml title"), len(narratives), grams(" hints["), grams("story.yaml"), grams("narrative.yaml"))
	}
	return c
}

// v2Walk emits every string scalar value under n; a mapping's keys are not values.
func v2Walk(t *testing.T, n *yaml.Node, path string, depth int, emit func(src, text string)) {
	t.Helper()
	if depth > 64 {
		t.Fatalf("%s: nested deeper than 64 (an alias cycle?)", path)
	}
	switch n.Kind {
	case yaml.SequenceNode:
		for i, ch := range n.Content {
			v2Walk(t, ch, path+"["+strconv.Itoa(i)+"]", depth+1, emit)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			v2Walk(t, n.Content[i+1], path+"."+n.Content[i].Value, depth+1, emit)
		}
	case yaml.AliasNode:
		v2Walk(t, n.Alias, path, depth+1, emit)
	case yaml.ScalarNode:
		if n.ShortTag() == "!!str" {
			emit(path, n.Value)
		}
	}
}

// v2Links is the stylesheet URLs of addendum 5 (6) (fonts, tokens and the
// page's own, in that order), the head that carries them and addendum 4's
// icon, and the icon URL. It reads the registry itself, not page.go's tables,
// so the real page is held to an independent set.
func v2Links(t *testing.T) (sheets []string, head, icon string) {
	t.Helper()
	icon, err := assets.Static().URL("avatars/falcon.svg")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fonts.css", "tokens.css", "publicface.css"} {
		u, err := assets.Static().URL(name)
		if err != nil {
			t.Fatal(err)
		}
		sri, err := assets.Static().Integrity(name)
		if err != nil {
			t.Fatal(err)
		}
		sheets, head = append(sheets, u), head+`<link rel="stylesheet" href="`+u+`" integrity="`+sri+`">`+"\n"
	}
	return sheets, head + `<link rel="icon" href="` + icon + `">` + "\n", icon
}

const v2Login = "<p><a href=\"/login\">Log in</a></p>\n"

func v2Page(head, body string) string {
	return "<!doctype html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n<title>Falco CTF</title>\n" + head +
		"</head>\n<body>\n<main>\n<h1>Falco CTF</h1>\n" + body + "\n" + v2Login + "</main>\n</body>\n</html>\n"
}

// v2Pick is the normalised text of the first item whose Source holds part and
// whose normalised text passes ok; there must be one.
func v2Pick(t *testing.T, items []v2Item, part string, ok func([]rune) bool) []rune {
	t.Helper()
	for _, it := range items {
		if r := hintleak.Normalize(it.Text); strings.Contains(it.Source, part) && ok(r) {
			return r
		}
	}
	t.Fatalf("no corpus item %q fits the case", part)
	return nil
}

// v2Min: at least n runes.
func v2Min(n int) func([]rune) bool { return func(r []rune) bool { return len(r) >= n } }

// v2Plain: none of the characters a case puts around the runes (an attribute
// name's delimiters, (xiii)'s brackets).
func v2Plain(r []rune) bool { return !strings.ContainsAny(string(r), "\"'<>&=/`[]") }

func TestV2_PlantedCasesCoverEveryRule(t *testing.T) {
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	sheets, head, icon := v2Links(t)
	iconLink := `<link rel="icon" href="` + icon + `">`
	// iconAs replaces the icon link by link.
	iconAs := func(link string) func(string) string {
		return func(p string) string { return strings.Replace(p, iconLink, link, 1) }
	}
	// heads replaces the head's links by the lines of v2Links's head, by index.
	hl := strings.SplitAfter(head, "\n")
	heads := func(idx ...int) func(string) string {
		var b strings.Builder
		for _, i := range idx {
			b.WriteString(hl[i])
		}
		return func(p string) string { return strings.Replace(p, head, b.String(), 1) }
	}
	// cyberLink is a stylesheet link to cybercore.min.css under its own
	// integrity: a registered asset, but not one of the page's (addendum 5 (2)).
	cyberURL, err := assets.Static().URL("cybercore.min.css")
	if err != nil {
		t.Fatal(err)
	}
	cyberSRI, err := assets.Static().Integrity("cybercore.min.css")
	if err != nil {
		t.Fatal(err)
	}
	cyberLink := `<link rel="stylesheet" href="` + cyberURL + `" integrity="` + cyberSRI + `">` + "\n"
	esc := func(r []rune) string { return html.EscapeString(string(r)) }
	mid := func(r []rune) string { return esc(r[len(r)/2-5 : len(r)/2+5]) }
	title := v2Pick(t, c.Whole, "card.yaml title", v2Min(2))
	half := len(title) / 2
	// (xiii)'s value has no bracket anywhere, so no window can straddle them.
	summary := v2Pick(t, c.Window, "story.yaml.summary", func(r []rune) bool { return len(r) >= 20 && v2Plain(r) })
	hint := v2Pick(t, c.Window, " hints[", v2Min(hintleak.GramRunes))
	attrName := ""
	for _, it := range c.Window {
		if !strings.Contains(it.Source, "story.yaml") {
			continue
		}
		for _, g := range slices.Sorted(maps.Keys(hintleak.GramSet(it.Text))) {
			if attrName == "" && v2Plain([]rune(g)) {
				attrName = g
			}
		}
	}
	var short strings.Builder
	for _, it := range c.Window {
		r := string(hintleak.Normalize(it.Text))
		if strings.HasPrefix(it.Source, "stories/") && r != "" && len([]rune(r)) < hintleak.GramRunes &&
			!slices.ContainsFunc(c.Whole, func(w v2Item) bool { return strings.Contains(r, string(hintleak.Normalize(w.Text))) }) {
			short.WriteString(`<span class="` + html.EscapeString(it.Text) + `"></span>` + "\n")
		}
	}
	if attrName == "" || short.Len() == 0 {
		t.Fatal("no Story window fits an attribute name, or no short Story value: a case would hold nothing")
	}
	// want nil: the page is clean.
	cases := []struct {
		name, body string
		mut        func(string) string
		want       []string
	}{
		{"control", "<p>Falco CTF.</p>", nil, nil},
		{"(xii) short Story values, main, theme-color, an English line", `<meta name="theme-color" content="#0b0f14">` + "\n" + short.String() +
			`<section class="main"><p>See how Falco works.</p></section>`, nil, nil},
		{"(xiii) nine runes of a Story value", "<p>[" + esc(summary[:hintleak.GramRunes-1]) + "]</p>", nil, nil},
		{"(i) a card title", "<p>" + esc(title) + "</p>", nil, []string{v2Whole}},
		{"(ii) the title split by a span", "<p>" + esc(title[:half]) + "<span>" + esc(title[half:]) + "</span></p>", nil, []string{v2Whole}},
		{"(iii) a character reference in the title", "<p>&#" + strconv.Itoa(int(title[0])) + ";" + esc(title[1:]) + "</p>", nil, []string{v2Whole}},
		{"(r-1) a Story's top-level title", "<p>" + esc(v2Pick(t, c.Whole, "story.yaml title", v2Min(1))) + "</p>", nil, []string{v2Whole}},
		{"(iv) ten runes inside a Story summary", "<p>" + mid(summary) + "</p>", nil, []string{v2Window}},
		{"(r-2) ten runes of a narrative.yaml value", "<p>" + mid(v2Pick(t, c.Window, "narrative.yaml", v2Min(20))) + "</p>", nil, []string{v2Window}},
		{"(v) a Story window as an attribute name", "<p " + attrName + `="">x</p>`, nil, []string{v2Window, v2AttrOutside}},
		{"(vi) a challenge id as a class", `<p class="` + esc(v2Pick(t, c.Whole, " id", v2Min(1))) + `">x</p>`, nil, []string{v2Whole}},
		{"(vii) ten runes of a hint as content=", `<meta name="description" content="` + esc(hint[:hintleak.GramRunes]) + `">`, nil, []string{v2Window}},
		{"(viii) a comment", "<!-- note -->", nil, []string{v2Comment}},
		{"(ix) U+200B inside the title", "<p>" + esc(title[:1]) + string(rune(0x200B)) + esc(title[1:]) + "</p>", nil, []string{v2Hidden}},
		{"(ix) U+200B as a reference", "<p>a&#x200B;b</p>", nil, []string{v2Hidden}},
		{"(x) &#47;admin and falco{", `<a href="&#47;admin">x</a><p>FALCO{dev-x}</p>`, nil, []string{v2Literal, v2LinkOutside}},
		{"(r-3) /api/", "<p>/api/state</p>", nil, []string{v2Literal}},
		{"(r-3) /docs-admin", "<p>/docs-admin</p>", nil, []string{v2Literal}},
		{"(r-3) /portal", "<p>/portal</p>", nil, []string{v2Literal}},
		// ADR-0060 V2′: the entrance of the / page is /login alone.
		{"(r-3) /enter", "<p>/enter</p>", nil, []string{v2Literal}},
		{"(r-3) /home", "<p>/home</p>", nil, []string{v2Literal}},
		{"(V2′) a link to /enter", `<a href="/enter">x</a>`, nil, []string{v2Literal, v2LinkOutside}},
		{"(V2′) <input>", `<input name="password">`, nil, []string{v2ElemOutside, v2Markup}},
		{"(xi) <SCRIPT>", "<SCRIPT>1</SCRIPT>", nil, []string{v2ElemDenied, v2ElemOutside, v2Markup}},
		{"an element outside the allowlist", "<svg></svg>", nil, []string{v2ElemOutside}},
		{"a style attribute", `<p style="color:red">x</p>`, nil, []string{v2AttrStyle, v2Markup}},
		{"an on* attribute", `<p onclick="x()">x</p>`, nil, []string{v2AttrOn}},
		{"a src attribute", `<img src="/login">`, nil, []string{v2AttrSrc, v2ElemOutside}},
		{"an attribute outside the allowlist", `<p title="x">x</p>`, nil, []string{v2AttrOutside}},
		{"an href outside the set", `<a href="/elsewhere">x</a>`, nil, []string{v2LinkOutside}},
		{"a meta refresh", `<meta http-equiv="refresh" content="0; url=/elsewhere">`, nil, []string{v2LinkOutside, v2AttrOutside}},
		{"/login missing", "", func(p string) string { return strings.Replace(p, v2Login, "", 1) }, []string{v2LinkMissing}},
		{"not UTF-8", "<p>\xff</p>", nil, []string{v2Unreadable}},
		// Addendum 4's floor: two icons, no icon, a rel outside the set, an icon
		// href that is not the icon URL; and an icon link with more than rel and href.
		{"(add4) two icons", iconLink, nil, []string{v2IconCount}},
		{"(add4) no icon", "", iconAs(""), []string{v2IconCount, v2LinkMissing}},
		{"(add4) rel preload", `<link rel="preload" href="/login">`, nil, []string{v2RelOutside}},
		{"(add4) rel shortcut icon", "", iconAs(`<link rel="shortcut icon" href="` + icon + `">`), []string{v2RelOutside, v2IconCount}},
		{"(add4) a link without rel", `<link href="/login">`, nil, []string{v2RelOutside}},
		{"(add4) icon /favicon.ico", "", iconAs(`<link rel="icon" href="/favicon.ico">`), []string{v2RelHref, v2LinkOutside, v2LinkMissing}},
		{"(add4) icon on another origin", "", iconAs(`<link rel="icon" href="https://example.com` + icon + `">`), []string{v2RelHref, v2LinkOutside, v2LinkMissing}},
		{"(add4) icon data:", "", iconAs(`<link rel="icon" href="data:,">`), []string{v2RelHref, v2LinkOutside, v2LinkMissing}},
		// rel and href pair: each URL of the set, but under the other rel.
		{"(add4) icon href is a stylesheet URL", "", iconAs(`<link rel="icon" href="` + sheets[0] + `">`), []string{v2RelHref, v2LinkMissing}},
		{"(add4) a stylesheet link to the icon URL", `<link rel="stylesheet" href="` + icon + `">`, nil, []string{v2RelHref}},
		{"(add4) the icon and a stylesheet swap their URLs", "", func(p string) string {
			p = strings.Replace(p, `<link rel="stylesheet" href="`+sheets[0]+`"`, `<link rel="stylesheet" href="`+icon+`"`, 1)
			return iconAs(`<link rel="icon" href="` + sheets[0] + `">`)(p)
		}, []string{v2RelHref}},
		{"(add4) icon with integrity", "", iconAs(`<link rel="icon" href="` + icon + `" integrity="sha384-x">`), []string{v2IconShape}},
		{"(add4) icon with type", "", iconAs(`<link rel="icon" href="` + icon + `" type="image/svg+xml">`), []string{v2IconShape, v2AttrOutside}},
		// Addendum 5 (6): the set and the order of the stylesheets (fonts, tokens,
		// publicface; cybercore is not one of them).
		{"(add5 a) a cybercore.min.css link added", "", func(p string) string { return strings.Replace(p, hl[0], hl[0]+cyberLink, 1) },
			[]string{v2LinkOutside, v2RelHref}},
		{"(add5 b) no publicface.css link", "", heads(0, 1, 3), []string{v2LinkMissing}},
		{"(add5 c) fonts.css and tokens.css swap places", "", heads(1, 0, 2, 3), []string{v2SheetOrder}},
		{"(add5 d) publicface.css before tokens.css", "", heads(0, 2, 1, 3), []string{v2SheetOrder}},
		{"(add5) a stylesheet link twice", "", heads(0, 0, 1, 2, 3), []string{v2SheetOrder}},
	}
	// got: the rules seen; from: rule + " " + source.
	got, from := map[string]bool{}, map[string]bool{}
	for _, tc := range cases {
		page := v2Page(head, tc.body)
		if tc.mut != nil {
			if page = tc.mut(page); page == v2Page(head, tc.body) {
				t.Fatalf("%s: the change did not apply", tc.name)
			}
		}
		vs := v2Check([]byte(page), c, v2Root, sheets, icon)
		rules := map[string]bool{}
		for _, v := range vs {
			rules[v.Rule], got[v.Rule], from[v.Rule+" "+v.Source] = true, true, true
			if !slices.Contains(v2RuleNames, v.Rule) {
				t.Errorf("%s: rule %q is not in v2RuleNames", tc.name, v.Rule)
			}
		}
		if tc.want == nil && len(vs) != 0 {
			t.Errorf("%s: a clean page was flagged: %v", tc.name, vs)
		}
		for _, w := range tc.want {
			if !rules[w] {
				t.Errorf("%s: want rule %s, got %v", tc.name, w, vs)
			}
		}
	}
	// The coverage of the cases (addendum 3 (7)): every rule, every path literal,
	// and (r-1) and (r-2) from each of the sources the addendum names.
	for _, r := range v2RuleNames {
		if !got[r] {
			t.Errorf("no planted case produces rule %s: add one", r)
		}
	}
	for _, lit := range v2Root.literals {
		if !from[v2Literal+" "+lit] {
			t.Errorf("no planted case produces %s for %q", v2Literal, lit)
		}
	}
	for _, need := range [][2]string{{v2Whole, "card.yaml title"}, {v2Whole, "story.yaml title"}, {v2Whole, " id"},
		{v2Window, "story.yaml."}, {v2Window, "narrative.yaml."}, {v2Window, " hints["}} {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(from)), func(s string) bool {
			return strings.HasPrefix(s, need[0]+" ") && strings.Contains(s, need[1])
		}) {
			t.Errorf("no planted case produces %s from %s", need[0], need[1])
		}
	}
}

// v2LoginLinks are the login page's two links (ADR-0060 D3) in a fixture.
const v2LoginLinks = "<footer><a href=\"/enter\">Log in</a></footer>\n<nav><a href=\"/\">Overview</a></nav>\n"

func v2LoginPage(head, body string) string {
	return "<!doctype html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n<title>Falco CTF</title>\n" + head +
		"</head>\n<body>\n<main>\n<h1>Falco CTF</h1>\n" + body + "\n" + v2LoginLinks + "</main>\n</body>\n</html>\n"
}

// ADR-0060 V2′ on the login page: its link set is {/enter, /} with the
// stylesheets and the icon, and its literals are v2LoginFace's. The rules shared
// with the / page are covered by TestV2_PlantedCasesCoverEveryRule.
func TestV2_LoginPagePlantedCases(t *testing.T) {
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	sheets, head, icon := v2Links(t)
	title := html.EscapeString(string(v2Pick(t, c.Whole, "card.yaml title", v2Min(2))))
	drop := func(old string) func(string) string {
		return func(p string) string { return strings.Replace(p, old, "", 1) }
	}
	cases := []struct {
		name, body string
		mut        func(string) string
		want       []string // nil: clean
	}{
		{"control", "<p>Falco CTF.</p>", nil, nil},
		{"<input>", `<input name="password">`, nil, []string{v2ElemOutside, v2Markup}},
		{"<button>", "<button>x</button>", nil, []string{v2ElemOutside, v2Markup}},
		{"<form> to /enter", `<form action="/enter"></form>`, nil, []string{v2ElemDenied, v2ElemOutside, v2AttrOutside, v2Markup}},
		{"a link to /oauth2/start", `<a href="/oauth2/start?rd=/enter">x</a>`, nil, []string{v2LinkOutside}},
		{"a card title", "<p>" + title + "</p>", nil, []string{v2Whole}},
		{"a link to /admin", `<a href="/admin">x</a>`, nil, []string{v2Literal, v2LinkOutside}},
		{"a link to /login", `<a href="/login">x</a>`, nil, []string{v2LinkOutside}},
		{"a link to /home", `<a href="/home">x</a>`, nil, []string{v2Literal, v2LinkOutside}},
		{"(r-3) /portal", "<p>/portal</p>", nil, []string{v2Literal}},
		{"(r-3) /api/", "<p>/api/state</p>", nil, []string{v2Literal}},
		{"(r-3) /docs-admin", "<p>/docs-admin</p>", nil, []string{v2Literal}},
		{"(r-3) falco{", "<p>FALCO{dev-x}</p>", nil, []string{v2Literal}},
		{"/enter missing", "", drop(`<footer><a href="/enter">Log in</a></footer>` + "\n"), []string{v2LinkMissing}},
		{"/ missing", "", drop(`<nav><a href="/">Overview</a></nav>` + "\n"), []string{v2LinkMissing}},
	}
	from := map[string]bool{}
	for _, tc := range cases {
		page := v2LoginPage(head, tc.body)
		if tc.mut != nil {
			if page = tc.mut(page); page == v2LoginPage(head, tc.body) {
				t.Fatalf("%s: the change did not apply", tc.name)
			}
		}
		vs := v2Check([]byte(page), c, v2LoginFace, sheets, icon)
		rules := map[string]bool{}
		for _, v := range vs {
			rules[v.Rule], from[v.Rule+" "+v.Source] = true, true
		}
		if tc.want == nil && len(vs) != 0 {
			t.Errorf("%s: a clean page was flagged: %v", tc.name, vs)
		}
		for _, w := range tc.want {
			if !rules[w] {
				t.Errorf("%s: want rule %s, got %v", tc.name, w, vs)
			}
		}
	}
	for _, lit := range v2LoginFace.literals {
		if !from[v2Literal+" "+lit] {
			t.Errorf("no planted case produces %s for %q on the login page", v2Literal, lit)
		}
	}
	// Each face's link set is its own: the login page's links, judged as the /
	// page's, are red.
	if vs := v2Check([]byte(v2LoginPage(head, "")), c, v2Root, sheets, icon); len(vs) == 0 {
		t.Error("the login page's links passed as the / page's")
	}
}
