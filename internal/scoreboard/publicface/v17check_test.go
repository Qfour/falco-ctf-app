package publicface

// ADR-0059 追補 5 V17 (b): the judge of publicface.css, (m-0) to (m-9) of (3). It
// is a pure function of the served bytes, the page drawn for each schedule of
// pageSchedules ((m-8)) and V2's corpus ((m-9)). It reads the bytes lexically,
// with comments removed, and has no CSS parser: every name is held to a closed
// table byte for byte, so a spelling the table does not hold (@MEDIA, URL(,
// Position) is outside it. Adding a row to a table is a reviewed change of this
// file (T3).
//
// Addendum 6 tightens the values: the judge takes the three tables the
// implementation decides (property, keyword, unit) and the set of declared
// --ui- names as arguments ((5)(4)); the sets the ADR lists stay package values.
// A signed number is red everywhere ((3)), and color and background-color form
// one pair per rule out of a closed table ((4)). v17Unused is (5)'s use rule,
// taken from the judge's own reading (v17Read, v17Reader), not from a second
// one; v17sets_test.go holds the sets the ADR lists as literals ((6)). Addendum 7
// closes the idents of an outline* value and skips whitespace after var(.

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const v17Name = "publicface.css"

// The rules v17Check can return; the planted cases produce each at least once
// (v17cases_test.go). (m-9) returns V2's hidden-rune and r1/r2/r3 names.
const (
	v17Size        = "css-size"            // (m-1) more than 8192 bytes
	v17Comment     = "css-comment"         // (m-0) a comment that does not close
	v17Structure   = "css-structure"       // (m-0) a block inside a rule, @media in @media, depth > 2, a stray { } ; or ( )
	v17Lex         = "css-lex"             // not UTF-8, or a byte outside a comment that is not printable ASCII
	v17Char        = "css-char"            // (m-2) \ " ' # [ !
	v17AtRule      = "css-at-rule"         // (m-3) an at-rule other than @media
	v17Media       = "css-media"           // (m-3) a media condition outside the tables
	v17Func        = "css-function"        // (m-4)
	v17Var         = "css-var"             // (m-5) var() of an undeclared or non --ui- name; add. 6 (4) a colour outside its table
	v17Custom      = "css-custom-property" // (m-5) a declared --name
	v17Property    = "css-property"        // (m-6); add. 6 (4) outline* outside a :focus-visible rule
	v17Display     = "css-display"         // (m-6) display other than one keyword of the table
	v17Transparent = "css-transparent"     // (m-6) transparent outside a border colour (add. 6 (4))
	v17Value       = "css-value"           // a keyword, unit or sign in a value outside the tables (add. 6 (2)(3))
	v17ColorPair   = "css-color-pair"      // add. 6 (4) color and background-color not one pair of the table in a rule
	v17Selector    = "css-selector"        // (m-7)
	v17PageOnly    = "class-page-only"     // (m-8) a class of a drawn page the CSS has not
	v17CSSOnly     = "class-css-only"      // (m-8) a class of the CSS no drawn page has
	v17PageOutside = "class-page-outside"  // (m-8) a class of a drawn page without pf-
	v17NoClass     = "class-empty"         // (m-8) no drawn page, or a CSS with no class: an empty C is not a match
)

var v17RuleNames = []string{v17Size, v17Comment, v17Structure, v17Lex, v17Char, v17AtRule, v17Media, v17Func, v17Var,
	v17Custom, v17Property, v17Display, v17Transparent, v17Value, v17ColorPair, v17Selector, v17PageOnly, v17CSSOnly, v17PageOutside,
	v17NoClass, v2Whole, v2Window, v2Literal, v2Hidden}

const v17MaxBytes = 8192

var (
	v17MediaFeatures = []string{"min-width", "max-width", "min-height", "max-height", "prefers-reduced-motion"}
	v17MediaWords    = []string{"and", "reduce", "no-preference"}
	v17Funcs         = []string{"var", "calc", "min", "max", "clamp"}
	v17PseudoClasses = []string{"hover", "focus-visible", "active"}
	v17DisplayValues = []string{"block", "flex", "inline-block", "inline-flex", "grid"}
	// Addendum 6 (4): the properties that may hold transparent ((m-6) without
	// background-color), the text and face tables, the pair table (16 pairs of
	// tokens.css's contrast rule and the one of docs/portal-ui-design.md), and
	// what an outline* value may hold.
	v17TransparentProps = []string{"border-color", "border-top-color", "border-right-color", "border-bottom-color",
		"border-left-color", "border-block-color", "border-inline-color", "border-block-start-color",
		"border-block-end-color", "border-inline-start-color", "border-inline-end-color"}
	v17TextTokens = []string{"--ui-text", "--ui-text-2", "--ui-text-3", "--ui-accent", "--ui-on-accent"}
	v17FaceTokens = []string{"--ui-bg", "--ui-bg-elev", "--ui-surface-1", "--ui-surface-2", "--ui-accent"}
	v17Pairs      = [][2]string{
		{"--ui-text", "--ui-bg"}, {"--ui-text", "--ui-bg-elev"}, {"--ui-text", "--ui-surface-1"}, {"--ui-text", "--ui-surface-2"},
		{"--ui-text-2", "--ui-bg"}, {"--ui-text-2", "--ui-bg-elev"}, {"--ui-text-2", "--ui-surface-1"}, {"--ui-text-2", "--ui-surface-2"},
		{"--ui-text-3", "--ui-bg"}, {"--ui-text-3", "--ui-bg-elev"}, {"--ui-text-3", "--ui-surface-1"}, {"--ui-text-3", "--ui-surface-2"},
		{"--ui-accent", "--ui-bg"}, {"--ui-accent", "--ui-bg-elev"}, {"--ui-accent", "--ui-surface-1"}, {"--ui-accent", "--ui-surface-2"},
		{"--ui-on-accent", "--ui-accent"}}
	v17OutlineNumbers = []string{"0", "1px", "2px", "3px", "4px"}
	v17OutlineVar     = "--ui-focus"
	// Addendum 7 (2): the idents an outline* value may hold besides the name
	// after var(; each must be in the keyword table too.
	v17OutlineKeywords = []string{"solid"}
	// Addendum 6 (3)(5): the one-byte symbols of a value, and of a selector.
	v17ValueSymbols    = []string{",", "/", "*", "+", "(", ")"}
	v17SelectorSymbols = []string{"*", ">", ","}
	// (m-6)'s table. S7-2's set is provisional: S7-3 sets it to the properties
	// its publicface.css uses. v17Banned may never join it (TestV17_TheTables).
	// This and the keyword and unit tables are the implementation's (v17Impl):
	// only the real file is judged with them, the planted cases with fixtures.
	v17Properties = []string{"color-scheme", "color", "background-color", "border", "border-color", "border-style",
		"border-width", "border-radius", "box-sizing", "margin", "margin-block", "margin-inline", "padding",
		"padding-block", "padding-inline", "width", "max-width", "min-height", "display", "flex-direction",
		"flex-wrap", "align-items", "justify-content", "gap", "font-family", "font-size", "font-weight",
		"line-height", "text-align", "text-decoration-line", "outline", "outline-offset"}
	v17Banned = []string{"content", "quotes", "position", "overflow", "overflow-x", "overflow-y", "backdrop-filter",
		"filter", "visibility", "opacity", "clip", "clip-path", "transform", "z-index", "background-image",
		"list-style-image", "pointer-events", "text-indent", "mix-blend-mode", "-webkit-text-fill-color"}
	// The keywords and units a value may hold (m-0). transparent is not here:
	// (m-6) allows it by property. A colour's name is not here either.
	v17Keywords = []string{"auto", "none", "normal", "inherit", "currentcolor", "solid", "border-box", "center",
		"start", "end", "flex-start", "flex-end", "space-between", "stretch", "row", "column", "wrap", "bold"}
	v17Units = []string{"px", "rem", "em", "ch", "vw", "vh", "dvh", "svh", "%", "fr"}
	v17Impl  = v17Tables{props: v17Properties, keywords: v17Keywords, units: v17Units}
)

// v17Tables are the three tables the implementation decides (addendum 6 (5)).
type v17Tables struct{ props, keywords, units []string }

// v17Colours are CSS Color 4's named colours and system colours (with the
// deprecated ones), lower case: the keyword table holds none of them but
// currentcolor (addendum 6 (2)). Taken from the spec as known, not fetched.
var v17Colours = strings.Fields(`aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond
	blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan
	darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange
	darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet
	deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite
	gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender
	lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen
	lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue
	lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple
	mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream
	mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen
	paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red rosybrown
	royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey
	snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen
	accentcolor accentcolortext activetext buttonborder buttonface buttontext canvas canvastext field fieldtext
	graytext highlight highlighttext linktext mark marktext selecteditem selecteditemtext visitedtext
	activeborder activecaption appworkspace background buttonhighlight buttonshadow captiontext inactiveborder
	inactivecaption inactivecaptiontext infobackground infotext menu menutext scrollbar threeddarkshadow
	threedface threedhighlight threedlightshadow threedshadow window windowframe windowtext`)

// v17TableFloor is addendum 6 (2)'s floor on the three tables; empty means they
// keep it. It is applied to v17Impl and to the planted cases' fixture tables.
func v17TableFloor(tb v17Tables) []string {
	var out []string
	bad := func(table, row string) { out = append(out, table+": "+row) }
	for name, rows := range map[string][]string{"property": tb.props, "keyword": tb.keywords, "unit": tb.units} {
		seen := map[string]bool{}
		for _, r := range rows {
			if seen[r] {
				bad(name, r+" twice")
			}
			seen[r] = true
			if r != strings.ToLower(r) {
				bad(name, r+" has upper case")
			}
		}
	}
	for _, p := range tb.props {
		if slices.Contains(v17Banned, p) || strings.HasPrefix(p, "counter-") || strings.HasPrefix(p, "-") ||
			slices.Contains([]string{"all", "background", "box-shadow"}, p) {
			bad("property", p)
		}
	}
	if !slices.Contains(tb.props, "color-scheme") {
		bad("property", "no color-scheme")
	}
	for _, k := range tb.keywords {
		if k != "currentcolor" && slices.Contains(v17Colours, strings.ToLower(k)) || strings.HasPrefix(k, "-") ||
			slices.Contains([]string{"infinity", "nan", "e", "pi"}, k) {
			bad("keyword", k)
		}
	}
	for _, k := range append(slices.Clone(tb.keywords), tb.units...) {
		if k == "transparent" {
			bad("keyword or unit", k)
		}
	}
	return out
}

// v17Unused is addendum 6 (5)'s use rule, a pure function of the bytes, the
// tables and the declared --ui- names: the rows of the three tables that the
// judge never matches. It takes the judge's own reading (v17Read's use), so
// "where the judge reads a table" is defined once: a property as the name of
// a declaration, a keyword as an ident of a value, a unit as the unit of a
// number in a value or a @media condition. So a comment is not read, a row is
// a whole token (em is not used by rem), and display's value reads no table
// (v17DisplayValues decides it). A statement with a violation uses nothing
// (v17Read). Sorted; empty means every row is used. Only the real file is held
// to it, and only once the registry has it.
func v17Unused(css []byte, tb v17Tables, names []string) []string {
	used := map[string]bool{}
	v17Read(css, tb, names, func(string, string) {}, func(row string) { used[row] = true })
	var out []string
	for name, rows := range map[string][]string{"property": tb.props, "keyword": tb.keywords, "unit": tb.units} {
		for _, r := range rows {
			if !used[name+": "+r] {
				out = append(out, name+": "+r)
			}
		}
	}
	slices.Sort(out)
	return out
}

// v17Reader is the judge's only way to read the three tables of tb: a lookup
// that finds its row also records it in matched ("property: margin"), which
// v17Read hands to the use rule. The judge's checks take a reader, never tb.
type v17Reader struct {
	tb      v17Tables
	matched []string
}

func (r *v17Reader) has(table string, rows []string, row string) bool {
	if !slices.Contains(rows, row) {
		return false
	}
	r.matched = append(r.matched, table+": "+row)
	return true
}

func (r *v17Reader) prop(p string) bool    { return r.has("property", r.tb.props, p) }
func (r *v17Reader) keyword(k string) bool { return r.has("keyword", r.tb.keywords, k) }
func (r *v17Reader) unit(u string) bool    { return r.has("unit", r.tb.units, u) }

// v17Tok is one lexical token: i ident, f function (the name; "(" is eaten),
// @ at-keyword (the name), n number (unit: its unit), w whitespace, d one byte.
type v17Tok struct {
	kind       byte
	text, unit string
}

func v17IsName(c byte, start bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !start && (c == '-' || c >= '0' && c <= '9')
}

func v17IsDigit(c byte) bool { return c >= '0' && c <= '9' }

// v17Strip removes every comment, leaving a space so that it still separates
// tokens; ok is false when a comment does not close.
func v17Strip(s string) (out string, ok bool) {
	var b strings.Builder
	for {
		i := strings.Index(s, "/*")
		if i < 0 {
			return b.String() + s, true
		}
		b.WriteString(s[:i] + " ")
		j := strings.Index(s[i+2:], "*/")
		if j < 0 {
			return b.String(), false
		}
		s = s[i+2+j+2:]
	}
}

func v17Lexer(s string) []v17Tok {
	var out []v17Tok
	for i := 0; i < len(s); {
		c, j := s[i], i+1
		at := func(k int) byte {
			if k < len(s) {
				return s[k]
			}
			return 0
		}
		switch {
		case strings.IndexByte(" \t\n\r\f", c) >= 0:
			for j < len(s) && strings.IndexByte(" \t\n\r\f", s[j]) >= 0 {
				j++
			}
			out = append(out, v17Tok{kind: 'w', text: " "})
		case v17IsDigit(c) || c == '.' && v17IsDigit(at(i+1)) || (c == '-' || c == '+') && (v17IsDigit(at(i+1)) || at(i+1) == '.'):
			for j < len(s) && (v17IsDigit(s[j]) || s[j] == '.') {
				j++
			}
			k := j
			for k < len(s) && (v17IsName(s[k], true) || s[k] == '%') {
				k++
			}
			out, j = append(out, v17Tok{'n', s[i:k], s[j:k]}), k
		case v17IsName(c, true) || c == '-' && (v17IsName(at(i+1), true) || at(i+1) == '-'):
			for j < len(s) && v17IsName(s[j], false) {
				j++
			}
			if at(j) == '(' {
				out, j = append(out, v17Tok{kind: 'f', text: s[i:j]}), j+1
			} else {
				out = append(out, v17Tok{kind: 'i', text: s[i:j]})
			}
		case c == '@':
			for j < len(s) && v17IsName(s[j], false) {
				j++
			}
			out = append(out, v17Tok{kind: '@', text: s[i+1 : j]})
		default:
			out = append(out, v17Tok{kind: 'd', text: s[i:j]})
		}
		i = j
	}
	return out
}

// v17DeclaredNames is the sorted set of --ui- names a stylesheet declares (a
// --ui- ident followed by ":"), comments removed: tokens.css's for the real file
// (addendum 6 (4)).
func v17DeclaredNames(css []byte) []string {
	stripped, _ := v17Strip(string(css))
	toks := v17Lexer(stripped)
	var out []string
	for i, t := range toks {
		j := i + 1
		for j < len(toks) && toks[j].kind == 'w' {
			j++
		}
		if t.kind == 'i' && strings.HasPrefix(t.text, "--ui-") && j < len(toks) && toks[j].kind == 'd' && toks[j].text == ":" &&
			!slices.Contains(out, t.text) {
			out = append(out, t.text)
		}
	}
	slices.Sort(out)
	return out
}

// v17Frame is one open block: a media block or a rule. For a selector's rule it
// holds what addendum 6 (4) needs: whether every selector of the list has
// :focus-visible, and the token of each color and background-color ("" when the
// value is not one var() of its table, which is red already). red is whether a
// violation fell on the block's opening or on an enclosing one's (v17Read).
type v17Frame struct {
	kind                 string // "media" or "rule"
	selector, focus, red bool
	colors, faces        []string
}

// v17Check is the judge: css is the served bytes, pages the page drawn for each
// schedule, tb the implementation's tables, names the declared --ui- names
// (addendum 6 (5)(4)). The result is sorted; empty means clean.
func v17Check(css []byte, pages [][]byte, c v2Corpus, tb v17Tables, names []string) []v2Violation {
	var out []v2Violation
	seen := map[v2Violation]bool{}
	add := func(rule, view, source, detail string) {
		if v := (v2Violation{rule, view, source, detail}); !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	bad := func(rule, detail string) { add(rule, "css", "", detail) }
	if len(css) > v17MaxBytes {
		bad(v17Size, strconv.Itoa(len(css))+" bytes")
	}
	if !utf8.Valid(css) {
		bad(v17Lex, "not UTF-8")
	}
	v2TextRules(c, []v2View{{"css", string(css)}}, add) // (m-9), comments included
	classes := v17Read(css, tb, names, bad, func(string) {})
	// (m-8): C is the union of the drawn pages' classes, exactly.
	onPage := v17PageClasses(pages)
	if len(pages) == 0 || len(classes) == 0 {
		bad(v17NoClass, strconv.Itoa(len(pages))+" pages, "+strconv.Itoa(len(classes))+" classes in the CSS")
	}
	for cl := range onPage {
		if !classes[cl] {
			add(v17PageOnly, "pages", "", cl)
		}
		if !strings.HasPrefix(cl, "pf-") {
			add(v17PageOutside, "pages", "", cl)
		}
	}
	for cl := range classes {
		if !onPage[cl] {
			bad(v17CSSOnly, cl)
		}
	}
	v2Sort(out)
	return out
}

// v17Read is the judge's reading of the bytes, (m-0) and (m-2) to (m-7): it
// reports each violation to bad and returns C, the classes of the CSS. It
// reads tb only through a v17Reader, so the rows it matches are those the use
// rule counts (addendum 6 (5)). use gets each row matched in a statement (a
// declaration, or a @media condition) on which no violation fell, inside
// blocks whose openings had none; a red statement uses nothing. A violation
// of a whole rule found at its } (the colour pair) or of the whole file (size,
// UTF-8, (m-8), (m-9)) does not take back a use.
func v17Read(css []byte, tb v17Tables, names []string, bad func(rule, detail string), use func(row string)) map[string]bool {
	stripped, closed := v17Strip(string(css))
	if !closed {
		bad(v17Comment, "a comment does not close")
	}
	toks := v17Lexer(stripped)
	next := func(i int) v17Tok { // the next token that is not whitespace
		for i++; i < len(toks) && toks[i].kind == 'w'; i++ {
		}
		if i < len(toks) {
			return toks[i]
		}
		return v17Tok{}
	}
	redAt := make([]bool, len(toks)) // a token a violation of this pass fell on
	flag := func(i int, rule, detail string) { redAt[i] = true; bad(rule, detail) }
	for i, t := range toks {
		switch {
		case t.kind == '@' && t.text != "media":
			flag(i, v17AtRule, "@"+t.text)
		case t.kind == 'f' && !slices.Contains(v17Funcs, t.text):
			flag(i, v17Func, t.text+"(")
		case t.kind == 'f' && t.text == "var" && (next(i).kind != 'i' || !strings.HasPrefix(next(i).text, "--ui-") ||
			!slices.Contains(names, next(i).text)):
			flag(i, v17Var, "var("+next(i).text)
		case t.kind == 'd' && strings.Contains(`\"'#[!`, t.text):
			flag(i, v17Char, t.text)
		case t.kind == 'd' && (t.text[0] < 0x20 || t.text[0] > 0x7e):
			flag(i, v17Lex, strconv.Quote(t.text))
		}
	}
	classes := map[string]bool{} // C
	r := &v17Reader{tb: tb}
	var stack []v17Frame
	var prelude []v17Tok
	paren, start, red := 0, 0, false // start: the statement's first token; red: a violation fell on it
	here := func(rule, detail string) { red = true; bad(rule, detail) }
	for i, t := range toks {
		if t.kind == 'f' || t.text == "(" && t.kind == 'd' {
			paren++
		} else if t.kind == 'd' && t.text == ")" {
			if paren--; paren < 0 {
				here(v17Structure, "a ) without (")
				paren = 0
			}
		}
		if t.kind != 'd' || !strings.Contains("{};", t.text) {
			prelude = append(prelude, t)
			continue
		}
		if paren != 0 {
			here(v17Structure, "a ( that does not close")
			paren = 0
		}
		red = red || slices.Contains(redAt[start:i], true)
		top, inRed := "", false
		if len(stack) > 0 {
			top, inRed = stack[len(stack)-1].kind, stack[len(stack)-1].red
		}
		p := v17Trim(prelude)
		prelude, r.matched = nil, nil
		switch {
		case t.text == "{" && len(p) > 0 && p[0].kind == '@':
			if top != "" {
				here(v17Structure, "@"+p[0].text+" inside a block")
			}
			kind := "rule" // an at-rule other than @media is red above; read its body as declarations
			if p[0].text == "media" {
				kind = "media"
				v17MediaCheck(p[1:], r, here)
			}
			stack = append(stack, v17Frame{kind: kind})
		case t.text == "{":
			if top == "rule" {
				here(v17Structure, "a block inside a rule")
			}
			v17SelectorCheck(p, classes, here)
			stack = append(stack, v17Frame{kind: "rule", selector: true, focus: v17EveryFocus(p)})
		case top == "rule":
			v17DeclCheck(p, &stack[len(stack)-1], r, here)
		case len(p) > 0:
			here(v17Structure, "a "+t.text+" outside a rule")
		}
		if len(stack) > 2 {
			here(v17Structure, "blocks deeper than 2")
		}
		if t.text == "{" {
			stack[len(stack)-1].red = red || inRed
		}
		if !red && !inRed {
			for _, row := range r.matched {
				use(row)
			}
		}
		if t.text == "}" {
			if len(stack) == 0 {
				bad(v17Structure, "a } without {")
			} else {
				if f := stack[len(stack)-1]; f.selector {
					v17PairCheck(f, bad)
				}
				stack = stack[:len(stack)-1]
			}
		}
		start, red = i+1, false
	}
	if len(stack) != 0 || len(v17Trim(prelude)) != 0 {
		bad(v17Structure, "the bytes end inside a block or a rule")
	}
	return classes
}

func v17Trim(p []v17Tok) []v17Tok {
	for len(p) > 0 && p[0].kind == 'w' {
		p = p[1:]
	}
	for len(p) > 0 && p[len(p)-1].kind == 'w' {
		p = p[:len(p)-1]
	}
	return p
}

// v17PageClasses is the union of the class tokens of the pages' elements.
func v17PageClasses(pages [][]byte) map[string]bool {
	out := map[string]bool{}
	for _, pg := range pages {
		z := html.NewTokenizer(bytes.NewReader(pg))
		for tt := z.Next(); tt != html.ErrorToken; tt = z.Next() {
			for _, a := range z.Token().Attr {
				if strings.ToLower(a.Key) == "class" {
					for _, cl := range strings.FieldsFunc(a.Val, func(r rune) bool { return strings.ContainsRune(" \t\n\f\r", r) }) {
						out[cl] = true
					}
				}
			}
		}
	}
	return out
}

// v17Signed is a number token that starts with - or + (addendum 6 (3): -0 too;
// the bytes decide, the value is not computed).
func v17Signed(t v17Tok) bool { return t.kind == 'n' && (t.text[0] == '-' || t.text[0] == '+') }

// v17MediaCheck is (m-3)'s condition: ( feature : value ) joined by and.
func v17MediaCheck(p []v17Tok, r *v17Reader, bad func(rule, detail string)) {
	prev := v17Tok{}
	for _, t := range p {
		feature := prev.kind == 'd' && prev.text == "("
		if t.kind != 'w' {
			prev = t
		}
		switch {
		case t.kind == 'w', t.kind == 'd' && strings.Contains("():", t.text):
		case t.kind == 'i' && feature && slices.Contains(v17MediaFeatures, t.text):
		case t.kind == 'i' && !feature && slices.Contains(v17MediaWords, t.text):
		case t.kind == 'n' && !v17Signed(t) && (t.unit == "" || r.unit(t.unit)):
		default:
			bad(v17Media, t.text)
		}
	}
}

// v17EveryFocus is whether every selector of a rule's list has :focus-visible
// (addendum 6 (4): outline* is only for such a rule).
func v17EveryFocus(p []v17Tok) bool {
	has := false
	for i, t := range p {
		switch {
		case t.kind == 'd' && t.text == ",":
			if !has {
				return false
			}
			has = false
		case t.kind == 'd' && t.text == ":" && i+1 < len(p) && p[i+1].kind == 'i' && p[i+1].text == "focus-visible":
			has = true
		}
	}
	return has
}

// v17OneVar is the name of a value that is exactly one var(--name).
func v17OneVar(val []v17Tok) (string, bool) {
	var v []v17Tok
	for _, t := range val {
		if t.kind != 'w' {
			v = append(v, t)
		}
	}
	if len(v) == 3 && v[0].kind == 'f' && v[0].text == "var" && v[1].kind == 'i' && v[2].kind == 'd' && v[2].text == ")" {
		return v[1].text, true
	}
	return "", false
}

// v17PairCheck is addendum 6 (4)'s pair on one selector's rule: color and
// background-color both or neither, once each, and one pair of v17Pairs.
func v17PairCheck(f v17Frame, bad func(rule, detail string)) {
	switch {
	case len(f.colors) > 1 || len(f.faces) > 1:
		bad(v17ColorPair, "color or background-color twice in one rule")
	case len(f.colors) != len(f.faces):
		bad(v17ColorPair, "color and background-color not both in one rule")
	case len(f.colors) == 1 && f.colors[0] != "" && f.faces[0] != "" && !slices.Contains(v17Pairs, [2]string{f.colors[0], f.faces[0]}):
		bad(v17ColorPair, f.colors[0]+" on "+f.faces[0])
	}
}

// v17SelectorCheck is (m-7) on one rule's selector list; it adds each class to C.
func v17SelectorCheck(p []v17Tok, classes map[string]bool, bad func(rule, detail string)) {
	if len(p) == 0 {
		bad(v17Selector, "an empty selector")
	}
	for i := 0; i < len(p); i++ {
		t, prev := p[i], v17Tok{}
		if i > 0 {
			prev = p[i-1]
		}
		switch {
		case t.kind == 'w', t.kind == 'd' && slices.Contains(v17SelectorSymbols, t.text):
		case t.kind == 'd' && t.text == "." && i+1 < len(p) && p[i+1].kind == 'i':
			if classes[p[i+1].text] = true; !strings.HasPrefix(p[i+1].text, "pf-") {
				bad(v17Selector, "."+p[i+1].text)
			}
			i++
		case t.kind == 'd' && t.text == ":" && i+1 < len(p) && p[i+1].kind == 'i' && slices.Contains(v17PseudoClasses, p[i+1].text):
			i++
		case t.kind == 'i' && !(prev.kind == 'd' && prev.text == ":") && slices.Contains(v2Elements, t.text):
		default:
			bad(v17Selector, t.text)
		}
	}
}

// v17DeclCheck is (m-5) and (m-6) on one declaration of the rule f, the value's
// keywords, units and signs (addendum 6 (2)(3)), and the colour and outline
// rules (addendum 6 (4), addendum 7 (2)(3)).
func v17DeclCheck(p []v17Tok, f *v17Frame, r *v17Reader, bad func(rule, detail string)) {
	if len(p) == 0 {
		return // an empty declaration (;;) sets nothing
	}
	prop := p[0].text
	rest := v17Trim(p[1:])
	if p[0].kind != 'i' || len(rest) < 2 || rest[0].text != ":" || rest[0].kind != 'd' {
		bad(v17Structure, "a declaration that is not property: value")
		return
	}
	val := v17Trim(rest[1:])
	switch {
	case strings.HasPrefix(prop, "--"):
		bad(v17Custom, prop)
	case !r.prop(prop):
		bad(v17Property, prop)
	}
	if prop == "display" {
		if len(val) != 1 || val[0].kind != 'i' || !slices.Contains(v17DisplayValues, val[0].text) {
			bad(v17Display, "display")
		}
		return
	}
	switch name, one := v17OneVar(val); prop {
	case "color": // one var() of the text table, nothing else
		if !one || !slices.Contains(v17TextTokens, name) {
			bad(v17Var, "color outside the text table")
			name = ""
		}
		f.colors = append(f.colors, name)
	case "background-color": // one var() of the face table; transparent is css-transparent below
		if !one || !slices.Contains(v17FaceTokens, name) {
			if len(val) != 1 || val[0].kind != 'i' || val[0].text != "transparent" {
				bad(v17Var, "background-color outside the face table")
			}
			name = ""
		}
		f.faces = append(f.faces, name)
	}
	outline := strings.HasPrefix(prop, "outline")
	if outline && !f.focus {
		bad(v17Property, prop+" outside a rule whose every selector has :focus-visible")
	}
	prev := v17Tok{}
	for _, t := range val {
		afterVar := prev.kind == 'f' && prev.text == "var"
		if t.kind != 'w' {
			prev = t
		}
		switch {
		case outline && t.kind == 'n' && !slices.Contains(v17OutlineNumbers, t.text):
			bad(v17Value, prop+": "+t.text)
		case outline && t.kind == 'f' && t.text != "var":
			bad(v17Value, prop+": "+t.text+"(")
		case outline && afterVar && t.kind != 'w' && t.text != v17OutlineVar: // addendum 7 (3): whitespace is skipped
			bad(v17Var, prop+": var("+t.text)
		case t.kind == 'w', t.kind == 'f', t.kind == 'd' && slices.Contains(v17ValueSymbols, t.text):
		case t.kind == 'i' && t.text == "transparent":
			if !slices.Contains(v17TransparentProps, prop) {
				bad(v17Transparent, prop)
			}
		case t.kind == 'i' && afterVar && strings.HasPrefix(t.text, "--ui-"):
		case outline && t.kind == 'i' && !slices.Contains(v17OutlineKeywords, t.text): // addendum 7 (2)
			bad(v17Value, prop+": "+t.text)
		case t.kind == 'i' && r.keyword(t.text):
		case t.kind == 'n' && !v17Signed(t) && (t.unit == "" || r.unit(t.unit)):
		default:
			bad(v17Value, prop+": "+t.text)
		}
	}
}
