package publicface

// ADR-0059 追補 5 V17 (b): the judge of publicface.css, (m-0) to (m-9) of (3). It
// is a pure function of the served bytes, the page drawn for each schedule of
// pageSchedules ((m-8)) and V2's corpus ((m-9)). It reads the bytes lexically,
// with comments removed, and has no CSS parser: every name is held to a closed
// table byte for byte, so a spelling the table does not hold (@MEDIA, URL(,
// Position) is outside it. Adding a row to a table is a reviewed change of this
// file (T3).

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
	v17Var         = "css-var"             // (m-5) var() of a name that does not start with --ui-
	v17Custom      = "css-custom-property" // (m-5) a declared --name
	v17Property    = "css-property"        // (m-6)
	v17Display     = "css-display"         // (m-6) display other than one keyword of the table
	v17Transparent = "css-transparent"     // (m-6) transparent outside a background or border colour
	v17Value       = "css-value"           // a keyword, unit or sign in a value outside the tables
	v17Selector    = "css-selector"        // (m-7)
	v17PageOnly    = "class-page-only"     // (m-8) a class of a drawn page the CSS has not
	v17CSSOnly     = "class-css-only"      // (m-8) a class of the CSS no drawn page has
	v17PageOutside = "class-page-outside"  // (m-8) a class of a drawn page without pf-
	v17NoClass     = "class-empty"         // (m-8) no drawn page, or a CSS with no class: an empty C is not a match
)

var v17RuleNames = []string{v17Size, v17Comment, v17Structure, v17Lex, v17Char, v17AtRule, v17Media, v17Func, v17Var,
	v17Custom, v17Property, v17Display, v17Transparent, v17Value, v17Selector, v17PageOnly, v17CSSOnly, v17PageOutside,
	v17NoClass, v2Whole, v2Window, v2Literal, v2Hidden}

const v17MaxBytes = 8192

var (
	v17MediaFeatures = []string{"min-width", "max-width", "min-height", "max-height", "prefers-reduced-motion"}
	v17MediaWords    = []string{"and", "reduce", "no-preference"}
	v17Funcs         = []string{"var", "calc", "min", "max", "clamp"}
	v17PseudoClasses = []string{"hover", "focus-visible", "active"}
	v17DisplayValues = []string{"block", "flex", "inline-block", "inline-flex", "grid"}
	// (m-6)'s table. S7-2's set is provisional: S7-3 sets it to the properties
	// its publicface.css uses. v17Banned may never join it (TestV17_TheTables).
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
)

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

// v17Check is the judge: css is the served bytes, pages the page drawn for each
// schedule. The result is sorted; empty means clean.
func v17Check(css []byte, pages [][]byte, c v2Corpus) []v2Violation {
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
	for i, t := range toks {
		switch {
		case t.kind == '@' && t.text != "media":
			bad(v17AtRule, "@"+t.text)
		case t.kind == 'f' && !slices.Contains(v17Funcs, t.text):
			bad(v17Func, t.text+"(")
		case t.kind == 'f' && t.text == "var" && (next(i).kind != 'i' || !strings.HasPrefix(next(i).text, "--ui-")):
			bad(v17Var, "var("+next(i).text)
		case t.kind == 'd' && strings.Contains(`\"'#[!`, t.text):
			bad(v17Char, t.text)
		case t.kind == 'd' && (t.text[0] < 0x20 || t.text[0] > 0x7e):
			bad(v17Lex, strconv.Quote(t.text))
		}
	}
	classes := map[string]bool{} // C
	var stack []string           // "media" or "rule"
	var prelude []v17Tok
	paren := 0
	for _, t := range toks {
		if t.kind == 'f' || t.text == "(" && t.kind == 'd' {
			paren++
		} else if t.kind == 'd' && t.text == ")" {
			if paren--; paren < 0 {
				bad(v17Structure, "a ) without (")
				paren = 0
			}
		}
		if t.kind != 'd' || !strings.Contains("{};", t.text) {
			prelude = append(prelude, t)
			continue
		}
		if paren != 0 {
			bad(v17Structure, "a ( that does not close")
			paren = 0
		}
		top := ""
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		p := v17Trim(prelude)
		prelude = nil
		switch {
		case t.text == "{" && len(p) > 0 && p[0].kind == '@':
			if top != "" {
				bad(v17Structure, "@"+p[0].text+" inside a block")
			}
			kind := "rule" // an at-rule other than @media is red above; read its body as declarations
			if p[0].text == "media" {
				kind = "media"
				v17MediaCheck(p[1:], bad)
			}
			stack = append(stack, kind)
		case t.text == "{":
			if top == "rule" {
				bad(v17Structure, "a block inside a rule")
			}
			v17SelectorCheck(p, classes, bad)
			stack = append(stack, "rule")
		case top == "rule":
			v17DeclCheck(p, bad)
		case len(p) > 0:
			bad(v17Structure, "a "+t.text+" outside a rule")
		}
		if len(stack) > 2 {
			bad(v17Structure, "blocks deeper than 2")
		}
		if t.text == "}" {
			if len(stack) == 0 {
				bad(v17Structure, "a } without {")
			} else {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if len(stack) != 0 || len(v17Trim(prelude)) != 0 {
		bad(v17Structure, "the bytes end inside a block or a rule")
	}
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

// v17MediaCheck is (m-3)'s condition: ( feature : value ) joined by and.
func v17MediaCheck(p []v17Tok, bad func(rule, detail string)) {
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
		case t.kind == 'n' && (t.unit == "" || slices.Contains(v17Units, t.unit)):
		default:
			bad(v17Media, t.text)
		}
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
		case t.kind == 'w', t.kind == 'd' && strings.Contains("*>,", t.text):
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

// v17DeclCheck is (m-5) and (m-6) on one declaration, and the value's keywords.
func v17DeclCheck(p []v17Tok, bad func(rule, detail string)) {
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
	case !slices.Contains(v17Properties, prop):
		bad(v17Property, prop)
	}
	if prop == "display" {
		if len(val) != 1 || val[0].kind != 'i' || !slices.Contains(v17DisplayValues, val[0].text) {
			bad(v17Display, "display")
		}
		return
	}
	colourOfAFace := prop == "background-color" || strings.HasPrefix(prop, "border-") && strings.HasSuffix(prop, "-color")
	prev := v17Tok{}
	for _, t := range val {
		afterVar := prev.kind == 'f' && prev.text == "var"
		if t.kind != 'w' {
			prev = t
		}
		switch {
		case t.kind == 'w', t.kind == 'f', t.kind == 'd' && strings.Contains(",/*+-()", t.text):
		case t.kind == 'i' && t.text == "transparent":
			if !colourOfAFace {
				bad(v17Transparent, prop)
			}
		case t.kind == 'i' && afterVar && strings.HasPrefix(t.text, "--ui-"):
		case t.kind == 'i' && slices.Contains(v17Keywords, t.text):
		case t.kind == 'n' && (t.unit == "" || slices.Contains(v17Units, t.unit)):
		default:
			bad(v17Value, prop+": "+t.text)
		}
	}
}
