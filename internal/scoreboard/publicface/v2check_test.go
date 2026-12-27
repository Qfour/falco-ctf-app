package publicface

// ADR-0059 V2, as addendum 3 (7) defines it: the judge of the public page. It is
// a pure function of the page's bytes, the corpus (v2corpus_test.go reads it from
// the tree) and the link set of (8). It catches text a person copied into the
// template or this package's source: the page is a function of the start-up
// settings (D1), so nothing reaches it at run time. It catches verbatim text only;
// a rewording is for the review of the wording (addendum 3 (9)).

import (
	"bytes"
	"io"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"

	"github.com/Qfour/falco-ctf-app/internal/hintleak"
	"github.com/Qfour/falco-ctf-app/internal/sourcehygiene"
)

// The names of the rules v2Check can return. v2RuleNames lists every one, and
// the planted cases must produce each at least once (v2corpus_test.go).
// r1-whole is (r-1): a card title, a challenge id or a Story's top-level title,
// whole. r2-window is (r-2): a GramRunes window of a corpus value. r3-literal is
// (r-3): falco{ or one of the page's path literals (v2Face), in any case.
// bytes-markup is V2's byte literals (v2MarkupLiterals, any case). element-denied,
// attr-style, attr-on and attr-src are the addendum's named bans; the two
// -outside-allowlist rules are S6b-1's decision (b). link-outside-set is a value
// of any URL attribute, or a meta refresh's URL, outside the set; link-missing is
// a URL of the set the page does not carry (the set is equal, not a subset).
// hidden-rune is sourcehygiene.Hidden in the bytes or in a decoded string;
// page-unreadable is a page that is not UTF-8 or that the tokenizer cannot finish.
// Addendum 4: rel-outside-set is a <link> whose rel is not exactly stylesheet or
// icon (no rel too); rel-href-pair is a <link> whose rel and href do not pair
// (a stylesheet's href is one of the stylesheet URLs, an icon's is the icon URL);
// icon-count is a page without exactly one icon link; icon-shape is an icon link
// whose attributes are not exactly rel and href. Addendum 5 (6): stylesheet-order
// is a page whose stylesheet links' hrefs, in document order, are not exactly
// the stylesheet URLs in their order (a missing, extra or repeated link too).
const (
	v2Whole       = "r1-whole"
	v2Window      = "r2-window"
	v2Literal     = "r3-literal"
	v2Markup      = "bytes-markup"
	v2ElemDenied  = "element-denied"
	v2ElemOutside = "element-outside-allowlist"
	v2AttrStyle   = "attr-style"
	v2AttrOn      = "attr-on"
	v2AttrSrc     = "attr-src"
	v2AttrOutside = "attr-outside-allowlist"
	v2Comment     = "comment"
	v2LinkOutside = "link-outside-set"
	v2LinkMissing = "link-missing"
	v2Hidden      = "hidden-rune"
	v2Unreadable  = "page-unreadable"
	v2RelOutside  = "rel-outside-set"
	v2RelHref     = "rel-href-pair"
	v2IconCount   = "icon-count"
	v2IconShape   = "icon-shape"
	v2SheetOrder  = "stylesheet-order"
)

var v2RuleNames = []string{v2Whole, v2Window, v2Literal, v2Markup, v2ElemDenied, v2ElemOutside, v2AttrStyle,
	v2AttrOn, v2AttrSrc, v2AttrOutside, v2Comment, v2LinkOutside, v2LinkMissing, v2Hidden, v2Unreadable,
	v2RelOutside, v2RelHref, v2IconCount, v2IconShape, v2SheetOrder}

// v2LinkRels is addendum 4's closed set of a <link>'s rel.
var v2LinkRels = []string{"stylesheet", "icon"}

// v2Face is one public page's part of V2 (ADR-0060 V2′, D10's D2 row): the links
// it carries besides the stylesheets and the icon, and its (r-3) path literals.
// Every other rule is the same for both pages.
type v2Face struct {
	name            string
	links, literals []string
}

var (
	// The page of GET /: its one link is /login, the entrance (ADR-0060 V2′ adds
	// /enter and /home to its literals).
	v2Root = v2Face{"/", []string{"/login"}, []string{"falco{", "/admin", "/api/", "/docs-admin", "/portal", "/enter", "/home"}}
	// The login page (ADR-0060 D3): /enter and the overview /, nothing else.
	v2LoginFace = v2Face{"/login", []string{"/enter", "/"}, []string{"falco{", "/admin", "/api/", "/docs-admin", "/portal", "/home"}}
	v2Faces     = []v2Face{v2Root, v2LoginFace}
)

// v2AllLiterals is the union of the pages' literals: publicface.css serves both
// pages, so (m-9) holds it to every one.
func v2AllLiterals() []string {
	var out []string
	for _, f := range v2Faces {
		for _, l := range f.literals {
			if !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
	}
	return out
}

// ADR-0060 V2′ adds <input and <button (the login page takes no credential).
var v2MarkupLiterals = []string{"<script", "<style", "style=", "<form", "<iframe", "<input", "<button"}

var v2DeniedElements = []string{"script", "style", "form", "iframe", "object", "embed", "base", "frame"}

// The closed allowlists (S6b-1 decision (b)): a static page of text and links.
// Adding a row is a reviewed change of this file (T3).
var v2Elements = []string{"html", "head", "meta", "title", "link", "body", "header", "main", "footer", "nav",
	"section", "h1", "h2", "h3", "p", "a", "ul", "ol", "li", "dl", "dt", "dd", "time", "span", "strong", "em", "small", "br", "div"}

var v2Attrs = []string{"lang", "charset", "name", "content", "rel", "href", "integrity", "class", "datetime"}

// Every attribute whose value a browser reads as a URL: each value joins the
// link set, whatever the element.
var v2URLAttrs = []string{"href", "src", "srcset", "imagesrcset", "action", "formaction", "poster", "background", "cite",
	"data", "codebase", "longdesc", "manifest", "ping", "icon", "profile", "usemap", "archive", "classid", "lowsrc", "dynsrc", "xlink:href"}

// v2Item is one corpus value; Source names where it was read.
type v2Item struct{ Source, Text string }

// v2Corpus is what the page is held to: Whole is (r-1), Window is (r-2).
type v2Corpus struct{ Whole, Window []v2Item }

// v2Violation is one finding: the rule, the view it was found in and the corpus
// item, literal or token it names.
type v2Violation struct{ Rule, View, Source, Detail string }

type v2View struct{ name, text string }

// v2Check is the judge of the page f. sheets are the three stylesheet URLs of (8)
// and icon is addendum 4's icon URL; the exact link set is f.links ∪ sheets ∪
// {icon}. The result is sorted; empty means clean.
func v2Check(page []byte, c v2Corpus, f v2Face, sheets []string, icon string) []v2Violation {
	links := append(append(slices.Clone(f.links), sheets...), icon)
	var out []v2Violation
	seen := map[v2Violation]bool{}
	add := func(rule, view, source, detail string) {
		v := v2Violation{rule, view, source, detail}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if !utf8.Valid(page) {
		add(v2Unreadable, "bytes", "", "not UTF-8")
	}
	views := []v2View{{"bytes", string(page)}}
	var text strings.Builder
	var found, order []string
	icons := 0
	z := html.NewTokenizer(bytes.NewReader(page))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() != io.EOF {
				add(v2Unreadable, "tokens", "", z.Err().Error())
			}
			break
		}
		tok := z.Token()
		switch tt {
		case html.TextToken:
			text.WriteString(tok.Data)
		case html.CommentToken:
			add(v2Comment, "tokens", "", "<!--"+tok.Data+"-->")
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name := strings.ToLower(tok.Data)
			if slices.Contains(v2DeniedElements, name) {
				add(v2ElemDenied, "tokens", "", name)
			}
			if !slices.Contains(v2Elements, name) {
				add(v2ElemOutside, "tokens", "", name)
			}
			for i, a := range tok.Attr {
				key := strings.ToLower(a.Key)
				views = append(views, v2View{"attr " + name + "." + key + "#" + strconv.Itoa(i), a.Val})
				switch {
				case key == "style":
					add(v2AttrStyle, "tokens", "", name)
				case strings.HasPrefix(key, "on"):
					add(v2AttrOn, "tokens", "", name+"."+key)
				case key == "src":
					add(v2AttrSrc, "tokens", "", name)
				}
				if !slices.Contains(v2Attrs, key) {
					add(v2AttrOutside, "tokens", "", name+"."+key)
				}
				if slices.Contains(v2URLAttrs, key) {
					found = append(found, a.Val)
				}
				if name == "meta" && key == "http-equiv" && strings.EqualFold(strings.TrimSpace(a.Val), "refresh") {
					found = append(found, v2RefreshURL(tok.Attr))
				}
			}
			if name == "link" && tt != html.EndTagToken {
				rel, keys, href := "", []string{}, ""
				for _, a := range tok.Attr {
					key := strings.ToLower(a.Key)
					switch key {
					case "rel":
						rel = strings.ToLower(strings.TrimSpace(a.Val))
					case "href":
						href = a.Val
					}
					keys = append(keys, key)
				}
				slices.Sort(keys)
				if rel == "stylesheet" {
					order = append(order, href)
				}
				switch {
				case !slices.Contains(v2LinkRels, rel):
					add(v2RelOutside, "tokens", "", "link rel="+strconv.Quote(rel))
				case rel == "stylesheet" && !slices.Contains(sheets, href), rel == "icon" && href != icon:
					add(v2RelHref, "tokens", "", rel+" href="+strconv.Quote(href))
				}
				if rel == "icon" {
					icons++
					if !slices.Equal(keys, []string{"href", "rel"}) {
						add(v2IconShape, "tokens", "", strings.Join(keys, ","))
					}
				}
			}
		}
	}
	if icons != 1 {
		add(v2IconCount, "tokens", "", strconv.Itoa(icons)+" icon links")
	}
	if !slices.Equal(order, sheets) {
		add(v2SheetOrder, "tokens", "", strings.Join(order, " "))
	}
	views = append(views, v2View{"text", text.String()})
	for _, u := range found {
		if !slices.Contains(links, u) {
			add(v2LinkOutside, "tokens", "", u)
		}
	}
	for _, l := range links {
		if !slices.Contains(found, l) {
			add(v2LinkMissing, "tokens", "", l)
		}
	}
	v2TextRules(c, views, f.literals, add)
	lower := strings.ToLower(string(hintleak.Normalize(string(page))))
	for _, lit := range v2MarkupLiterals {
		if strings.Contains(lower, lit) {
			add(v2Markup, "bytes", lit, lit)
		}
	}
	v2Sort(out)
	return out
}

// v2TextRules is V2's rules on the text of views: hidden-rune, (r-1), (r-2) and
// (r-3) with the literals given. Addendum 5 (m-9) applies the same function to
// publicface.css's bytes, with v2AllLiterals.
func v2TextRules(c v2Corpus, views []v2View, literals []string, add func(rule, view, source, detail string)) {
	// (r-2)'s index: every window of every Window item.
	index := map[string][]string{}
	for _, it := range c.Window {
		for g := range hintleak.GramSet(it.Text) {
			index[g] = append(index[g], it.Source)
		}
	}
	for _, v := range views {
		for _, f := range sourcehygiene.Hidden([]byte(v.text)) {
			add(v2Hidden, v.name, "", f.String())
		}
		norm := string(hintleak.Normalize(v.text))
		lower := strings.ToLower(norm)
		for _, it := range c.Whole {
			if w := string(hintleak.Normalize(it.Text)); w != "" && strings.Contains(norm, w) {
				add(v2Whole, v.name, it.Source, w)
			}
		}
		for _, g := range slices.Sorted(maps.Keys(hintleak.GramSet(v.text))) {
			for _, src := range index[g] {
				add(v2Window, v.name, src, g)
			}
		}
		for _, lit := range literals {
			if strings.Contains(lower, lit) {
				add(v2Literal, v.name, lit, lit)
			}
		}
	}
}

func v2Sort(out []v2Violation) {
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Rule+"\x00"+a.View+"\x00"+a.Source+"\x00"+a.Detail < b.Rule+"\x00"+b.View+"\x00"+b.Source+"\x00"+b.Detail
	})
}

// v2RefreshURL is the URL of a meta refresh's content ("5; url=/x"), or the
// whole content when it names none, so a refresh is never left out of the set.
func v2RefreshURL(attrs []html.Attribute) string {
	for _, a := range attrs {
		if strings.ToLower(a.Key) != "content" {
			continue
		}
		_, after, ok := strings.Cut(a.Val, ";")
		if !ok {
			return a.Val
		}
		after = strings.TrimSpace(after)
		if len(after) >= 4 && strings.EqualFold(after[:4], "url=") {
			return strings.Trim(strings.TrimSpace(after[4:]), `"'`)
		}
		return a.Val
	}
	return ""
}
