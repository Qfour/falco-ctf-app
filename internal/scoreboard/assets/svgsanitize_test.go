package assets_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
)

// The sanitizer's bounds are a review decision (ADR-0034 D9). The cases below
// are built from the constants (export_test.go), so the values are pinned
// here: raising one is a named change, not a side effect of a case.
func TestSanitizeSVG_BoundsPin(t *testing.T) {
	if assets.MaxSVGBytes != 4096 || assets.MaxSVGElements != 32 {
		t.Fatalf("svg bounds = %d bytes / %d elements, want 4096 / 32 (ADR-0034 D9: needs security-engineer review)", assets.MaxSVGBytes, assets.MaxSVGElements)
	}
}

// okSVG is a minimal glyph that passes the sanitizer; the reject cases below
// each add exactly one defect to it.
const okSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#fff"><path d="M2 2h20v20H2z"/></svg>`

func avatarSVGSource(body string) []assets.Source {
	return []assets.Source{assets.NewSource("avatars/x.svg", []byte(body))}
}

// TestSanitizeSVG_Rejects is V6: one defect per case, each refused for ITS
// reason (wantErr is a fragment naming the element or attribute). The cases
// include names the allow-list never heard of (<animate>, <set>, <use>): a
// deny-list implementation would pass those and this test would go red.
func TestSanitizeSVG_Rejects(t *testing.T) {
	const p = `<path d="M2 2h20v20H2z"/>`
	wrap := func(inner string) string {
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#fff">` + inner + `</svg>`
	}
	cases := []struct{ name, svg, wantErr string }{
		{"script element", wrap(`<script>alert(1)</script>`), `element {http://www.w3.org/2000/svg}script is not allowed`},
		{"XHTML-namespace script", wrap(`<script xmlns="http://www.w3.org/1999/xhtml">alert(1)</script>`), `element {http://www.w3.org/1999/xhtml}script is not allowed`},
		{"a second namespace declared with a prefix", `<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml" viewBox="0 0 24 24"><h:script>alert(1)</h:script></svg>`, `attribute {xmlns}h on <svg> is not allowed`},
		{"a prefixed XHTML script (the prefix declared on the element)", wrap(`<h:script xmlns:h="http://www.w3.org/1999/xhtml">alert(1)</h:script>`), `element {http://www.w3.org/1999/xhtml}script is not allowed`},
		{"foreignObject", wrap(`<foreignObject><div xmlns="http://www.w3.org/1999/xhtml"/></foreignObject>`), `element {http://www.w3.org/2000/svg}foreignObject is not allowed`},
		{"animate (not in the list, so a deny-list would pass it)", wrap(`<path d="M0 0"><animate attributeName="d" to="M1 1"/></path>`), `element {http://www.w3.org/2000/svg}animate is not allowed`},
		{"set", wrap(`<path d="M0 0"><set attributeName="fill" to="#000"/></path>`), `element {http://www.w3.org/2000/svg}set is not allowed`},
		{"use with an internal reference", wrap(`<use href="#a"/>`), `element {http://www.w3.org/2000/svg}use is not allowed`},
		{"style element", wrap(`<style>path{fill:url(http://evil.example/x)}</style>`), `element {http://www.w3.org/2000/svg}style is not allowed`},
		{"image element", wrap(`<image href="http://evil.example/x.png"/>`), `element {http://www.w3.org/2000/svg}image is not allowed`},
		{"onload on the root", `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" onload="alert(1)"></svg>`, `attribute onload on <svg> is not allowed`},
		{"onclick on a path", wrap(`<path d="M0 0" onclick="alert(1)"/>`), `attribute onclick on <path> is not allowed`},
		{"external xlink:href", `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 24 24"><path xlink:href="http://evil.example/x" d="M0 0"/></svg>`, `attribute {xmlns}xlink on <svg> is not allowed`},
		{"xlink:href with the prefix undeclared", wrap(`<path xlink:href="http://evil.example/x" d="M0 0"/>`), `attribute {xlink}href on <path> is not allowed`},
		{"plain href to an internal id", wrap(`<path href="#a" d="M0 0"/>`), `attribute href on <path> is not allowed`},
		{"xml:base", wrap(`<path xml:base="http://evil.example/" d="M0 0"/>`), `attribute {http://www.w3.org/XML/1998/namespace}base on <path> is not allowed`},
		{"style attribute with a url", wrap(`<path d="M0 0" style="fill:url(http://evil.example/x)"/>`), `attribute style on <path> is not allowed`},
		{"fill that is a url() to another origin", wrap(`<path d="M0 0" fill="url(http://evil.example/x)"/>`), `attribute fill on <path> has a value outside its allowed form`},
		{"fill that is url(#id), a reference", wrap(`<path d="M0 0" fill="url(#g)"/>`), `attribute fill on <path> has a value outside its allowed form`},
		{"path data carrying a url", wrap(`<path d="M0 0 url(http://evil.example/)"/>`), `attribute d on <path> has a value outside its allowed form`},
		{"a viewBox other than the fixed one", `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9999 9999"><path d="M0 0"/></svg>`, `attribute viewBox on <svg> has a value outside its allowed form`},
		{"an xmlns that is not SVG", `<svg xmlns="http://www.w3.org/1999/xhtml" viewBox="0 0 24 24"></svg>`, `root element is {http://www.w3.org/1999/xhtml}svg`},
		{"a root that is not svg", `<g xmlns="http://www.w3.org/2000/svg"/>`, `root element is {http://www.w3.org/2000/svg}g`},
		{"two root elements", okSVG + okSVG, `more than one root element`},
		{"xml-stylesheet processing instruction", `<?xml-stylesheet href="http://evil.example/x.css" type="text/css"?>` + okSVG, `processing instruction <?xml-stylesheet`},
		{"the XML declaration", `<?xml version="1.0"?>` + okSVG, `processing instruction <?xml `},
		{"DOCTYPE", `<!DOCTYPE svg>` + okSVG, `a <!...> declaration is not allowed`},
		{"ENTITY (external)", `<!DOCTYPE svg [<!ENTITY x SYSTEM "http://evil.example/x">]>` + okSVG, `a <!...> declaration is not allowed`},
		{"an undefined entity reference", wrap(`<path d="M0 0" fill="&xxe;"/>`), `not well-formed XML`},
		{"a comment", wrap(`<!-- hi -->` + p), `a comment is not allowed`},
		{"text content", wrap(`hello` + p), `text content is not allowed`},
		{"CDATA text", wrap(`<![CDATA[x]]>` + p), `text content is not allowed`},
		{"trailing text after the root", okSVG + `x`, `text content is not allowed`},
		{"not XML", `<svg`, `not well-formed XML`},
		{"empty of elements", ` `, `no root element`},
		{"too large", `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="` + strings.Repeat("M0 0 ", 1000) + `"/></svg>`, `more than the 4096 a glyph may take`},
		{"too many elements", wrap(strings.Repeat(p, assets.MaxSVGElements)), fmt.Sprintf("more than %d elements", assets.MaxSVGElements)},
	}
	if len(cases) < 10 {
		t.Fatalf("only %d fixtures; V6 wants a spread of 10 or more", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := assets.Build(avatarSVGSource(tc.svg))
			if err == nil {
				t.Fatalf("Build accepted %q, want a start-up error", tc.name)
			}
			if !strings.Contains(err.Error(), `static asset "avatars/x.svg": svg: `) {
				t.Fatalf("error does not name the asset and the sanitizer: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("refused for a different reason:\n got  %v\n want it to contain %q", err, tc.wantErr)
			}
		})
	}

	// The control: the reject cases are okSVG plus one defect, so okSVG itself
	// must pass, or every case above would be rejected for the wrong reason.
	t.Run("the base glyph the cases are built from passes", func(t *testing.T) {
		if _, err := assets.Build(avatarSVGSource(okSVG)); err != nil {
			t.Fatalf("okSVG rejected: %v", err)
		}
	})
}

// TestSanitizeSVG_DuplicateAttribute: a repeated attribute is refused (the
// decoder lets it through; browsers disagree on which one wins).
func TestSanitizeSVG_DuplicateAttribute(t *testing.T) {
	_, err := assets.Build(avatarSVGSource(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M0 0" d="M1 1"/></svg>`))
	if err == nil || !strings.Contains(err.Error(), "attribute d on <path> is repeated") {
		t.Fatalf("a repeated attribute: got %v, want it refused as repeated", err)
	}
}
