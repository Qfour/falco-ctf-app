//go:build e2e

package e2e

import (
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// The self-test of public_views_test.go's own predicates (publicPageOnce,
// publicLinkProblems, waitFontsLoaded): each is run on a page planted to be
// wrong and must say so, and on a page that is right and must say nothing. The
// pages are synthetic and built here, not in testdata/selftest: a stylesheet is
// applied under integrity only with its real sha384, so the value is computed.
// Nothing of the public face (its CSP, the registry) is involved.

var pfSheets = map[string]string{
	"fonts.0000000000000000.css":      `@font-face { font-family: "Fixture Display"; src: url(/pf/display.woff2) format("woff2"); } h1 { font-family: "Fixture Display", sans-serif; }`,
	"tokens.1111111111111111.css":     `:root { --ui-tap-min: 2.75rem; } body { margin: 0; color: #eee; background: #222; }`,
	"publicface.2222222222222222.css": `header { display: flex; align-items: center; justify-content: space-between; } h1 { margin: 0; } header nav a { display: inline-block; min-height: 2.75rem; text-decoration-line: none; }`,
}

// pfSheetLink is a stylesheet link to /pf/<name>, with its sha384 or without.
func pfSheetLink(name string, withIntegrity bool) string {
	attr := ""
	if withIntegrity {
		sum := sha512.Sum384([]byte(pfSheets[name]))
		attr = ` integrity="sha384-` + base64.StdEncoding.EncodeToString(sum[:]) + `"`
	}
	return `<link rel="stylesheet" href="/pf/` + name + `"` + attr + `>`
}

// pfPage has the public page's shape (page.html): header > h1 + nav > a, then
// main > p [+ p], a section with an h2, and p.
func pfPage(links, style, h1, when string) string {
	return `<!doctype html><html lang="ja"><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>self-test: public page</title>` +
		links + style + `</head><body><div><header><h1>` + h1 + `</h1><nav><a href="/login">log in</a></nav></header><main><p>A synthetic summary.</p>` + when +
		`<section><h2>A section</h2><p>Its text.</p></section><p>A closing line.</p></main></div></body></html>`
}

// pfPlant is page with one planted change; it fails the test when from is not
// in page, so a case never runs on the right page by mistake.
func pfPlant(t *testing.T, page, from, to string) string {
	t.Helper()
	if !strings.Contains(page, from) {
		t.Fatalf("planted %q: not in the page", from)
	}
	return strings.Replace(page, from, to, 1)
}

func TestSelfTest_PublicPage_PredicatesTurnRedOnPlantedDefects(t *testing.T) {
	const fonts, tokens, own = "fonts.0000000000000000.css", "tokens.1111111111111111.css", "publicface.2222222222222222.css"
	const start, end = "START-ONE", "END-TWO"
	inOrder := pfSheetLink(fonts, true) + pfSheetLink(tokens, true) + pfSheetLink(own, true)
	when := `<p>when: ` + start + ` to ` + end + `</p>`
	right := pfPage(inOrder, "", "Falco CTF", when)
	cases := []struct {
		name, page, wantStart, wantEnd string
		// once, link: a part of what publicPageOnce / publicLinkProblems must
		// return; "" = they must return nothing.
		once, link string
	}{
		{"a right page with a schedule line", pfPage(inOrder, "", "Falco CTF", when), start, end, "", ""},
		{"a right page with none", pfPage(inOrder, "", "Falco CTF", ""), "", "", "", ""},
		{"the stems out of order", pfPage(pfSheetLink(tokens, true)+pfSheetLink(fonts, true)+pfSheetLink(own, true), "", "Falco CTF", when), start, end, "by stem", ""},
		{"a link without integrity", pfPage(pfSheetLink(fonts, true)+pfSheetLink(tokens, false)+pfSheetLink(own, true), "", "Falco CTF", when), start, end, "integrity null", ""},
		{"an element inside the heading", pfPage(inOrder, "", "Falco <span>CTF</span>", when), start, end, "plain text", ""},
		{"no schedule line where one is expected", pfPage(inOrder, "", "Falco CTF", ""), start, end, "the schedule line", ""},
		{"the two ends in the wrong order", pfPage(inOrder, "", "Falco CTF", `<p>when: `+end+` to `+start+`</p>`), start, end, "the schedule line", ""},
		{"a schedule line where none is expected", pfPage(inOrder, "", "Falco CTF", when), "", "", "the summary and the closing line", ""},
		{"an underlined link", pfPage(inOrder, `<style>header nav a { text-decoration-line: underline; }</style>`, "Falco CTF", when), start, end, "", "text-decoration-line underline"},
		{"a link shorter than --ui-tap-min", pfPage(inOrder, `<style>header nav a { min-height: 0; }</style>`, "Falco CTF", when), start, end, "", "want at least --ui-tap-min"},
		{"a second link, in the text", pfPlant(t, right, `<p>A closing line.</p>`, `<p>A closing line. <a href="/login">log in</a></p>`), start, end, "2 links", ""},
		{"the one link out of the header", pfPlant(t, right, `<nav><a href="/login">log in</a></nav></header>`, `</header><nav><a href="/login">log in</a></nav>`), start, end, "want one link, at", "no element matches"},
		{"an h3 under the h1", pfPlant(t, right, `<h2>A section</h2>`, `<h3>A section</h3>`), start, end, "want one h1 and then h2 only", ""},
		{"a second h1", pfPlant(t, right, `<h2>A section</h2>`, `<h1>A section</h1>`), start, end, "want one h1 and then h2 only", ""},
		{"the link under the heading", pfPage(inOrder, `<style>header { display: block; }</style>`, "Falco CTF", when), start, end, "", "not on the heading's row"},
		{"the link next to the heading, on the left", pfPage(inOrder, `<style>header { justify-content: flex-start; }</style>`, "Falco CTF", when), start, end, "", "not in the right half"},
	}
	font, err := os.ReadFile(filepath.Join("..", "scoreboard", "assets", "vendor", "fonts", "chakrapetch-700.woff2"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"/pf/display.woff2": string(font)}
	for name, body := range pfSheets {
		files["/pf/"+name] = body
	}
	for i, c := range cases {
		files[fmt.Sprintf("/case-%d.html", i)] = c.page
	}
	b := pfSelfTestBrowser(t, files)
	for i, c := range cases {
		b.Open(fmt.Sprintf("/case-%d.html", i))
		// waitFontsLoaded returns once the web font the heading uses is in (it
		// is the only one): it neither hangs on a page that loads one nor
		// returns with one still pending.
		waitFontsLoaded(b)
		if got := Eval[string](b, `(function () { var s = []; document.fonts.forEach(function (f) { s.push(f.status); }); return s.join(' '); })()`); got != "loaded" {
			t.Errorf("%s: after waitFontsLoaded the font faces are %q, want the one face loaded", c.name, got)
		}
		once := strings.Join(Eval[[]string](b, `(`+publicPageOnce+`)(`+jsString(c.wantStart)+`, `+jsString(c.wantEnd)+`)`), "; ")
		link := strings.Join(Eval[[]string](b, publicLinkProblems), "; ")
		for _, r := range []struct{ what, got, want string }{{"publicPageOnce", once, c.once}, {"publicLinkProblems", link, c.link}} {
			if (r.want == "") != (r.got == "") || !strings.Contains(r.got, r.want) {
				t.Errorf("%s: %s = %q, want one containing %q (empty = fine)", c.name, r.what, r.got, r.want)
			}
		}
	}
}

// pfSelfTestBrowser is selfTestBrowser over files (path -> body) instead of
// testdata/selftest.
func pfSelfTestBrowser(t *testing.T, files map[string]string) *Browser {
	t.Helper()
	types := map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".woff2": "font/woff2"}
	site, err := harness.NewSite(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", types[filepath.Ext(r.URL.Path)])
		_, _ = w.Write([]byte(body))
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := harness.NewProxy(ln, site, "user1@"+harness.IdentityDomain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	return NewBrowser(t, BrowserConfig{Proxy: proxy, HostRules: harness.HostResolverRules(nil)})
}
