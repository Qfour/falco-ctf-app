//go:build e2e

package e2e

import (
	"net/http"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// ADR-0059 S6b-3 (追補 3 (11), 追補 4): an anonymous `/` (no cookie; the proxy
// sends the public face no X-Auth-Request-*) is the public face's page: one link,
// 「ログイン」 to /login; three stylesheets applied under their integrity; the
// declared icon fetched (200), /favicon.ico never; the shared checks clean (no
// console error, CSP violation, other origin or write). /login leads to the portal.
func TestE2E_P1_AnonymousRootIsThePublicPageWithItsLoginLink(t *testing.T) {
	e := NewEnv(t, harness.SeedFresh)
	b := e.B
	b.Open("/")
	b.Wait("the public page", `document.readyState === 'complete' && !!document.querySelector('header h1')`)
	for _, p := range Eval[[]string](b, `(function () {
  var out = [], a = document.querySelectorAll('a'), sheets = document.querySelectorAll('link[rel~="stylesheet"]');
  if (location.pathname !== '/' || document.cookie !== '') out.push('at ' + location.pathname + ' with cookie ' + JSON.stringify(document.cookie));
  if (document.querySelector('header h1').textContent !== 'Falco CTF') out.push('heading ' + document.querySelector('header h1').textContent);
  if (a.length !== 1 || a[0].getAttribute('href') !== '/login' || a[0].textContent !== 'ログイン' || !a[0].closest('header')) out.push('links (want one, in the header): ' + Array.prototype.map.call(a, function (x) { return x.outerHTML; }).join(' '));
  if (sheets.length !== 3) out.push(sheets.length + ' stylesheet links, want 3');
  sheets.forEach(function (l) {
    var n = -1;
    try { n = l.sheet ? l.sheet.cssRules.length : -1; } catch (err) { n = -2; }
    if ((l.getAttribute('integrity') || '').indexOf('sha384-') !== 0 || n < 1) out.push(l.getAttribute('href') + ': integrity ' + l.getAttribute('integrity') + ', rules ' + n);
  });
  if (getComputedStyle(document.documentElement).getPropertyValue('--ui-nav-h').trim() === '') out.push('--ui-nav-h (only tokens.css defines it) is empty');
  return out;
})()`) {
		t.Errorf("public page: %s", p)
	}
	icon := Eval[string](b, `(function () { var l = document.querySelectorAll('link[rel="icon"]'); return l.length === 1 ? l[0].getAttribute('href') : ''; })()`)
	if icon == "" {
		t.Fatal("the page does not declare exactly one icon")
	}
	b.WaitProxy("the request for the declared icon "+icon, func(log []harness.Entry) bool {
		return harness.CountDoneAfter(log, 0, harness.Matcher{Method: http.MethodGet, Path: icon}) > 0
	})
	// The page is the public face's: the scoring process has no GET / (D5).
	for base, want := range map[string]int{e.Public.URL(): http.StatusOK, e.Child.URL(): http.StatusNotFound} {
		resp, err := http.Get(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s/ = %d, want %d", base, resp.StatusCode, want)
		}
	}
	// The shared checks run on the portal: Flush's marker is a fetch, which the
	// page's CSP (no connect-src) refuses. They hold everything since the start.
	// (Open, not Click: a poll across the navigation loses its context.)
	// ADR-0061 V6 (a): /login sends the participant straight to /home (a 302,
	// no /portal hop, no /enter).
	b.Open("/login")
	b.Wait("the portal, by way of /login", `location.pathname === '/home'`)
	b.WaitProxy("the GET /login", func(log []harness.Entry) bool {
		return harness.CountDoneAfter(log, 0, harness.Matcher{Method: http.MethodGet, Path: "/login"}) == 1
	})
	b.AssertClean(0, nil)
	for _, en := range e.Proxy.Entries() {
		if en.Path == "/favicon.ico" || ((en.Path == "/" || en.Path == icon) && en.Status != http.StatusOK) {
			t.Errorf("proxy log: %s (want no /favicon.ico, and / and the icon 200)", en)
		}
		if (en.Path == "/login" && en.Status != http.StatusFound) || en.Path == "/portal" || en.Path == "/enter" {
			t.Errorf("proxy log: %s (want GET /login answered 302 and no /portal or /enter: ADR-0061 D2)", en)
		}
	}
}
