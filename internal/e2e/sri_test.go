//go:build e2e

package e2e

import (
	"net/http"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface/ingresspaths"
)

// ADR-0059 V15 (S5a) in the browser: Chromium accepts the integrity values the
// portal carries and applies the stylesheets. A stylesheet whose bytes do not
// match its integrity is not loaded (its link has no sheet), so a wrong value
// turns this red. --ui-nav-h is defined only by tokens.css. The operator
// dashboard is not opened: the harness cannot be an operator (ADMIN_EMAILS is
// a forbidden child env); internal/scoreboard/view/sri_test.go covers its links.
func TestE2E_SRI_PortalStylesheetsPassIntegrityAndApply(t *testing.T) {
	e := NewEnv(t, harness.SeedFresh)
	b := e.B
	b.Open("/portal#story")
	problems := Eval[[]string](b, `(function () {
  var out = [];
  var links = document.querySelectorAll('link[rel~="stylesheet"]');
  if (links.length === 0) out.push('no stylesheet link');
  links.forEach(function (l) {
    var i = l.getAttribute('integrity') || '';
    if (i.indexOf('sha384-') !== 0) out.push(l.getAttribute('href') + ': integrity ' + JSON.stringify(i));
    var n = -1;
    try { n = l.sheet ? l.sheet.cssRules.length : -1; } catch (err) { n = -2; }
    if (n < 1) out.push(l.getAttribute('href') + ': not applied (rules ' + n + ')');
  });
  if (getComputedStyle(document.documentElement).getPropertyValue('--ui-nav-h').trim() === '') out.push('--ui-nav-h (only tokens.css defines it) is empty');
  return out;
})()`)
	for _, p := range problems {
		t.Errorf("stylesheet SRI: %s\n%s", p, b.diagnostics())
	}
	// The bytes the browser checked came from the child the public Ingress's
	// table picks for the path (from ADR-0059 S5, /static/: the public face); the
	// other child answers 404 for it (D11).
	hrefs := Eval[[]string](b, `Array.prototype.map.call(document.querySelectorAll('link[rel~="stylesheet"]'), function (l) { return l.getAttribute('href'); })`)
	for _, h := range hrefs {
		owner, other := e.Child.URL(), e.Public.URL()
		if ingresspaths.RoutesToPublic(ingresspaths.Paths, h) {
			owner, other = other, owner
		}
		for base, want := range map[string]int{owner: http.StatusOK, other: http.StatusNotFound} {
			resp, err := http.Get(base + h)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("GET %s%s = %d, want %d (the child that serves it: %s)", base, h, resp.StatusCode, want, owner)
			}
		}
	}
	b.AssertClean(0, nil)
}
