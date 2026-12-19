//go:build e2e

package e2e

import (
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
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
	b.AssertClean(0, nil)
}
