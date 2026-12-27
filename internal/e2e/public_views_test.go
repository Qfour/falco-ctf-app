//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// ADR-0059 追補 5 (8), S7-4: the public page in each of the 12 combinations of
// viewport (1280x800, 360x800, 360x568) x schedule (the longest line, none) x
// prefers-color-scheme (dark, light). In each view: no sideways overflow, the
// heading on one line, no element that scrolls inside the page, the heading, the
// summary, the schedule line (when there is one) and the link each with a rect
// inside the viewport sideways and a colour that is not its background's, the
// document's color-scheme following the emulation, and the link plain and as
// tall as --ui-tap-min; then one screenshot. Once per page: three stylesheets,
// fonts, tokens, publicface in that order, each with sha384 integrity and
// applied. The shared checks (no CSP violation, console error or other origin)
// hold over all of it. Elements are taken by element (ADR-0031: never a pf- class).
func TestE2E_P2_PublicPageHoldsInEveryViewWithTheLongestSchedule(t *testing.T) {
	publicPageInEveryView(t, harness.LongestScheduleStart, harness.LongestScheduleEnd, "sched")
}

func TestE2E_P2_PublicPageHoldsInEveryViewWithNoSchedule(t *testing.T) {
	publicPageInEveryView(t, "", "", "nosched")
}

// The four elements 追補 5 (8) measures, by element and structure (the S7-3b
// page: header > h1, section > p (the summary) [+ p (the schedule line)],
// footer > a).
const (
	pfHeading  = "main header h1"
	pfSummary  = "main section p:first-child"
	pfSchedule = "main section p + p"
	pfLink     = "main footer a"
)

// The two ends of the line the public face draws for LongestScheduleStart / End
// (schedule.go drawFull: each end in its own offset, month and day unpadded). A
// value the child refused would leave no line (D3's fail-soft), so the case
// checks the line it expects is there.
const (
	longestDrawnStart = "2027年12月28日 10:00 (UTC+09:00)"
	longestDrawnEnd   = "2027年12月28日 03:00 (UTC+00:00)"
)

func publicPageInEveryView(t *testing.T, startsAt, endsAt, tag string) {
	t.Helper()
	scheduled := startsAt != ""
	e := NewEnvScheduled(t, harness.SeedFresh, startsAt, endsAt)
	b := e.B
	b.Open("/")
	b.Wait("the public page", `document.readyState === 'complete' && !!document.querySelector('main h1')`)
	waitFontsLoaded(b)

	wantStart, wantEnd := "", ""
	elems := []string{pfHeading, pfSummary, pfLink}
	if scheduled {
		wantStart, wantEnd = longestDrawnStart, longestDrawnEnd
		elems = []string{pfHeading, pfSummary, pfSchedule, pfLink}
	}
	for _, p := range Eval[[]string](b, `(`+publicPageOnce+`)(`+jsString(wantStart)+`, `+jsString(wantEnd)+`)`) {
		t.Errorf("%s: public page: %s", tag, p)
	}

	var shots []string
	b.EachView(func(v View) {
		for _, p := range publicViewProblems(b, v, elems) {
			t.Errorf("%s %s: %s", tag, v, p)
		}
		// After the measurements: a full-page capture may resize the window for
		// a moment. The name is not dumpDiagnostics' screen.png.
		name := fmt.Sprintf("%dx%d-%s-%s", v.Width, v.Height, tag, v.Scheme)
		if p := b.Screenshot(name); p != "" {
			shots = append(shots, p)
		}
	})
	t.Logf("screenshots (%d): %s", len(shots), strings.Join(shots, " "))
	// Under `make e2e` (E2E_DIAG_DIR set) every view must have left its picture;
	// a bare `go test` saves none and that is allowed.
	if os.Getenv("E2E_DIAG_DIR") != "" && len(shots) != len(Views()) {
		t.Errorf("%s: %d screenshots saved, want one per view (%d)", tag, len(shots), len(Views()))
	}

	// EachView leaves the last view on: put the window back to ADR-0031's
	// 1280x800 before the portal, which the shared checks run on.
	b.SetViewport(1280, 800)
	// The shared checks run on the portal: Flush's marker is a fetch, which the
	// page's CSP (no connect-src) refuses. They hold everything since the start,
	// so every view of the public page is in them (as in P1).
	b.Open("/login")
	b.Wait("the portal, by way of /login (ADR-0061 D2)", `location.pathname === '/home'`)
	b.AssertClean(0, nil)
}

// waitFontsLoaded waits until no web font is still loading: fonts.css declares
// font-display: swap, so a heading measured before its font arrives is measured
// in the fallback. document.fonts.status changes without a DOM mutation, so this
// polls the predicate on an interval (with Wait's deadline) instead of on mutations.
func waitFontsLoaded(b *Browser) {
	b.t.Helper()
	ctx, cancel := b.limited()
	defer cancel()
	if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.fonts.status === 'loaded'`, chromedp.WithPollingInterval(50*time.Millisecond), chromedp.WithPollingTimeout(defaultWaitLimit))); err != nil {
		b.t.Fatalf("waiting for the web fonts: %v\n%s", err, b.diagnostics())
	}
}

// publicPageOnce is what 追補 5 (8) asks of the page whatever the view: the
// stylesheet links, the heading as plain text (LineTops counts a text's lines),
// and the schedule line present with both drawn ends, or absent.
const publicPageOnce = `function (wantStart, wantEnd) {
  var out = [], stems = [];
  document.querySelectorAll('link[rel~="stylesheet"]').forEach(function (l) {
    var href = l.getAttribute('href') || '', n = -1;
    stems.push(href.split('?')[0].split('/').pop().split('.')[0]);
    try { n = l.sheet ? l.sheet.cssRules.length : -1; } catch (err) { n = -2; }
    if ((l.getAttribute('integrity') || '').indexOf('sha384-') !== 0 || n < 1) out.push(href + ': integrity ' + l.getAttribute('integrity') + ', rules ' + n);
  });
  if (stems.join(' ') !== 'fonts tokens publicface') out.push('stylesheet links by stem in document order: ' + JSON.stringify(stems) + ', want ["fonts","tokens","publicface"]');
  var h1 = document.querySelectorAll('` + pfHeading + `');
  if (h1.length !== 1 || h1[0].childElementCount !== 0 || h1[0].textContent !== 'Falco CTF') out.push(h1.length + ' headings at ` + pfHeading + `, want one of plain text "Falco CTF"');
  var ps = document.querySelectorAll('main section p'), line = document.querySelector('` + pfSchedule + `');
  if (wantStart === '') {
    if (ps.length !== 1 || line) out.push(ps.length + ' paragraphs in the section with no schedule, want the summary alone');
  } else {
    var s = line ? line.textContent : '', i = s.indexOf(wantStart), j = s.indexOf(wantEnd);
    if (ps.length !== 2 || i < 0 || j <= i) out.push('the schedule line is ' + JSON.stringify(s) + ' (' + ps.length + ' paragraphs), want one with ' + JSON.stringify(wantStart) + ' then ' + JSON.stringify(wantEnd));
  }
  return out;
}`

// publicViewProblems is every check 追補 5 (8) makes in one view, as text.
func publicViewProblems(b *Browser, v View, elems []string) []string {
	b.t.Helper()
	var out []string
	w := Eval[[]int](b, `[innerWidth, innerHeight, document.documentElement.scrollWidth]`)
	if w[0] != v.Width || w[1] != v.Height {
		out = append(out, fmt.Sprintf("the window is %dx%d", w[0], w[1]))
	}
	if w[2] > w[0] {
		out = append(out, fmt.Sprintf("sideways overflow: documentElement.scrollWidth %d > innerWidth %d", w[2], w[0]))
	}
	if dark := Eval[bool](b, `matchMedia('(prefers-color-scheme: dark)').matches`); dark != (v.Scheme == "dark") {
		out = append(out, fmt.Sprintf("prefers-color-scheme: dark matches = %v", dark))
	}
	if got := b.ColorScheme(); got != v.Scheme {
		out = append(out, fmt.Sprintf("documentElement computed color-scheme %q, want %q", got, v.Scheme))
	}
	if tops := b.LineTops(pfHeading); len(tops) != 1 {
		out = append(out, fmt.Sprintf("%s is on %d lines (line tops %v), want 1", pfHeading, len(tops), tops))
	}
	for _, s := range b.InnerScrollers() {
		out = append(out, "an element scrolls inside the page: "+s)
	}
	for _, sel := range elems {
		out = append(out, b.RectProblems(sel)...)
		out = append(out, b.ColorProblems(sel)...)
	}
	return append(out, Eval[[]string](b, publicLinkProblems)...)
}

// publicLinkProblems: publicface.css is in effect on the link (追補 5 (8)): no
// underline, and at least --ui-tap-min tall. The token is read as written in
// tokens.css (an unregistered custom property computes to its text) and turned
// into px here, so the bound does not come from the link's own min-height.
const publicLinkProblems = `(function () {
  var a = document.querySelector('` + pfLink + `'), root = getComputedStyle(document.documentElement), out = [];
  if (!a) return ['no element matches ` + pfLink + `'];
  var deco = getComputedStyle(a).textDecorationLine;
  if (deco !== 'none') out.push('` + pfLink + `: text-decoration-line ' + deco + ', want none');
  var raw = root.getPropertyValue('--ui-tap-min').trim(), m = /^([0-9]*\.?[0-9]+)(px|rem)$/.exec(raw);
  if (!m) return out.concat(['--ui-tap-min is ' + JSON.stringify(raw) + ', not a px or rem length this check reads']);
  var min = parseFloat(m[1]) * (m[2] === 'rem' ? parseFloat(root.fontSize) : 1), h = a.getBoundingClientRect().height;
  if (!(min > 0) || h + 0.01 < min) out.push('` + pfLink + `: ' + h + 'px tall, want at least --ui-tap-min ' + raw + ' = ' + min + 'px');
  return out;
})()`
