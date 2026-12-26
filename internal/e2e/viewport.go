//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
)

// The parts of the public page's checks that need a browser (ADR-0059 追補 5
// (8), S7-1): the views to look at, and the measurements the e2e case of S7-3
// asks of each. Nothing here knows the public page: a measurement takes a CSS
// selector (an element or link[rel], never a pf- class: ADR-0031) and returns
// what it found, so the self-test (viewport_selftest_test.go) can run each one
// against a page planted to be wrong, and a case can say what it expects.

// Viewport is one window size.
type Viewport struct{ Width, Height int }

// View is one of the (viewport x colour scheme) combinations a page is
// judged in.
type View struct {
	Viewport
	// Scheme is the emulated prefers-color-scheme: "dark" or "light".
	Scheme string
}

func (v View) String() string { return fmt.Sprintf("%dx%d-%s", v.Width, v.Height, v.Scheme) }

// Views is the 3 x 2 set of 追補 5 (8): 1280x800, 360x800 and 360x568, each
// with prefers-color-scheme dark and light. A fresh slice on every call.
func Views() []View {
	var out []View
	for _, vp := range []Viewport{{1280, 800}, {360, 800}, {360, 568}} {
		for _, s := range []string{"dark", "light"} {
			out = append(out, View{vp, s})
		}
	}
	return out
}

// SetViewport resizes the window (Emulation.setDeviceMetricsOverride, scale 1,
// not mobile): the same call NewBrowser makes for 1280x800. It applies at once.
func (b *Browser) SetViewport(width, height int) {
	b.t.Helper()
	if width <= 0 || height <= 0 {
		b.t.Fatalf("viewport %dx%d", width, height)
	}
	if _, err := chromedp.Call(b.ctx, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{Width: int64(width), Height: int64(height), DeviceScaleFactor: 1}); err != nil {
		b.t.Fatalf("Emulation.setDeviceMetricsOverride %dx%d: %v\n%s", width, height, err, b.diagnostics())
	}
}

// SetColorScheme emulates prefers-color-scheme ("dark" or "light"). The CDP
// call replaces the tab's whole list of emulated features, so prefers-reduced-
// motion is sent again with it; without that the tab would silently go back to
// animating (measured by the self-test).
func (b *Browser) SetColorScheme(scheme string) {
	b.t.Helper()
	if scheme != "dark" && scheme != "light" {
		b.t.Fatalf("prefers-color-scheme %q: want dark or light", scheme)
	}
	b.scheme = scheme
	feats := []*emulation.MediaFeature{
		{Name: "prefers-reduced-motion", Value: b.motion},
		{Name: "prefers-color-scheme", Value: b.scheme},
	}
	if _, err := chromedp.Call(b.ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: feats}); err != nil {
		b.t.Fatalf("Emulation.setEmulatedMedia: %v\n%s", err, b.diagnostics())
	}
}

// EachView puts the tab in every one of Views() in turn and calls fn there. The
// page is not reloaded: a media emulation applies to the document that is open.
func (b *Browser) EachView(fn func(View)) {
	b.t.Helper()
	for _, v := range Views() {
		b.SetViewport(v.Width, v.Height)
		b.SetColorScheme(v.Scheme)
		fn(v)
	}
}

// LineTops is the vertical position (rounded to a pixel, ascending, one entry
// per distinct value) of every line box of the contents of the first element
// matching selector. The contents' Range gives one rect per line fragment; an
// element's own getClientRects does not (a block has one rect however many lines
// it wraps to). Zero-width rects (a line break, an empty fragment) are left out.
// len(LineTops(sel)) is the number of lines; a heading that stays on one line
// has exactly one. It fails the test when nothing matches.
func (b *Browser) LineTops(selector string) []int {
	b.t.Helper()
	return Eval[[]int](b, `(function (sel) {
  var el = document.querySelector(sel);
  if (!el) throw new Error('no element matches ' + sel);
  var r = document.createRange();
  r.selectNodeContents(el);
  var seen = {};
  Array.prototype.forEach.call(r.getClientRects(), function (q) { if (q.width > 0) seen[Math.round(q.top)] = true; });
  return Object.keys(seen).map(Number).sort(function (a, b) { return a - b; });
})(`+jsString(selector)+`)`)
}

// InnerScrollers describes every element whose computed overflow-y or overflow-x
// is auto or scroll: an area that scrolls inside the page. The document's own
// scroll is not an element's and is allowed; but html and body are looked at
// too, because a body with `overflow-x: hidden` computes `overflow-y: auto`
// (the reason the public page drops cybercore: 追補 5 (2)). An empty result
// means no inner scroll.
func (b *Browser) InnerScrollers() []string {
	b.t.Helper()
	return Eval[[]string](b, `(function () {
  var out = [];
  Array.prototype.forEach.call(document.querySelectorAll('*'), function (el) {
    if (el.closest('head')) return;
    var cs = getComputedStyle(el), s = /^(auto|scroll)$/;
    if (s.test(cs.overflowY) || s.test(cs.overflowX)) out.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + ' overflow-x:' + cs.overflowX + ' overflow-y:' + cs.overflowY);
  });
  return out;
})()`)
}

// RectProblems says what is wrong with the first element matching selector as
// something to read: its rect must have a width and a height, and lie inside the
// viewport sideways (a page may scroll down, not sideways). Empty = fine.
func (b *Browser) RectProblems(selector string) []string {
	b.t.Helper()
	return Eval[[]string](b, `(function (sel) {
  var el = document.querySelector(sel);
  if (!el) return ['no element matches ' + sel];
  var r = el.getBoundingClientRect(), out = [];
  if (!(r.width > 0 && r.height > 0)) out.push(sel + ': rect ' + r.width + 'x' + r.height);
  if (r.left < -0.01 || r.right > window.innerWidth + 0.01) out.push(sel + ': rect x ' + r.left + '..' + r.right + ' is outside 0..' + window.innerWidth);
  return out;
})(`+jsString(selector)+`)`)
}

// ColorProblems says why the first element matching selector may not be legible:
// its computed color has alpha 0, or equals the effective background (the first
// computed background-color with a non-zero alpha, from the element up through
// its ancestors), or no ancestor has a background at all, or a colour is in a
// form this reader does not know (it refuses rather than guesses). Empty = fine.
// It is not a contrast check: a near-equal pair passes (追補 5 (3): review's).
func (b *Browser) ColorProblems(selector string) []string {
	b.t.Helper()
	return Eval[[]string](b, `(function (sel) {
  var el = document.querySelector(sel);
  if (!el) return ['no element matches ' + sel];
  var parse = function (c) {
    var m = /^(rgba?|color)\((.*)\)$/.exec(c);
    if (!m) return null;
    var p = m[2].split(/[\s,\/]+/).filter(Boolean), scale = 1;
    if (m[1] === 'color') { if (p.shift() !== 'srgb') return null; scale = 255; }
    var n = p.map(Number);
    if ((n.length !== 3 && n.length !== 4) || n.some(isNaN)) return null;
    return [n[0] * scale, n[1] * scale, n[2] * scale, n.length === 4 ? n[3] : 1].map(function (x) { return Math.round(x * 1000) / 1000; });
  };
  var out = [], fg = parse(getComputedStyle(el).color);
  if (!fg) return [sel + ': unreadable color ' + getComputedStyle(el).color];
  if (fg[3] === 0) out.push(sel + ': color has alpha 0');
  var bg = null;
  for (var a = el; a; a = a.parentElement) {
    var raw = getComputedStyle(a).backgroundColor, c = parse(raw);
    if (!c) return out.concat([sel + ': unreadable background-color ' + raw]);
    if (c[3] !== 0) { bg = c; break; }
  }
  if (!bg) out.push(sel + ': no ancestor has a background-color');
  else if (fg.join() === bg.join()) out.push(sel + ': color rgba(' + fg.join(',') + ') equals its effective background');
  return out;
})(`+jsString(selector)+`)`)
}

// ColorScheme is the computed color-scheme of the document element ("dark",
// "light", "light dark"): what the browser draws its own parts (scrollbars,
// form controls) in. A case compares it with View.Scheme.
func (b *Browser) ColorScheme() string {
	b.t.Helper()
	return Eval[string](b, `getComputedStyle(document.documentElement).colorScheme`)
}

var screenshotName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// screenshotPath is where a screenshot called name of test goes: dir/<test>/
// <name>.png, the directory dumpDiagnostics uses. A name that could leave the
// directory is refused.
func screenshotPath(dir, test, name string) (string, error) {
	if !screenshotName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("screenshot name %q is not [a-z0-9._-]{1,64} starting with a letter or digit", name)
	}
	return filepath.Join(dir, strings.ReplaceAll(test, "/", "_"), name+".png"), nil
}

// Screenshot saves the page as it is now (the whole document, not only what the
// window shows, so a page that scrolls is seen to the end) as <name>.png under
// $E2E_DIAG_DIR/<test name>/, where `make e2e` exports it, and returns the path.
// Without E2E_DIAG_DIR (a bare `go test`) it saves nothing and returns "".
func (b *Browser) Screenshot(name string) string {
	b.t.Helper()
	dir := os.Getenv("E2E_DIAG_DIR")
	if dir == "" {
		b.t.Logf("screenshot %s: E2E_DIAG_DIR is not set, nothing saved", name)
		return ""
	}
	path, err := screenshotPath(dir, b.t.Name(), name)
	if err != nil {
		b.t.Fatal(err)
	}
	ctx, cancel := b.limited()
	defer cancel()
	png, err := chromedp.Run(ctx, chromedp.FullScreenshot(100))
	if err != nil {
		b.t.Fatalf("screenshot %s: %v\n%s", name, err, b.diagnostics())
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, png, 0o644); err != nil {
		b.t.Fatal(err)
	}
	return path
}
