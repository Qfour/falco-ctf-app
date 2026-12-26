//go:build e2e

package e2e

import (
	"fmt"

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

// ColorScheme is the computed color-scheme of the document element ("dark",
// "light", "light dark"): what the browser draws its own parts (scrollbars,
// form controls) in. A case compares it with View.Scheme.
func (b *Browser) ColorScheme() string {
	b.t.Helper()
	return Eval[string](b, `getComputedStyle(document.documentElement).colorScheme`)
}
