//go:build e2e

package e2e

import (
	"bytes"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
)

// The self-test of viewport.go (ADR-0059 追補 5 (8), S7-1). Each measurement is
// run against a page planted to be wrong and must say so, and against a page
// that is fine and must say nothing (a measurement that is red for everything,
// or green for everything, proves nothing). The pages are in testdata/selftest.

// mediaState reads what the tab's media queries answer now.
func mediaState(b *Browser) (reduceMotion, dark, light bool) {
	b.t.Helper()
	got := Eval[[]bool](b, `[matchMedia('(prefers-reduced-motion: reduce)').matches, matchMedia('(prefers-color-scheme: dark)').matches, matchMedia('(prefers-color-scheme: light)').matches]`)
	return got[0], got[1], got[2]
}

// Emulation.setEmulatedMedia replaces the whole list of emulated features (the
// task of S7-1 was to find out). Measured here against the real Chromium: a call
// that names only prefers-color-scheme turns prefers-reduced-motion off. If a
// Chromium ever stops replacing, this goes red and SetColorScheme can be
// simplified; until then it sends both on every call.
func TestSelfTest_Viewport_SetEmulatedMediaReplacesTheFeatureList(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/scheme.html")
	if m, d, l := mediaState(b); !m || d || !l {
		t.Fatalf("the starting point is reduce-motion=%v dark=%v light=%v, want true false true", m, d, l)
	}
	if _, err := chromedp.Call(b.ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{
		Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "dark"}},
	}); err != nil {
		t.Fatal(err)
	}
	m, d, _ := mediaState(b)
	t.Logf("MEASURED: after a raw setEmulatedMedia naming only prefers-color-scheme=dark: dark=%v, prefers-reduced-motion:reduce=%v (it was true before)", d, m)
	if !d {
		t.Errorf("a raw prefers-color-scheme=dark did not take effect")
	}
	if m {
		t.Errorf("a raw call naming only prefers-color-scheme kept prefers-reduced-motion: the call does not replace the list, SetColorScheme's re-send is not needed")
	}
	// The helper keeps reduced motion, in both directions and when called again.
	for _, scheme := range []string{"dark", "light", "dark"} {
		b.SetColorScheme(scheme)
		m, d, l := mediaState(b)
		if !m || d != (scheme == "dark") || l != (scheme == "light") {
			t.Errorf("SetColorScheme(%q): reduce-motion=%v dark=%v light=%v", scheme, m, d, l)
		}
	}
}

// All six views are applied: the window is the size, the media queries answer,
// and the document's computed color-scheme follows; motion stays reduced.
func TestSelfTest_Viewport_EveryViewIsApplied(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/scheme.html")
	seen := map[string]bool{}
	b.EachView(func(v View) {
		seen[v.String()] = true
		size := Eval[[]int](b, `[innerWidth, innerHeight]`)
		if size[0] != v.Width || size[1] != v.Height {
			t.Errorf("%s: the window is %dx%d", v, size[0], size[1])
		}
		if m, d, _ := mediaState(b); !m || d != (v.Scheme == "dark") {
			t.Errorf("%s: reduce-motion=%v dark=%v", v, m, d)
		}
		if got := b.ColorScheme(); got != v.Scheme {
			t.Errorf("%s: computed color-scheme %q on a page that follows prefers-color-scheme", v, got)
		}
	})
	if len(seen) != 6 {
		t.Errorf("EachView visited %d distinct views, want 6: %v", len(seen), seen)
	}
}

// The reading of color-scheme can tell a page that follows the OS from one that
// does not: the planted page is dark in every view, so exactly the three light
// views disagree with the emulation.
func TestSelfTest_Viewport_ColorSchemeReadbackSeesAPageThatDoesNotFollow(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/scheme-fixed.html")
	var disagree []string
	b.EachView(func(v View) {
		if b.ColorScheme() != v.Scheme {
			disagree = append(disagree, v.String())
		}
	})
	if got := strings.Join(disagree, " "); got != "1280x800-light 360x800-light 360x568-light" {
		t.Errorf("a page fixed to dark disagrees with the emulation in %q, want the three light views", got)
	}
}

// h1 on one line: the Range's rects count the lines of a heading; the planted
// heading is one line at 1280 and two or more at 360.
func TestSelfTest_Viewport_HeadingLineCount(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/h1.html")
	b.EachView(func(v View) {
		if got := b.LineTops("#short"); len(got) != 1 {
			t.Errorf("%s: a short heading is on %d lines %v, want 1", v, len(got), got)
		}
		got := b.LineTops("#long")
		if v.Width == 1280 && len(got) != 1 {
			t.Errorf("%s: the long heading is on %d lines %v at 1280 wide, want 1 (a line count that is never 1 proves nothing)", v, len(got), got)
		}
		if v.Width == 360 && len(got) < 2 {
			t.Errorf("%s: the planted heading that wraps is counted as %d line(s) %v", v, len(got), got)
		}
	})
	b.SetViewport(360, 800)
	t.Logf("MEASURED: the planted heading at 360 wide: line tops %v", b.LineTops("#long"))
}

// An element's own scroll is found; the document's is not; and a body that only
// says overflow-x: hidden is found, because its computed overflow-y is then auto
// (the CSS Overflow rule 追補 5 (2) states as a hypothesis: measured here).
func TestSelfTest_Viewport_InnerScrollIsFound(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/h1.html") // 3000px tall: the document scrolls
	if got := b.InnerScrollers(); len(got) != 0 {
		t.Errorf("a page whose document scrolls has inner scrollers %v", got)
	}
	b.Open("/clean.html")
	if got := b.InnerScrollers(); len(got) != 0 {
		t.Errorf("a clean page has inner scrollers %v", got)
	}
	b.Open("/inner-scroll.html")
	if got := b.InnerScrollers(); len(got) != 1 || !strings.HasPrefix(got[0], "div#inner ") {
		t.Errorf("the planted div that scrolls: found %v", got)
	}
	b.Open("/body-overflow-x.html")
	got := b.InnerScrollers()
	t.Logf("MEASURED: body{overflow-x:hidden} -> %v", got)
	if len(got) != 1 || !strings.HasPrefix(got[0], "body ") || !strings.Contains(got[0], "overflow-y:auto") {
		t.Errorf("body{overflow-x:hidden}: found %v, want the body with overflow-y:auto", got)
	}
}

func TestSelfTest_Viewport_TextColourAndItsBackground(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/color.html")
	for _, c := range []struct{ sel, want string }{
		{"#ok", ""},
		{"#nested", ""},
		{"#same", "equals its effective background"},
		{"#nestedsame", "equals its effective background"},
		{"#clear", "alpha 0"},
		{"#nobg", "no ancestor has a background-color"},
		{"#absent", "no element matches"},
	} {
		got := strings.Join(b.ColorProblems(c.sel), "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: problems %q, want one containing %q (empty = fine)", c.sel, got, c.want)
		}
	}
}

func TestSelfTest_Viewport_RectInsideTheViewport(t *testing.T) {
	b := selfTestBrowser(t, nil)
	b.Open("/rect.html")
	b.EachView(func(v View) {
		for _, c := range []struct{ sel, want string }{
			{"#ok", ""},
			{"#gone", "rect 0x0"},
			{"#left", "is outside"},
			{"#wide", "is outside"},
			{"#absent", "no element matches"},
		} {
			got := strings.Join(b.RectProblems(c.sel), "; ")
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Errorf("%s %s: problems %q, want one containing %q (empty = fine)", v, c.sel, got, c.want)
			}
		}
	})
}

// A screenshot is a whole-document PNG at the view's size, written where
// `make e2e` exports it; a name that could leave the directory is refused; no
// directory saves nothing; and taking one leaves the window as it was.
func TestSelfTest_Viewport_ScreenshotIsWrittenAndItsNameIsChecked(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("E2E_DIAG_DIR", dir)
	b := selfTestBrowser(t, nil)
	b.Open("/h1.html")
	b.SetViewport(360, 568)
	path := b.Screenshot("360x568-dark-nosched")
	want := dir + "/" + t.Name() + "/360x568-dark-nosched.png"
	if path != want {
		t.Fatalf("saved at %q, want %q", path, want)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("not a PNG: %v", err)
	}
	if cfg.Width != 360 || cfg.Height < 3000 {
		t.Errorf("the screenshot is %dx%d, want 360 wide and the whole 3000px+ document", cfg.Width, cfg.Height)
	}
	if size := Eval[[]int](b, `[innerWidth, innerHeight]`); size[0] != 360 || size[1] != 568 {
		t.Errorf("after the screenshot the window is %v, want [360 568]", size)
	}
	for _, bad := range []string{"", "../x", "a/b", "A", ".x", "a..b", strings.Repeat("a", 65)} {
		if p, err := screenshotPath(dir, t.Name(), bad); err == nil {
			t.Errorf("screenshot name %q was accepted: %s", bad, p)
		}
	}
	t.Setenv("E2E_DIAG_DIR", "")
	if got := b.Screenshot("nowhere"); got != "" {
		t.Errorf("without E2E_DIAG_DIR a screenshot was saved at %q", got)
	}
}
