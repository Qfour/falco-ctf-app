package view

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every string field the rebuilt Story screen, card head, pager, solved banner and ATT&CK
// table put into markup, RUN with a payload (an attribute break-out, a live <img onerror> and
// <script>, a single-quoted handler, a javascript: id), not string-matched. The harness is
// scripts/check-portal-payload.js, shared with scripts/check-portal-render.sh (jsc, macOS):
// this test runs the same file in goja, so CI runs it. The harness names the functions to
// cut out of the SOURCE partials in its cut-list comments; this file only does the cutting.
// innerHTMLPins (portal_partials_test.go) stays as the source-level pin of a few sites.
//
// What this is not: a browser. The scan is the harness's own tokenizer over the markup the
// functions return (only the tags and attributes they write, every attribute double-quoted,
// every href a hash route); the DOM, the CSP and the click handlers are the e2e harness's.

const payloadHarness = "../../../scripts/check-portal-payload.js"

var payloadCutRe = regexp.MustCompile(`/\*@(\S+) ([^@]*)@\*/`)

// cutUtilConst cuts a top-level helper out of core-util.tmpl: its `const <name> = ` line,
// or, when that line opens a block, up to the first "\n};" after it.
func cutUtilConst(t *testing.T, src, name string) string {
	t.Helper()
	loc := regexp.MustCompile(`(?m)^const ` + regexp.QuoteMeta(name) + ` = .*$`).FindStringIndex(src)
	if loc == nil {
		t.Fatalf("const %s not found in core-util.tmpl (the test cuts it out of the source)", name)
	}
	if line := strings.TrimRight(src[loc[0]:loc[1]], " \t"); !strings.HasSuffix(line, "{") {
		return line
	}
	end := strings.Index(src[loc[0]:], "\n};")
	if end < 0 {
		t.Fatalf("const %s has no closing }; in core-util.tmpl", name)
	}
	return src[loc[0] : loc[0]+end+len("\n};")]
}

// payloadJS is the harness with each cut list replaced by the functions it names, cut out of
// the partials after edit (nil = the real source) has rewritten them.
func payloadJS(t *testing.T, edit func(file, src string) string) string {
	t.Helper()
	raw, err := os.ReadFile(payloadHarness)
	if err != nil {
		t.Fatal(err)
	}
	parts := portalPartials(t)
	lists := 0
	js := payloadCutRe.ReplaceAllStringFunc(string(raw), func(m string) string {
		sm := payloadCutRe.FindStringSubmatch(m)
		src := partialBody(parts, sm[1])
		if src == "" {
			t.Fatalf("the harness cuts from %s, which is not a portal partial", sm[1])
		}
		if edit != nil {
			src = edit(sm[1], src)
		}
		lists++
		var b strings.Builder
		for _, name := range strings.Fields(sm[2]) {
			if sm[1] == "core-util.tmpl" {
				b.WriteString(cutUtilConst(t, src, name))
			} else {
				b.WriteString(extractJSFunc(t, src, name))
			}
			b.WriteString("\n")
		}
		return b.String()
	})
	if lists != 3 {
		t.Fatalf("the harness has %d cut lists, want 3 (core-util, pane-story, pane-matrix)", lists)
	}
	return js
}

type payloadOut struct {
	Problems []string `json:"problems"`
	Missing  []string `json:"missing"`
	Outputs  int      `json:"outputs"`
}

func runPayload(t *testing.T, edit func(file, src string) string) payloadOut {
	t.Helper()
	var got payloadOut
	runJS(t, payloadJS(t, edit), "", nil, &got)
	return got
}

func TestPortalPayload_EveryStringFieldIsEscaped(t *testing.T) {
	got := runPayload(t, nil)
	for _, p := range got.Problems {
		t.Errorf("a payload reached the markup live: %s", p)
	}
	for _, m := range got.Missing {
		t.Errorf("a field the harness expects is not drawn any more (update the harness): %s", m)
	}
	// The outputs the harness checks (hero x2, progress, Chapters, Free play, continue,
	// epilogue, card head x3, pager, banner, table). Fewer = a call was dropped.
	if got.Outputs != 13 {
		t.Errorf("the harness checked %d outputs, want 13", got.Outputs)
	}
}

// TestPortalPayload_CheckCatchesAnUnescapedSite: the check above must be able to fail. Each
// case drops the escape of ONE site in the real source (text, attribute and href contexts).
func TestPortalPayload_CheckCatchesAnUnescapedSite(t *testing.T) {
	for _, c := range []struct{ file, old, new string }{
		{"pane-story.tmpl", "esc(act.intro)", "act.intro"},
		{"pane-story.tmpl", "esc(name(prev))", "name(prev)"},
		{"pane-story.tmpl", "esc(prim.techniqueName)", "prim.techniqueName"},
		{"pane-matrix.tmpl", "esc(col.name)", "col.name"},
		{"core-util.tmpl", `aria-label="' + esc(name) + '"`, `aria-label="' + name + '"`},
		{"core-util.tmpl", `href="#s/' + esc(encodeURIComponent(id))`, `href="' + esc(id)`},
	} {
		if n := strings.Count(partialBody(portalPartials(t), c.file), c.old); n != 1 {
			t.Fatalf("%s: want exactly one %q to mutate, found %d", c.file, c.old, n)
		}
		got := runPayload(t, func(file, src string) string {
			if file != c.file {
				return src
			}
			return strings.Replace(src, c.old, c.new, 1)
		})
		if len(got.Problems) == 0 {
			t.Errorf("%s with %q -> %q still passes: the check cannot see that site", c.file, c.old, c.new)
		}
	}
}
