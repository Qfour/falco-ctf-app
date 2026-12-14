package view

import (
	"regexp"
	"strings"
	"testing"
)

// Product brief 2026-12-14 M7: the detail screen (#s/<id>, a view inside the Story pane)
// lights the tab it was opened from (the table's tab, data-tab="matrix", from the ATT&CK
// table; the Story tab from the Story screen) and, when that is not known (a reload, a typed
// #s/<id>), the screen this server opens first (GET /api/story's landing).
//
// RUN in goja (as portal_answer_test.go): the WHOLE router script and the Story pane's route
// functions and start block, cut out of the SOURCE partials, run against a fake document,
// location and GET /api/story in the page's own order (the Story pane's listener first).
// Not proved here: a browser's hashchange and paint (E8 in internal/e2e).

// entryStoryJS: the Story pane's route functions and its start block (from the hashchange
// listener to the `if (!user)` branch).
func entryStoryJS(t *testing.T) string {
	t.Helper()
	parts := portalPartials(t)
	story := partialBody(parts, "pane-story.tmpl")
	var b strings.Builder
	b.WriteString(extractJSConst(t, partialBody(parts, "core-util.tmpl"), "esc") + "\n")
	for _, f := range []string{"routeOf", "entryOf", "entryTab", "applyRoute", "laneOf", "chapterLabel", "typeOf", "cardHeadHTML"} {
		b.WriteString(extractJSFunc(t, story, f) + "\n")
	}
	i := strings.Index(story, "\n  window.addEventListener('hashchange', (e) => applyRoute(e.oldURL));")
	j := strings.Index(story, "\n  if (!user) {")
	if i < 0 || j < i {
		t.Fatal("the Story pane's start block (its hashchange listener .. `if (!user)`) is not in pane-story.tmpl")
	}
	return b.String() + story[i:j] + "\n"
}

// entryRouterJS: the router partial's script, whole, and its PORTAL_TABS.
func entryRouterJS(t *testing.T) (code string, tabs []string) {
	t.Helper()
	router := partialBody(portalPartials(t), "core-router.tmpl")
	m := regexp.MustCompile(`(?s)^<script[^>]*>\n(.*)</script>\s*$`).FindStringSubmatch(router)
	pt := regexp.MustCompile(`const PORTAL_TABS = \[([^\]]*)\]`).FindStringSubmatch(router)
	if m == nil || pt == nil {
		t.Fatal("core-router.tmpl is not one <script> block holding PORTAL_TABS")
	}
	for _, id := range regexp.MustCompile(`'([a-z]+)'`).FindAllStringSubmatch(pt[1], -1) {
		tabs = append(tabs, id[1])
	}
	return m[1], tabs
}

// entryFakesJS: one element per pane and per tab link (found by its data-tab selector), the
// shell's elements, a location the case sets, a GET /api/story the case answers (or never
// does), and the Story pane's state (its lets) with what applyRoute calls besides the route.
const entryFakesJS = `
function mk(id) {
  var e = { id: id, dataset: {}, attrs: {}, cls: {}, hidden: false, tabIndex: 0, textContent: '' };
  e.classList = { toggle: function (c, on) { e.cls[c] = !!on; } };
  e.setAttribute = function (k, v) { e.attrs[k] = String(v); };
  e.addEventListener = function () {};
  return e;
}
var els = {};
tabIds.forEach(function (t) { els['pane-' + t] = mk('pane-' + t); els['tab-' + t] = mk('tab-' + t); });
['pane-journey-page', 'portal-shell', 'portal-tablist', 'portal-username'].forEach(function (id) { els[id] = mk(id); });
var document = {
  getElementById: function (id) { return els[id] || null; },
  querySelector: function (sel) { var m = /^#portal-tabs \.tab\[data-tab="([a-z]+)"\]$/.exec(sel); return m ? els['tab-' + m[1]] || null : null; },
  dispatchEvent: function () { return true; },
};
function CustomEvent(type, o) { this.type = type; this.detail = o && o.detail; }
var hashListeners = [];
var window = { __PORTAL_ROLE__: 'participant', addEventListener: function (ev, fn) { if (ev === 'hashchange') hashListeners.push(fn); } };
var location = { hash: startHash };
var answerStory, storyP = new Promise(function (r) { answerStory = r; });
var storyOnce = function () { return storyP; };
var cardTypeMark = function () { return ''; }, cardStarsHTML = cardTypeMark, cardMinutesHTML = cardTypeMark;
var mode = 'overview', entry = null, viewedMission = null, lastCurrent = null, lastJourney = null, storyView = null;
var lastOverviewSig = null, lastHeadSig = null;
function viewMission(id) { viewedMission = id || null; }
function paintHead() {}
function paintOverview() {}
`

// entryDriverJS: a step is a hash to go to (the listeners get the old URL) or
// "landing:<story|matrix>" (GET /api/story answers); a snapshot after load and each step.
const entryDriverJS = `
function snap(op) {
  var on = function (pre, f) { return tabIds.filter(function (t) { return f(els[pre + t]); }).join(','); };
  var lit = on('tab-', function (e) { return e.attrs['aria-selected'] === 'true'; });
  var shown = on('pane-', function (e) { return !!e.cls.active; });
  var crumb = /<a href="#(matrix|story)">/.exec(cardHeadHTML({ id: 'x', card: { title: 'T' }, lane: 'ranked' }));
  return { op: op, hash: location.hash, lit: lit, shown: shown,
    active: on('tab-', function (e) { return !!e.cls.active; }), tabstop: on('tab-', function (e) { return e.tabIndex === 0; }),
    controls: (els['tab-' + lit] || { attrs: {} }).attrs['aria-controls'] || '',
    labelledby: (els['pane-' + shown] || { attrs: {} }).attrs['aria-labelledby'] || '', crumb: crumb ? crumb[1] : '' };
}
var out = { snaps: [], err: '' };
(async function () {
  try {
    out.snaps.push(snap('load'));
    for (var i = 0; i < steps.length; i++) {
      var s = steps[i];
      if (s.indexOf('landing:') === 0) {
        answerStory({ id: 'st', title: 'S', summary: '', landing: s.slice(8) });
        await null; await null; await null;
      } else {
        var old = 'https://portal.test/portal' + location.hash;
        location.hash = s;
        hashListeners.forEach(function (fn) { fn({ oldURL: old }); });
      }
      out.snaps.push(snap(s));
    }
  } catch (e) { out.err = String(e && e.stack || e); }
})();
`

type entrySnap struct {
	Op, Hash, Lit, Shown, Active, Tabstop, Controls, Labelledby, Crumb string
}

func TestPortalEntryTab_TheDetailScreenLightsTheTabItWasOpenedFrom(t *testing.T) {
	story := entryStoryJS(t)
	router, tabs := entryRouterJS(t)
	cases := []struct {
		name, start string
		steps, want []string // want: the lit tab after load and after each step
	}{
		{"from the table: lit through the pager and #terminal, and back on the table",
			"#matrix", []string{"landing:story", "#s/02", "#s/03", "#terminal", "#matrix"},
			[]string{"matrix", "matrix", "matrix", "matrix", "matrix", "matrix"}},
		{"from the Story screen (and the old #journey)",
			"#journey", []string{"landing:story", "#s/02", "#story", "#s/03"},
			[]string{"story", "story", "story", "story", "story"}},
		{"from the table, then the Story screen: the new entry wins",
			"#matrix", []string{"#s/02", "#story", "#s/03"},
			[]string{"matrix", "matrix", "story", "story"}},
		{"back from another tab keeps the entry",
			"#matrix", []string{"#s/02", "#me", "#s/02"},
			[]string{"matrix", "matrix", "me", "matrix"}},
		{"a reload while a Story is played: the landing, Story",
			"#s/02", []string{"landing:story"},
			[]string{"story", "story"}},
		{"a reload with no Story: the landing, the table",
			"#s/02", []string{"landing:matrix", "#s/03"},
			[]string{"story", "matrix", "matrix"}},
		{"no hash with no Story: the table is the landing and the entry",
			"", []string{"landing:matrix", "#s/02"},
			[]string{"story", "matrix", "matrix"}},
		{"GET /api/story never answers: a known entry still lights its tab",
			"#matrix", []string{"#s/02"},
			[]string{"matrix", "matrix"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got struct {
				Snaps []entrySnap
				Err   string
			}
			runJS(t, entryFakesJS+story+router, entryDriverJS,
				map[string]any{"tabIds": tabs, "startHash": tc.start, "steps": tc.steps}, &got)
			if got.Err != "" || len(got.Snaps) != len(tc.want) {
				t.Fatalf("driver error %q, %d snapshots (want %d): %+v", got.Err, len(got.Snaps), len(tc.want), got.Snaps)
			}
			for i, s := range got.Snaps {
				work := s.Hash == "#terminal" || strings.HasPrefix(s.Hash, "#s/")
				wantShown := s.Lit // the Story pane on a detail screen, else the lit tab's own
				if work {
					wantShown = "story"
				}
				switch {
				case s.Lit != tc.want[i]:
					t.Errorf("after %q: aria-selected=true on %q, want %q", s.Op, s.Lit, tc.want[i])
				case s.Active != s.Lit || s.Tabstop != s.Lit:
					t.Errorf("after %q: lit %q, .active %q, tabIndex 0 on %q: not one tab", s.Op, s.Lit, s.Active, s.Tabstop)
				case s.Shown != wantShown:
					t.Errorf("after %q: pane on screen %q, want %q", s.Op, s.Shown, wantShown)
				case s.Controls != "pane-"+s.Shown || s.Labelledby != "tab-"+s.Lit:
					t.Errorf("after %q: the lit tab controls %q, the shown pane is labelled by %q (want pane-%s / tab-%s)",
						s.Op, s.Controls, s.Labelledby, s.Shown, s.Lit)
				case work && s.Crumb != s.Lit:
					t.Errorf("after %q: the breadcrumb leads to #%s but the lit tab is %q", s.Op, s.Crumb, s.Lit)
				}
			}
		})
	}
}

// The how-to-play line: one fixed sentence after the Story's title and summary, absent on a
// server with no Story (that screen points at the table). Escaping of the hero's catalog
// strings is scripts/check-portal-payload.js's (portal_payload_test.go).
func TestPortalEntryTab_StoryScreenHasTheHowToPlayLine(t *testing.T) {
	parts := portalPartials(t)
	rules := extractJSConst(t, partialBody(parts, "core-util.tmpl"), "esc") + "\nvar storyView = null;\n" +
		extractJSFunc(t, partialBody(parts, "pane-story.tmpl"), "heroHTML")
	var got struct{ Story, None string }
	runJS(t, rules, `var out = {};
storyView = { id: 'st', title: 'S', summary: 'Sum', landing: 'story' }; out.story = heroHTML();
storyView = { id: '', title: '', summary: '', landing: 'matrix' }; out.none = heroHTML();`, nil, &got)
	line := regexp.MustCompile(`class="story-summary">Sum</p>\s*<p class="story-howto" id="pj-howto"><span class="story-howto-label">遊び方</span> [^<]+</p>$`)
	if !line.MatchString(got.Story) {
		t.Errorf("the Story screen's hero does not end with the how-to-play line after the summary:\n%s", got.Story)
	}
	if strings.Contains(got.None, "pj-howto") {
		t.Errorf("a server with no Story shows the how-to-play line:\n%s", got.None)
	}
}
