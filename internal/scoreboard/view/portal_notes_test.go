package view

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// Product brief 2026-12-14 Phase 1 (CEO decision 2026-12-14): the steps lose their self-check
// box, but none of their text is dropped: EVERY step is drawn as a read-only note (brief §4.2
// M2). renderDetail is cut out of the SOURCE partial and RUN in goja (answerRules,
// portal_answer_test.go). The fixture and the catalog helper here are shared by the other
// portal detail tests (portal_sections_test.go, portal_goal_test.go, portal_rules_test.go).
// Not proven here: the layout and the real page's requests — the e2e harness's (ADR-0031).

// detailFixtureJS: the globals the detail painter reads, and base(over), a mission detail of
// the MissionDetail shape (docs/openapi-scoreboard.yaml) with three steps and three rules.
const detailFixtureJS = `
var user = 'u1', busy = false;
var document = { activeElement: null, getElementById: function () { return null; } };
function hints(n) { return { total: n, opened: [], lockedCount: n, nextIndex: n ? 1 : 0, penalty: 5 }; }
function base(over) {
  var d = { id: 'c1', status: 'current', type: 'trigger', hasJourney: true, tagline: 'TL', briefing: 'BR', leadIn: 'LI',
    expectedRules: ['R1'], detectedRules: [], dirty: false, dirtyRules: [], requireExfil: false, exfilReceived: false,
    requireExpectedRuleFire: false, expectedRuleFired: false, questions: [],
    steps: [{ idx: 0, label: 'S-look', detail: 'D-look', checked: true }, { idx: 1, label: 'S-way', detail: '', checked: false },
      { idx: 2, label: 'S-clear', detail: 'D-clear', checked: true }],
    hasFalcoRule: true,
    falcoRule: { lists: [{ name: 'L1', items: ['a'] }], macros: [{ name: 'M1', condition: 'c' }],
      rules: [{ name: 'R0', condition: 'x' }, { name: 'R1', condition: 'y' }, { name: 'R2', condition: 'z' }] },
    hints: hints(3) };
  for (var k in over) d[k] = over[k];
  return d;
}
function q(a, c) { return { id: 'q' + a, prompt: 'P', format: 'path', attempts: a, remaining: a, correct: !!c }; }
var row = { card: { summary: 'SUMMARY' } };
var X = '<img src=x onerror=alert(1)>';
`

// stepsURLRe is a string literal of any quote kind (' " `) that holds "/steps/": a URL of the
// steps route built anywhere in the source. A comment that names the route is not a literal.
var stepsURLRe = regexp.MustCompile("['\"`][^'\"`\n]*/steps/")

// catalogDets: one MissionDetail per challenge of the repository's catalog, with the values the
// API sends (api.go missionDetail: expectedRules for a trigger only, requireExfil /
// requireExpectedRuleFire for an evade only, questions for an investigate, the journey's
// steps), and the rules whose role is known from the catalog (trigger: expectedRules, a plain
// evade: forbiddenRules). As JSON (a goja global), with the catalog and the journeys.
func catalogDets(t *testing.T) (string, catalog.Catalog, catalog.Journeys) {
	t.Helper()
	cat, err := catalog.Load("../../../challenges")
	if err != nil {
		t.Fatal(err)
	}
	js, err := catalog.LoadJourneys("../../../challenges", cat)
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		Det   map[string]any `json:"det"`
		Rules []string       `json:"rules"`
	}
	all := map[string]entry{}
	for id, ch := range cat {
		evade := ch.Type == "evade"
		j, has := js[id]
		steps := []map[string]any{}
		for i, s := range j.Steps {
			steps = append(steps, map[string]any{"idx": i, "label": s.Label, "detail": s.Detail, "checked": false})
		}
		det := map[string]any{"id": id, "status": "current", "type": ch.Type, "hasJourney": has, "steps": steps,
			"expectedRules": []string{}, "requireExfil": evade && ch.RequireExfil,
			"requireExpectedRuleFire": evade && ch.RequireExpectedRuleFire, "questions": []any{}}
		rules := []string{}
		switch ch.Type {
		case "trigger":
			det["expectedRules"], rules = ch.ExpectedRules, ch.ExpectedRules
		case "evade":
			rules = ch.ForbiddenRules
		case "investigate":
			qs := []any{}
			if ch.Investigate != nil {
				for _, q := range ch.Investigate.Questions {
					qs = append(qs, map[string]any{"id": q.ID, "attempts": q.Attempts, "correct": false})
				}
			}
			det["questions"] = qs
		}
		all[id] = entry{det, rules}
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), cat, js
}

const notesDriver = `
var out = { html: renderDetail(base({}), row), payload: renderDetail(base({ steps: [{ idx: 0, label: X, detail: X }] }), row), catalog: {} };
var cat = JSON.parse(catalogDets);
for (var id in cat) { out.catalog[id] = (renderDetail(cat[id].det, row).match(/class="step-label"/g) || []).length; }
`

// M2: no self-check box, the page builds no request to the steps route, and every step (the
// last one too) is a read-only note.
func TestPortalNotes_EveryStepIsAReadOnlyNoteWithoutACheckbox(t *testing.T) {
	dets, _, _ := catalogDets(t)
	var got struct {
		HTML    string `json:"html"`
		Payload string `json:"payload"`
	}
	runJS(t, answerRules(t, answerStory(t)), detailFixtureJS+notesDriver, map[string]any{"catalogDets": dets}, &got)
	for _, bad := range []string{`role="checkbox"`, `class="box"`, "data-step"} {
		if strings.Contains(got.HTML, bad) {
			t.Errorf("the detail draws %q", bad)
		}
	}
	last := -1
	for _, w := range []string{"S-look", "D-look", "S-way", "S-clear", "D-clear"} {
		at := strings.Index(got.HTML, w)
		if at < 0 || at < last {
			t.Errorf("step text %q is missing or out of order:\n%s", w, got.HTML)
		}
		last = at
	}
	if n := strings.Count(got.HTML, `class="step-label"`); n != 3 {
		t.Errorf("%d step notes, want all 3", n)
	}
	if strings.Contains(got.Payload, "<img") || !strings.Contains(got.Payload, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("a step's text reached the detail unescaped:\n%s", got.Payload)
	}
	src := answerStory(t)
	if stepsURLRe.MatchString(src) || strings.Contains(src, ".steps .box") {
		t.Error("pane-story.tmpl still builds a /steps/ request or wires a step box")
	}
}

// Every challenge of the repository: the number of notes on screen is the number of steps of
// its journey (the catalog is the truth; nothing is left out, not even the last step).
func TestPortalNotes_EveryJourneysStepsAreAllShown(t *testing.T) {
	dets, cat, js := catalogDets(t)
	var got struct {
		Catalog map[string]int `json:"catalog"`
	}
	runJS(t, answerRules(t, answerStory(t)), detailFixtureJS+notesDriver, map[string]any{"catalogDets": dets}, &got)
	withSteps := 0
	for id := range cat {
		want := len(js[id].Steps)
		if want > 0 {
			withSteps++
		}
		if got.Catalog[id] != want {
			t.Errorf("%s: %d step notes on screen, its journey has %d steps", id, got.Catalog[id], want)
		}
	}
	if withSteps == 0 {
		t.Error("no journey of the catalog has a step, so this test no longer checks anything")
	}
}
