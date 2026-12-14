package view

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// Product brief 2026-12-14 Phase 1 (CEO decision 2026-12-14): the mission detail screen is
// five sections in ONE order for every type, with no step self-check box, and its clear
// conditions are made from the catalog's values (brief §4.2 M1, M2, M4, M6). renderDetail and
// its helpers are cut out of the SOURCE partial and RUN in goja (answerRules,
// portal_answer_test.go). Not proven here: the layout, that ① is in the first viewport (M3) and
// the real page's requests — the e2e harness's (ADR-0031).

var sectionOrder = []struct{ key, title string }{
	{"goal", "やること"}, {"act", "提出と状態"}, {"story", "話"}, {"rule", "検知ルール"}, {"hints", "ヒント"},
}

var sectionRe = regexp.MustCompile(`<section class="pj-sec" data-sec="([a-z]+)"[^>]*>\s*<h2 class="pj-sec-title" id="pj-sec-([a-z]+)"><span class="pj-sec-num" aria-hidden="true">(\d)</span>([^<]*)</h2>`)

const sectionsDriver = `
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
var cases = {
  trigger: base({}),
  triggerSeen: base({ detectedRules: ['R1'] }),
  triggerSolved: base({ status: 'solved' }),
  evade: base({ type: 'evade', expectedRules: [] }),
  evadeLocked: base({ type: 'evade', expectedRules: [], status: 'locked' }),
  evadeDirty: base({ type: 'evade', expectedRules: [], dirty: true, dirtyRules: ['F1'] }),
  evadeExfil: base({ type: 'evade', expectedRules: [], requireExfil: true, exfilReceived: true }),
  evadeProof: base({ type: 'evade', expectedRules: [], requireExpectedRuleFire: true, expectedRuleFired: true }),
  investigate: base({ type: 'investigate', expectedRules: [], questions: [q(5), q(5, true)] }),
  investigateMixed: base({ type: 'investigate', expectedRules: [], questions: [q(5), q(3)] }),
  detect: base({ type: 'detect', expectedRules: [] }),
  noJourney: base({ hasJourney: false, steps: [], hints: hints(0) }),
  noHints: base({ hints: hints(0) }),
};
var out = { html: {}, conds: {}, catalog: {} };
for (var k in cases) { out.html[k] = renderDetail(cases[k], row); out.conds[k] = goalConds(cases[k]); }
var cat = JSON.parse(catalogDets);
for (var id in cat) {
  out.catalog[id] = { conds: goalConds(cat[id].det), roles: cat[id].rules.map(function (n) { return ruleRole(cat[id].det, n); }) };
}
var X = '<img src=x onerror=alert(1)>';
out.payload = renderDetail(base({ tagline: X, briefing: X, leadIn: X, expectedRules: [X], detectedRules: [X],
  steps: [{ idx: 0, label: X, detail: X }, { idx: 1, label: X, detail: X }],
  falcoRule: { lists: [{ name: X, items: [X] }], macros: [{ name: X, condition: X }],
    rules: [{ name: X, desc: X, condition: X, output: X, priority: X, tags: [X] }] } }), { card: { summary: X } })
  + renderDetail(base({ type: 'evade', dirty: true, dirtyRules: [X] }), row);
`

type goalCond struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
	Text  string `json:"text"`
	Note  string `json:"note"`
}

type sectionsOut struct {
	HTML    map[string]string     `json:"html"`
	Conds   map[string][]goalCond `json:"conds"`
	Catalog map[string]struct {
		Conds []goalCond `json:"conds"`
		Roles []string   `json:"roles"`
	} `json:"catalog"`
	Payload string `json:"payload"`
}

// catalogDets: one MissionDetail per challenge of the repo's catalog, with the values the API
// sends (api.go missionDetail: expectedRules for a trigger only, requireExfil /
// requireExpectedRuleFire for an evade only, questions for an investigate), and the rules whose
// role is known from the catalog (trigger: expectedRules, a plain evade: forbiddenRules).
func catalogDets(t *testing.T) (string, catalog.Catalog) {
	t.Helper()
	cat, err := catalog.Load("../../../challenges")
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
		det := map[string]any{"id": id, "status": "current", "type": ch.Type, "expectedRules": []string{},
			"requireExfil": evade && ch.RequireExfil, "requireExpectedRuleFire": evade && ch.RequireExpectedRuleFire, "questions": []any{}}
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
	return string(b), cat
}

func runSections(t *testing.T) (sectionsOut, catalog.Catalog) {
	t.Helper()
	dets, cat := catalogDets(t)
	var got sectionsOut
	runJS(t, answerRules(t, answerStory(t)), sectionsDriver, map[string]any{"catalogDets": dets}, &got)
	return got, cat
}

func kindsOf(cs []goalCond) string {
	k := make([]string, len(cs))
	for i, c := range cs {
		k[i] = c.Kind + ":" + c.State
	}
	return strings.Join(k, ",")
}

// M1 + M5 + M6: the sections are in the fixed order with their number and heading word, the ones
// a type has nothing for are absent, and the detail repeats no title, type badge or dead link.
func TestPortalSections_FixedOrderForEveryType(t *testing.T) {
	got, _ := runSections(t)
	want := map[string]string{
		"trigger": "goal,act,story,rule,hints", "evade": "goal,act,story,rule,hints", "evadeExfil": "goal,act,story,rule,hints",
		"investigate": "goal,act,story,rule,hints", "detect": "goal,story,rule,hints",
		"noJourney": "goal,act,story,rule", "noHints": "goal,act,story,rule",
	}
	for name, w := range want {
		h := got.HTML[name]
		ms := sectionRe.FindAllStringSubmatch(h, -1)
		if n := strings.Count(h, `<section class="pj-sec"`); n != len(ms) {
			t.Errorf("%s: %d sections, %d with the expected heading markup", name, n, len(ms))
		}
		keys, last := []string{}, -1
		for _, m := range ms {
			at := -1
			for i, s := range sectionOrder {
				if s.key == m[1] {
					at = i
				}
			}
			if at < 0 || m[2] != m[1] || m[3] != string(rune('1'+at)) || m[4] != sectionOrder[at].title {
				t.Errorf("%s: section %q is drawn as number %s, heading %q", name, m[1], m[3], m[4])
				continue
			}
			if at <= last {
				t.Errorf("%s: section %q is out of the fixed order", name, m[1])
			}
			last = at
			keys = append(keys, m[1])
		}
		if strings.Join(keys, ",") != w {
			t.Errorf("%s: sections %v, want %s", name, keys, w)
		}
		for _, bad := range []string{`class="kicker"`, "docs-link", `href="#home"`, "badge-", "<h2>"} {
			if strings.Contains(h, bad) {
				t.Errorf("%s: the detail still draws %q (the title / type is the card head's; the Home link led nowhere)", name, bad)
			}
		}
		next := strings.Index(h, `data-sec="act"`)
		if next < 0 {
			next = strings.Index(h, `data-sec="story"`)
		}
		if g, s := strings.Index(h, `data-sec="goal"`), strings.Index(h, "SUMMARY"); g < 0 || s < g || s > next {
			t.Errorf("%s: the card's summary must open やること", name)
		}
	}
}

// M2: no self-check box, the page never calls the steps route, and the steps but the last (the
// clear condition, which ① now says) are read-only notes at the top of 検知ルール.
func TestPortalSections_StepsAreNotesWithoutACheckbox(t *testing.T) {
	got, _ := runSections(t)
	for name, h := range got.HTML {
		for _, bad := range []string{`role="checkbox"`, `class="box"`, "data-step", "S-clear", "D-clear"} {
			if strings.Contains(h, bad) {
				t.Errorf("%s: the detail draws %q", name, bad)
			}
		}
	}
	h := got.HTML["trigger"]
	rule := strings.Index(h, `data-sec="rule"`)
	if look := strings.Index(h, "S-look"); look < rule || !strings.Contains(h, "D-look") || strings.Index(h, "S-way") < look ||
		look > strings.Index(h, `id="falco-rule-section"`) {
		t.Errorf("the steps but the last must be notes inside 検知ルール, before the rule excerpt:\n%s", h)
	}
	src := answerStory(t)
	if strings.Contains(src, "'/steps/'") || strings.Contains(src, ".steps .box") {
		t.Error("pane-story.tmpl still builds a /steps/ request or wires a step box")
	}
}

// M4 (in part): ① is made from the challenge's definition. Synthetic details pin each state;
// every challenge of the repo's catalog is run through it with the values the API sends.
func TestPortalSections_ClearConditionsFollowTheCatalog(t *testing.T) {
	got, cat := runSections(t)
	want := map[string]string{
		"trigger": "fire:wait", "triggerSeen": "fire:done", "triggerSolved": "fire:done",
		"evade": "submit:wait,forbid:wait", "evadeLocked": "submit:wait,forbid:na", "evadeDirty": "submit:wait,forbid:bad",
		"evadeExfil": "exfil:done,forbid:wait", "evadeProof": "submit:wait,forbid:wait,proof:done",
		"investigate": "answer:wait", "investigateMixed": "answer:wait", "detect": "other:wait", "noJourney": "fire:wait",
	}
	for name, w := range want {
		if k := kindsOf(got.Conds[name]); k != w {
			t.Errorf("%s: conditions %s, want %s", name, k, w)
		}
	}
	if c := got.Conds["trigger"][0]; !strings.Contains(c.Text, "「R1」") {
		t.Errorf("a trigger's condition must name its expected rule: %q", c.Text)
	}
	if c := got.Conds["evadeDirty"][1]; !strings.Contains(c.Note, "F1") {
		t.Errorf("a dirty evade's condition must name the rule that fired: %q", c.Note)
	}
	// ADR-0027 D6: a non-current evade is not evaluated: its forbid row claims nothing.
	if c := got.Conds["evadeLocked"][1]; strings.Contains(c.Note, "ここまで") || !strings.Contains(c.Note, "未評価") {
		t.Errorf("a non-current evade's forbid row must say 未評価 and claim no clean attempt: %q", c.Note)
	}
	if c := got.Conds["investigate"][0]; !strings.Contains(c.Text, "設問 2 問") || !strings.Contains(c.Text, "各 5 回まで") || c.Note != "1 / 2 問 正解" {
		t.Errorf("investigate condition: %+v", c)
	}
	if c := got.Conds["investigateMixed"][0]; !strings.Contains(c.Text, "回数は設問ごと") {
		t.Errorf("questions with different budgets: %q", c.Text)
	}

	seen := map[string]int{}
	for id, ch := range cat {
		g, ok := got.Catalog[id]
		if !ok {
			t.Errorf("%s: not run", id)
			continue
		}
		seen[ch.Type]++
		var w string
		switch ch.Type {
		case "trigger":
			w = "fire:wait"
			for _, r := range ch.ExpectedRules {
				if !strings.Contains(g.Conds[0].Text, "「"+r+"」") {
					t.Errorf("%s: the condition %q does not name expected rule %q", id, g.Conds[0].Text, r)
				}
			}
		case "evade":
			w = map[bool]string{true: "exfil:wait", false: "submit:wait"}[ch.RequireExfil] + ",forbid:wait"
			if ch.RequireExpectedRuleFire {
				w += ",proof:wait"
			}
		case "investigate":
			w = "answer:wait"
			if n := len(ch.Investigate.Questions); !strings.Contains(g.Conds[0].Text, "設問 "+strconv.Itoa(n)+" 問") {
				t.Errorf("%s: the condition %q does not count its %d questions", id, g.Conds[0].Text, n)
			}
		default:
			w = "other:wait"
		}
		if k := kindsOf(g.Conds); k != w {
			t.Errorf("%s (%s): conditions %s, want %s", id, ch.Type, k, w)
		}
		role := map[string]string{"trigger": "fire", "evade": "forbid"}[ch.Type]
		if ch.Type == "evade" && ch.RequireExpectedRuleFire {
			role = "any" // the API names neither list for an evade (Phase 2)
		}
		for i, r := range g.Roles {
			if r != role {
				t.Errorf("%s: rule %d has role %q, want %q", id, i, r, role)
			}
		}
	}
	for _, ty := range []string{"trigger", "evade", "investigate"} {
		if seen[ty] == 0 {
			t.Errorf("the catalog has no %s challenge, so this test no longer covers that type", ty)
		}
	}
}

// ④: rules first, grouped by role; a rule to fire and the first rule shown are open, the rest,
// the macros and the lists closed. Every new string goes through esc().
func TestPortalSections_RuleRolesFoldingAndEscaping(t *testing.T) {
	got, _ := runSections(t)
	open := func(h, id string) bool { return strings.Contains(h, `id="`+id+`" open>`) }
	tr := got.HTML["trigger"]
	if !open(tr, "fr-rule-r1") || open(tr, "fr-rule-r0") || open(tr, "fr-rule-r2") || open(tr, "fr-macro-m1") || open(tr, "fr-list-l1") {
		t.Errorf("trigger: only the rule to fire is open:\n%s", tr)
	}
	if strings.Index(tr, "鳴らすルール") > strings.Index(tr, "参考のルール") || strings.Index(tr, `id="fr-rule-r1"`) > strings.Index(tr, `id="fr-rule-r0"`) {
		t.Error("trigger: the group of the rule to fire comes first")
	}
	ev := got.HTML["evade"]
	if !open(ev, "fr-rule-r0") || open(ev, "fr-rule-r1") || !strings.Contains(ev, "鳴らしてはいけないルール") {
		t.Errorf("evade: the first rule open, the rest closed, under 鳴らしてはいけないルール:\n%s", ev)
	}
	if !strings.Contains(got.HTML["evadeProof"], `data-role="any"`) || strings.Contains(got.HTML["evadeProof"], `data-role="forbid"`) {
		t.Error("an evade with a proof rule cannot tell its rules apart from the API: one neutral group")
	}
	if strings.Contains(got.Payload, "<img") || !strings.Contains(got.Payload, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("a payload reached the detail unescaped:\n%s", got.Payload)
	}
	// The open / closed state survives a repaint of the same mission, and a hint's jump opens
	// the closed rule it points at.
	src := answerStory(t)
	render := funcBody(t, src, "render")
	k, p, r := strings.Index(render, "openDetails(detailEl)"), strings.Index(render, "detailEl.innerHTML = detailHTML"), strings.Index(render, "restoreDetails(detailEl")
	if k < 0 || p < 0 || r < 0 || !(k < p && p < r) {
		t.Errorf("render(): want openDetails < the paint < restoreDetails, got %d %d %d", k, p, r)
	}
	if !strings.Contains(src, "if (target && target.tagName === 'DETAILS') target.open = true;") {
		t.Error("the rule jump must open a closed rule before scrolling to it")
	}
}
