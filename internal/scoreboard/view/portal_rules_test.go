package view

import (
	"strings"
	"testing"
)

// Product brief 2026-12-14 Phase 1, ④ 検知ルール: the rules first, grouped by their role for the
// mission, under the role as a heading; a rule to fire is open (with none, the first rule shown
// is open: brief §3.4); the macros and the lists are each ONE closed outer fold of closed items;
// what the participant opened or closed survives a repaint of the same mission; a hint's jump
// opens the box it points at and every box around it. RUN in goja (renderDetail on the fixture
// of portal_notes_test.go, and the fold helpers on a fake DOM); in a browser by e2e E7.

const rulesDriver = `
var cases = {
  trigger: base({}),
  evade: base({ type: 'evade', expectedRules: [] }),
  evadeProof: base({ type: 'evade', expectedRules: [], requireExpectedRuleFire: true }),
};
var out = { html: {}, catalog: {} };
for (var k in cases) { out.html[k] = renderDetail(cases[k], row); }
var cat = JSON.parse(catalogDets);
for (var id in cat) { out.catalog[id] = cat[id].rules.map(function (n) { return ruleRole(cat[id].det, n); }); }
out.payload = renderDetail(base({ falcoRule: { lists: [{ name: X, items: [X] }], macros: [{ name: X, condition: X }],
  rules: [{ name: X, desc: X, condition: X, output: X, priority: X, tags: [X] }] } }), row);
`

func TestPortalRules_RolesFoldingAndEscaping(t *testing.T) {
	dets, cat, _ := catalogDets(t)
	var got struct {
		HTML    map[string]string   `json:"html"`
		Catalog map[string][]string `json:"catalog"`
		Payload string              `json:"payload"`
	}
	runJS(t, answerRules(t, answerStory(t)), detailFixtureJS+rulesDriver, map[string]any{"catalogDets": dets}, &got)
	open := func(h, id string) bool { return strings.Contains(h, `id="`+id+`" open>`) }
	tr := got.HTML["trigger"]
	if !open(tr, "fr-rule-r1") || open(tr, "fr-rule-r0") || open(tr, "fr-rule-r2") || open(tr, "fr-macro-m1") || open(tr, "fr-list-l1") ||
		open(tr, "fr-macros") || open(tr, "fr-lists") {
		t.Errorf("trigger: only the rule to fire is open:\n%s", tr)
	}
	if strings.Index(tr, "鳴らすルール") > strings.Index(tr, "参考のルール") || strings.Index(tr, `id="fr-rule-r1"`) > strings.Index(tr, `id="fr-rule-r0"`) {
		t.Error("trigger: the group of the rule to fire comes first")
	}
	for _, w := range []string{`<details class="fr-group fr-fold" id="fr-macros">`, `>Macros (1)</summary>`, `<details class="fr-group fr-fold" id="fr-lists">`, `>Lists (1)</summary>`} {
		if !strings.Contains(tr, w) {
			t.Errorf("trigger: the macros and the lists must each be one closed outer fold with a count: %q missing", w)
		}
	}
	if m, f := strings.Index(tr, `id="fr-macro-m1"`), strings.Index(tr, `id="fr-macros"`); f < 0 || m < f || m > strings.Index(tr, `id="fr-lists"`) {
		t.Error("trigger: the macro must sit inside the outer Macros fold")
	}
	ev := got.HTML["evade"]
	if !open(ev, "fr-rule-r0") || open(ev, "fr-rule-r1") || open(ev, "fr-rule-r2") || !strings.Contains(ev, "鳴らしてはいけないルール") {
		t.Errorf("evade (no rule to fire): the first rule open as before (brief §3.4), the rest closed, under 鳴らしてはいけないルール:\n%s", ev)
	}
	if p := got.HTML["evadeProof"]; !strings.Contains(p, `data-role="any"`) || strings.Contains(p, `data-role="forbid"`) || !open(p, "fr-rule-r0") {
		t.Error("an evade with a proof rule cannot tell its rules apart from the API: one neutral group, its first rule open")
	}
	if strings.Contains(got.Payload, "<img") || !strings.Contains(got.Payload, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("a payload reached the rule excerpt unescaped:\n%s", got.Payload)
	}
	// The role of the rules the catalog names (trigger: expectedRules; evade: forbiddenRules).
	// An evade's role does not look at the name (the API names no evade rule: Phase 2).
	for id, ch := range cat {
		role := map[string]string{"trigger": "fire", "evade": "forbid"}[ch.Type]
		if ch.Type == "evade" && ch.RequireExpectedRuleFire {
			role = "any"
		}
		for i, r := range got.Catalog[id] {
			if r != role {
				t.Errorf("%s: rule %d has role %q, want %q", id, i, r, role)
			}
		}
	}
	// render() reads the open state before the paint and puts it back after it.
	render := funcBody(t, answerStory(t), "render")
	k, p, r := strings.Index(render, "openDetails(detailEl)"), strings.Index(render, "detailEl.innerHTML = detailHTML"), strings.Index(render, "restoreDetails(detailEl")
	if k < 0 || p < 0 || r < 0 || !(k < p && p < r) {
		t.Errorf("render(): want openDetails < the paint < restoreDetails, got %d %d %d", k, p, r)
	}
}

// foldDriver: openDetails / restoreDetails and revealRule RUN against a fake DOM of <details>
// nodes (closest / parentElement walk the fake tree; querySelectorAll returns the box's list).
const foldDriver = `
function node(id, open, parent) {
  return { id: id, open: open, tagName: 'DETAILS', parentElement: parent || null, scrolled: 0,
    closest: function (sel) { for (var n = this; n; n = n.parentElement) { if (n.tagName === 'DETAILS') return n; } return null; },
    scrollIntoView: function () { this.scrolled++; } };
}
function boxOf(list) { return { querySelectorAll: function () { return list; } }; }
var out = {};
// A repaint of the same mission: the participant opened a (default closed) and closed b
// (default open); c is new; 'toString' is new too, and is not an own key of the saved map
// (only inherited from Object.prototype: without the own-key check it would be "restored").
var before = [node('a', true), node('b', false)];
var saved = openDetails(boxOf(before));
var after = [node('a', false), node('b', true), node('c', true), node('toString', false)];
restoreDetails(boxOf(after), saved);
out.restored = after.map(function (n) { return n.id + '=' + n.open; });
// The jump: a macro inside the closed outer fold, a rule with no fold, a missing id.
var section = { id: 'falco-rule-section', tagName: 'DIV', parentElement: null, scrolled: 0,
  closest: function () { return null; }, scrollIntoView: function () { this.scrolled++; } };
var fold = node('fr-macros', false, section), macro = node('fr-macro-x', false, fold), rule = node('fr-rule-r', false, section);
var byId = { 'falco-rule-section': section, 'fr-macros': fold, 'fr-macro-x': macro, 'fr-rule-r': rule };
var document = { getElementById: function (id) { return byId[id] || null; } };
revealRule('fr-macro-x');
out.macroJump = { fold: fold.open, macro: macro.open, scrolled: macro.scrolled, rule: rule.open };
revealRule('fr-rule-r');
out.ruleJump = { rule: rule.open, scrolled: rule.scrolled };
revealRule('fr-rule-missing');
out.missingJump = { section: section.scrolled };
`

func TestPortalRules_FoldStateAndJumpBehaviour(t *testing.T) {
	story := answerStory(t)
	var rules strings.Builder
	for _, f := range []string{"openDetails", "restoreDetails", "revealRule"} {
		rules.WriteString(extractJSFunc(t, story, f) + "\n")
	}
	var got struct {
		Restored  []string `json:"restored"`
		MacroJump struct {
			Fold, Macro, Rule bool
			Scrolled          int
		} `json:"macroJump"`
		RuleJump struct {
			Rule     bool
			Scrolled int
		} `json:"ruleJump"`
		MissingJump struct {
			Section int
		} `json:"missingJump"`
	}
	runJS(t, rules.String(), foldDriver, nil, &got)
	if w := "a=true,b=false,c=true,toString=false"; strings.Join(got.Restored, ",") != w {
		t.Errorf("a repaint of the same mission must keep what the participant opened and closed, leave a new box as drawn, "+
			"and read only own keys: got %v, want %s", got.Restored, w)
	}
	if !got.MacroJump.Fold || !got.MacroJump.Macro || got.MacroJump.Scrolled != 1 || got.MacroJump.Rule {
		t.Errorf("a jump to a macro inside the closed Macros fold must open the fold and the macro (only) and scroll to it: %+v", got.MacroJump)
	}
	if !got.RuleJump.Rule || got.RuleJump.Scrolled != 1 {
		t.Errorf("a jump to a closed rule must open it and scroll to it: %+v", got.RuleJump)
	}
	if got.MissingJump.Section != 1 {
		t.Errorf("a jump to a rule not on the page scrolls to the rule section: %+v", got.MissingJump)
	}
}
