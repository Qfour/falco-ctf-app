package view

import (
	"strconv"
	"strings"
	"testing"
)

// Product brief 2026-12-14 Phase 1 §4.2 M4 (in part): ① やること's clear conditions are made from
// the challenge's definition as the API sends it, never from a list written in the page.
// goalConds is RUN in goja on the fixture of portal_notes_test.go and on every challenge of
// the repository's catalog (catalogDets).

const goalDriver = `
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
};
var out = { conds: {}, catalog: {} };
for (var k in cases) { out.conds[k] = goalConds(cases[k]); }
var cat = JSON.parse(catalogDets);
for (var id in cat) { out.catalog[id] = goalConds(cat[id].det); }
out.payload = renderDetail(base({ expectedRules: [X], detectedRules: [X] }), row) + renderDetail(base({ type: 'evade', dirty: true, dirtyRules: [X] }), row);
`

type goalCond struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
	Text  string `json:"text"`
	Note  string `json:"note"`
}

func kindsOf(cs []goalCond) string {
	k := make([]string, len(cs))
	for i, c := range cs {
		k[i] = c.Kind + ":" + c.State
	}
	return strings.Join(k, ",")
}

func TestPortalGoal_ClearConditionsFollowTheCatalog(t *testing.T) {
	dets, cat, _ := catalogDets(t)
	var got struct {
		Conds   map[string][]goalCond `json:"conds"`
		Catalog map[string][]goalCond `json:"catalog"`
		Payload string                `json:"payload"`
	}
	runJS(t, answerRules(t, answerStory(t)), detailFixtureJS+goalDriver, map[string]any{"catalogDets": dets}, &got)
	want := map[string]string{
		"trigger": "fire:wait", "triggerSeen": "fire:done", "triggerSolved": "fire:done",
		"evade": "submit:wait,forbid:wait", "evadeLocked": "submit:wait,forbid:na", "evadeDirty": "submit:wait,forbid:bad",
		"evadeExfil": "exfil:done,forbid:wait", "evadeProof": "submit:wait,forbid:wait,proof:done",
		"investigate": "answer:wait", "investigateMixed": "answer:wait", "detect": "other:wait",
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
	if strings.Contains(got.Payload, "<img") || !strings.Contains(got.Payload, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("a rule name reached やること unescaped:\n%s", got.Payload)
	}

	seen := map[string]int{}
	for id, ch := range cat {
		g, ok := got.Catalog[id]
		if !ok || len(g) == 0 {
			t.Errorf("%s: not run", id)
			continue
		}
		seen[ch.Type]++
		var w string
		switch ch.Type {
		case "trigger":
			w = "fire:wait"
			for _, r := range ch.ExpectedRules {
				if !strings.Contains(g[0].Text, "「"+r+"」") {
					t.Errorf("%s: the condition %q does not name expected rule %q", id, g[0].Text, r)
				}
			}
		case "evade":
			w = map[bool]string{true: "exfil:wait", false: "submit:wait"}[ch.RequireExfil] + ",forbid:wait"
			if ch.RequireExpectedRuleFire {
				w += ",proof:wait"
			}
		case "investigate":
			w = "answer:wait"
			if n := len(ch.Investigate.Questions); !strings.Contains(g[0].Text, "設問 "+strconv.Itoa(n)+" 問") {
				t.Errorf("%s: the condition %q does not count its %d questions", id, g[0].Text, n)
			}
		default:
			w = "other:wait"
		}
		if k := kindsOf(g); k != w {
			t.Errorf("%s (%s): conditions %s, want %s", id, ch.Type, k, w)
		}
	}
	for _, ty := range []string{"trigger", "evade", "investigate"} {
		if seen[ty] == 0 {
			t.Errorf("the catalog has no %s challenge, so this test no longer covers that type", ty)
		}
	}
}
