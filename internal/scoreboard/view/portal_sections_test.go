package view

import (
	"regexp"
	"strings"
	"testing"
)

// Product brief 2026-12-14 Phase 1 (CEO decision 2026-12-14): the mission detail screen is
// five sections in ONE order for every type (brief §4.2 M1, M5, M6). renderDetail is RUN in
// goja on the fixture of portal_notes_test.go. Not proven here: the layout and that ① is in
// the first viewport (M3) — the e2e harness's (ADR-0031).

var sectionOrder = []struct{ key, title string }{
	{"goal", "やること"}, {"act", "提出と状態"}, {"story", "話"}, {"rule", "検知ルール"}, {"hints", "ヒント"},
}

var sectionRe = regexp.MustCompile(`<section class="pj-sec" data-sec="([a-z]+)"[^>]*>\s*<h2 class="pj-sec-title" id="pj-sec-([a-z]+)"><span class="pj-sec-num" aria-hidden="true">(\d)</span>([^<]*)</h2>`)

const sectionsDriver = `
var cases = {
  trigger: base({}),
  evade: base({ type: 'evade', expectedRules: [] }),
  evadeExfil: base({ type: 'evade', expectedRules: [], requireExfil: true, exfilReceived: true }),
  investigate: base({ type: 'investigate', expectedRules: [], questions: [q(5), q(5, true)] }),
  detect: base({ type: 'detect', expectedRules: [] }),
  noJourney: base({ hasJourney: false, steps: [], hints: hints(0) }),
  noHints: base({ hints: hints(0) }),
};
var out = { html: {} };
for (var k in cases) { out.html[k] = renderDetail(cases[k], row); }
out.payload = renderDetail(base({ tagline: X, briefing: X, leadIn: X }), { card: { summary: X } });
`

// M1 + M5 + M6: the sections are in the fixed order with their number and heading word, the ones
// a type has nothing for are absent, the card's summary opens やること, and the detail repeats no
// title, type badge or dead link. Every string these sections add goes through esc().
func TestPortalSections_FixedOrderForEveryType(t *testing.T) {
	var got struct {
		HTML    map[string]string `json:"html"`
		Payload string            `json:"payload"`
	}
	runJS(t, answerRules(t, answerStory(t)), detailFixtureJS+sectionsDriver, nil, &got)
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
	if strings.Contains(got.Payload, "<img") || !strings.Contains(got.Payload, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("a payload reached the detail unescaped:\n%s", got.Payload)
	}
}
