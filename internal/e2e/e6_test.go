//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// E6 (product brief 2026-12-14 Phase 1, §4.2 M1 / M2 / M4; CEO decision 2026-12-14): every
// mission of the ranked order, opened on its detail screen in a real browser, shows
//
//  1. its sections in the one fixed order (やること, 提出と状態, 話, 検知ルール, ヒント; a section
//     a type has nothing for is absent, the order never changes), with やること first;
//  2. no step self-check box (no role="checkbox", data-step or .box element in the detail),
//     and every step of its journey as a read-only note (none left out);
//  3. やること's condition rows of the kinds the catalog's definition gives (the catalog is
//     the truth, never a list copied here).
//
// Nothing in the case writes. The case only navigates (it clicks nothing), so "no request to
// the steps route" below is a by-product, not a test of a click; the boxes themselves are what
// point 2 checks. The Free play lane is not opened here: the unit test that runs the whole
// catalog (portal_sections_test.go) covers its missions.
func TestE2E_E6_EveryMissionScreenHasTheFiveSectionsInOrderAndNoCheckbox(t *testing.T) {
	e := NewEnv(t, harness.SeedFresh)
	b := e.B
	order := []string{"goal", "act", "story", "rule", "hints"}
	pos := map[string]int{}
	for i, k := range order {
		pos[k] = i
	}
	b.Open("/portal#story")
	b.Wait("the Story screen", storyScreen)
	for _, id := range e.Plan.Order {
		ch := e.Plan.Catalog[id]
		Eval[bool](b, `(function () { location.hash = '#s/' + encodeURIComponent(`+jsString(id)+`); return true; })()`)
		b.Wait("the detail screen of "+id, missionIs(id)+` && `+detailScreen+` && !!document.querySelector('#pane-journey-detail .pj-sec')`)
		got := Eval[[]string](b, `Array.from(document.querySelectorAll('#pane-journey-detail .pj-sec')).map(function (s) { return s.dataset.sec; })`)
		last := -1
		for _, k := range got {
			at, ok := pos[k]
			if !ok || at <= last {
				t.Errorf("%s: sections %v are not in the fixed order %v", id, got, order)
				break
			}
			last = at
		}
		if len(got) == 0 || got[0] != "goal" {
			t.Errorf("%s: the first section is not やること: %v", id, got)
		}
		if n := Eval[int](b, `document.querySelectorAll('#pane-journey-detail [role="checkbox"], #pane-journey-detail [data-step], #pane-journey-detail .box').length`); n != 0 {
			t.Errorf("%s: %d step check boxes (role=checkbox / data-step / .box) in the detail", id, n)
		}
		if n := Eval[int](b, `document.querySelectorAll('#pane-journey-detail .pj-notes .step-label').length`); n != len(e.Plan.Journeys[id].Steps) {
			t.Errorf("%s: %d step notes on screen, its journey has %d steps", id, n, len(e.Plan.Journeys[id].Steps))
		}
		kinds := Eval[[]string](b, `Array.from(document.querySelectorAll('#pane-journey-detail .pj-cond')).map(function (li) { return li.dataset.cond; })`)
		var want string
		switch ch.Type {
		case "trigger":
			want = "fire"
		case "evade":
			want = map[bool]string{true: "exfil", false: "submit"}[ch.RequireExfil] + ",forbid"
			if ch.RequireExpectedRuleFire {
				want += ",proof"
			}
		case "investigate":
			want = "answer"
		default:
			want = "other"
		}
		if strings.Join(kinds, ",") != want {
			t.Errorf("%s (%s): やること's conditions are %v, want %s (from the catalog)", id, ch.Type, kinds, want)
		}
	}
	for _, en := range e.Proxy.Entries() {
		if strings.Contains(en.Path, "/steps/") {
			t.Errorf("the page requested the steps route: %s %s", en.Method, en.Path)
		}
	}
	b.AssertClean(0, nil)
}
