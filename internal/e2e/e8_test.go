//go:build e2e

package e2e

import (
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// E8 (product brief 2026-12-14 Phase 1, §4.2 M7): the detail screen (#s/<id>, a view inside
// the Story pane) lights the tab it was opened from, in a real browser:
//
//  1. a card of the ATT&CK table opens it with the table's tab (data-tab="matrix") lit
//     (aria-selected), the Story pane on screen and its breadcrumb leading back to the table;
//     the next mission (the pager) keeps the table's tab lit;
//  2. a card of the Story screen opens it with the Story tab lit; the Story screen shows its
//     how-to-play line (§3.1);
//  3. a reload of the detail screen (the entry is not known) lights the landing tab: Story,
//     as this server plays a Story.
//
// Nothing in the case writes.
func TestE2E_E8_TheDetailScreenLightsTheTabItWasOpenedFrom(t *testing.T) {
	e := NewEnv(t, harness.SeedFresh)
	b := e.B
	order := e.Plan.Order
	if len(order) < 3 {
		t.Fatalf("E8 needs at least three missions in the ranked order (has %d)", len(order))
	}
	target := order[1]
	lit := func(tab string) string {
		return `Array.from(document.querySelectorAll('#portal-tabs .tab[aria-selected="true"]')).map(function (a) { return a.dataset.tab; }).join(',') === ` + jsString(tab)
	}
	storyOn := `document.getElementById('pane-story').classList.contains('active')`

	// --- 1. from the table ---
	b.Open("/portal#matrix")
	card := `#pane-matrix a.card-tile[href="#s/` + target + `"]`
	b.Wait("the card of "+target+" in the table", `!!document.querySelector(`+jsString(card)+`)`+` && `+lit("matrix"))
	b.Click(card)
	b.Wait("the detail of "+target+" with the table's tab lit", missionIs(target)+` && `+detailScreen+` && `+storyOn+` && `+lit("matrix"))
	if !Eval[bool](b, `!!document.querySelector('#pj-cardhead .pj-crumbs a[href="#matrix"]')`) {
		t.Error("opened from the table, the breadcrumb does not lead back to the table (#matrix)")
	}
	if Eval[string](b, `document.getElementById('tab-matrix').getAttribute('aria-controls')`) != "pane-story" {
		t.Error("the lit table's tab does not control the pane on screen (pane-story)")
	}
	b.Click(`#pj-pager a[rel="next"]`)
	b.Wait("the next mission, the table's tab still lit", missionIs(order[2])+` && `+detailScreen+` && `+lit("matrix"))

	// --- 2. from the Story screen ---
	b.Click(`#portal-tabs .tab[data-tab="story"]`)
	b.Wait("the Story screen with its how-to-play line", storyScreen+` && `+lit("story")+` && !!document.getElementById('pj-howto')`)
	storyCard := `#pj-map li[data-mission="` + target + `"] a.card-tile`
	b.Click(storyCard)
	b.Wait("the detail of "+target+" with the Story tab lit", missionIs(target)+` && `+detailScreen+` && `+storyOn+` && `+lit("story"))
	if !Eval[bool](b, `!!document.querySelector('#pj-cardhead .pj-crumbs a[href="#story"]')`) {
		t.Error("opened from the Story screen, the breadcrumb does not lead back to it (#story)")
	}

	// --- 3. a reload: the landing tab ---
	b.Open("/portal#matrix")
	b.Wait("the table", lit("matrix"))
	b.Click(card)
	b.Wait("the detail from the table again", missionIs(target)+` && `+detailScreen+` && `+lit("matrix"))
	b.Reload()
	b.Wait("the reloaded detail with the landing tab (Story) lit", missionIs(target)+` && `+detailScreen+` && `+storyOn+` && `+lit("story"))

	b.AssertClean(0, nil)
}
