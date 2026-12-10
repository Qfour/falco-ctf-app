package view

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// portalTabs is the order and the labels of the portal's top tabs (CEO decision
// 2026-12-10): Home / Tutorial / Story / Scenario / Scoreboard / Q&A, then the
// admin-only Leaderboard. The ids, hashes and data-tab values did not change
// with the labels: "Scenario" is still "matrix" and "Q&A" is still "board".
var portalTabs = []struct{ id, label string }{
	{"home", "Home"},
	{"tutorial", "Tutorial"},
	{"story", "Story"},
	{"matrix", "Scenario"},
	{"me", "Scoreboard"},
	{"board", "Q&amp;A"},
	{"scoreboard", "Leaderboard"},
}

// TestPortal_TabOrderAndLabels pins the tab links inside #portal-tablist (DOM
// order = the arrow-key order), PORTAL_TABS in the router (same order), and the
// pane headings that repeat a renamed tab's label.
func TestPortal_TabOrderAndLabels(t *testing.T) {
	r := httptest.NewRequest("GET", "/portal", nil)
	w := httptest.NewRecorder()
	if err := renderPortal(w, r, nil, nil, ""); err != nil {
		t.Fatalf("renderPortal: %v", err)
	}
	body := w.Body.String()

	start := strings.Index(body, `<div id="portal-tablist"`)
	if start < 0 {
		t.Fatal("no #portal-tablist in the rendered portal")
	}
	end := strings.Index(body[start:], `</div>`)
	if end < 0 {
		t.Fatal("#portal-tablist is not closed")
	}
	tablist := body[start : start+end]

	links := regexp.MustCompile(`<a class="tab"[^>]*\bdata-tab="([a-z]+)"[^>]*>([^<]*)</a>`).FindAllStringSubmatch(tablist, -1)
	if len(links) != len(portalTabs) {
		t.Fatalf("got %d tab links in #portal-tablist, want %d", len(links), len(portalTabs))
	}
	for i, want := range portalTabs {
		if links[i][1] != want.id || links[i][2] != want.label {
			t.Errorf("tab %d = (%s, %q), want (%s, %q)", i+1, links[i][1], links[i][2], want.id, want.label)
		}
	}

	router := partialBody(portalPartials(t), "core-router.tmpl")
	pt := regexp.MustCompile(`const PORTAL_TABS = \[([^\]]*)\]`).FindStringSubmatch(router)
	if pt == nil {
		t.Fatal("PORTAL_TABS not found in core-router.tmpl")
	}
	ids := regexp.MustCompile(`'([a-z]+)'`).FindAllStringSubmatch(pt[1], -1)
	if len(ids) != len(portalTabs) {
		t.Fatalf("PORTAL_TABS has %d ids, want %d", len(ids), len(portalTabs))
	}
	for i, want := range portalTabs {
		if ids[i][1] != want.id {
			t.Errorf("PORTAL_TABS[%d] = %q, want %q (the tab links' order)", i, ids[i][1], want.id)
		}
	}

	// The landing (no hash) is unchanged by the reorder.
	if !strings.Contains(router, "let landingTab = 'story';") {
		t.Error("the landing tab is no longer 'story'")
	}

	// The pane headings of the renamed tabs carry the new labels.
	for _, c := range []struct{ partial, heading string }{
		{"pane-matrix.tmpl", `<h1 class="p-h1"><span class="accent">Scenario</span></h1>`},
		{"pane-board.tmpl", `<h1 class="p-h1"><span class="accent">Q&amp;A</span></h1>`},
	} {
		if !strings.Contains(partialBody(portalPartials(t), c.partial), c.heading) {
			t.Errorf("%s has no heading %s", c.partial, c.heading)
		}
	}
}
