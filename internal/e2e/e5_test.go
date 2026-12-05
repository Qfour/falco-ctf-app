//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// reasonKeyRE is the shape of a raw reasonKey of GET /api/story's matrix
// ("pre-compromise", "single-pod-nowhere-to-move"). The table shows a sentence
// for each; a column that shows a string of this shape shows the key itself.
var reasonKeyRE = regexp.MustCompile(`^[a-z]+(-[a-z]+)+$`)

// E5 (the portal rebuild S8b; ADR-0057 D7 and addendum 8, decisions T9 / T10 /
// T11): the participant screens built on GET /api/story and the shell's one
// terminal.
//
//  1. The Story screen (#story) shows the Story's Chapter ("Chapter N") and one
//     card per mission of the ranked order, in that order.
//  2. The ATT&CK table (#matrix) has one column per Tactic of the data (15 in
//     ATT&CK v19), and every excluded column says why in a sentence — never
//     the raw reason key (T9).
//  3. A card in the table opens that mission's detail screen (#s/<id>), with the
//     terminal dock open beside it (T11), and its skip links jump over the iframe.
//  4. The terminal is ONE iframe in the shell: moving between tabs and screens
//     keeps that same element (it is not rebuilt, so the shell session inside
//     it survives), and the ttyd stub sees its page requested once.
//
// Nothing in the case writes.
func TestE2E_E5_StoryAndTableScreensOpenACardAndKeepTheOneTerminal(t *testing.T) {
	e := NewEnv(t, harness.SeedFresh)
	b := e.B
	order := e.Plan.Order
	if len(order) < 2 {
		t.Fatalf("E5 needs at least two missions in the ranked order (has %d)", len(order))
	}
	target := order[1] // not the current one (fresh seed: order[0] is current)

	// --- 1. the Story screen ---
	b.Open("/portal#story")
	b.Wait("the Story screen with a Chapter and one card per ranked mission", storyScreen+
		` && document.querySelectorAll('#pj-map .story-chapter .chapter-title').length >= 1`+
		` && document.querySelectorAll('#pj-map li[data-mission] .card-tile').length === `+fmt.Sprint(len(order)))
	got := Eval[[]string](b, `Array.from(document.querySelectorAll('#pj-map li[data-mission]')).map(function (li) { return li.dataset.mission; })`)
	if strings.Join(got, ",") != strings.Join(order, ",") {
		t.Errorf("the Story screen's cards are %q, want the ranked order %q", got, order)
	}
	if !Eval[bool](b, `Array.from(document.querySelectorAll('#pj-map .chapter-num')).some(function (el) { return /^Chapter [0-9]+$/.test(el.textContent); })`) {
		t.Error("the Story screen shows no \"Chapter N\" heading")
	}

	// The one terminal iframe: remember the element itself.
	b.Wait("the terminal iframe in the dock", `!!document.querySelector('#pane-terminal-page #pane-terminal-iframe')`)
	if !Eval[bool](b, `(function () { window.__e2eFrame = document.getElementById('pane-terminal-iframe'); return !!window.__e2eFrame; })()`) {
		t.Fatal("could not hold the terminal iframe")
	}
	const sameFrame = `document.querySelectorAll('iframe').length === 1 && document.getElementById('pane-terminal-iframe') === window.__e2eFrame`

	// --- 2. the ATT&CK table ---
	b.Click(`#portal-tabs .tab[data-tab="matrix"]`)
	b.Wait("the table with its columns", `document.getElementById('pane-matrix').classList.contains('active')`+
		` && document.querySelectorAll('#pane-matrix .matrix-col').length > 0`)
	if n := Eval[int](b, `document.querySelectorAll('#pane-matrix .matrix-col').length`); n != 15 {
		t.Errorf("the table has %d columns, want the 15 Tactics of ATT&CK v19", n)
	}
	reasons := Eval[[]string](b, `Array.from(document.querySelectorAll('#pane-matrix .matrix-col[data-coverage="excluded"]')).map(function (c) { var r = c.querySelector('.matrix-reason'); return r ? r.textContent : ''; })`)
	if len(reasons) == 0 {
		t.Error("the table has no excluded column (the Story's data has six)")
	}
	for i, r := range reasons {
		r = strings.TrimSpace(r)
		if r == "" || reasonKeyRE.MatchString(r) {
			t.Errorf("excluded column %d says %q; it must say why in a sentence, not show the reason key", i, r)
		}
	}

	// --- 3. a card in the table opens the detail screen ---
	card := `#pane-matrix a.card-tile[href="#s/` + target + `"]`
	b.Wait("the card of "+target+" in the table", `!!document.querySelector(`+jsString(card)+`)`)
	if !Eval[bool](b, sameFrame) {
		t.Error("the terminal iframe changed when the table opened")
	}
	b.Click(card)
	b.Wait("the detail of "+target+" with the dock open", missionIs(target)+` && `+detailScreen+
		` && document.getElementById('pane-story').classList.contains('active')`+
		` && document.getElementById('portal-shell').dataset.dock === 'open'`)
	if !Eval[bool](b, sameFrame) {
		t.Error("the terminal iframe was rebuilt when the detail screen opened")
	}
	// The skip links around the iframe: both there, each moves the focus across it, the hash stays.
	if !Eval[bool](b, `(function () { var s = document.getElementById('pane-terminal-skip'), a = document.getElementById('pane-terminal-after'), h = location.hash;`+
		` if (!s || !a) return false; s.focus(); s.click(); var over = document.activeElement === a; a.click();`+
		` return over && document.activeElement === s && location.hash === h; })()`) {
		t.Error("the terminal's skip links are missing, do not move the focus across the iframe, or change the hash")
	}

	// --- 4. more moves: the same iframe throughout ---
	for _, tab := range []string{"me", "board", "story", "matrix", "home"} {
		b.Click(`#portal-tabs .tab[data-tab="` + tab + `"]`)
		b.Wait("the "+tab+" tab", `document.getElementById('pane-`+tab+`').classList.contains('active')`)
		if !Eval[bool](b, sameFrame) {
			t.Errorf("the terminal iframe was rebuilt (or another was added) on the move to the %s tab", tab)
		}
	}

	// The iframe's page was requested once: a rebuilt (or moved) iframe loads
	// it again. The wait is for the one request; the count is checked after.
	ctx, cancel := context.WithTimeout(e.Ctx, defaultWaitLimit)
	defer cancel()
	root := "GET " + e.Stub.Host() + "/"
	if err := e.Stub.Wait(ctx, "the iframe's GET at the ttyd stub", func(hits []string) bool {
		for _, h := range hits {
			if h == root {
				return true
			}
		}
		return false
	}); err != nil {
		t.Fatalf("%v\n%s", err, b.diagnostics())
	}
	b.Flush()
	n := 0
	for _, h := range e.Stub.Hits() {
		if h == root {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the ttyd stub saw its page requested %d times, want 1 (the iframe must not be reloaded by moving between screens)", n)
	}

	b.AssertClean(0, nil)
}
