//go:build e2e

package e2e

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// e7SlugRE / e7Slug mirror the portal's slugify (pane-story.tmpl): the id of a rule's,
// macro's or list's <details> is "fr-rule-" / "fr-macro-" / "fr-list-" + the slug of its name.
var e7SlugRE = regexp.MustCompile(`[^a-z0-9]+`)

func e7Slug(s string) string {
	return strings.Trim(e7SlugRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// E7 (review 1 of the five-section change, R2#1 and the design note (a)-1): the open / closed
// state of the rule excerpt's <details> is the participant's, and a hint's "→ 検知ルールを見る"
// jump never lands on a closed box. On the current evade 05 (no rule to fire, so its first
// rule is open by default, brief §3.4):
//
//  1. the participant closes that rule and opens the outer "Macros (N)" fold; a forbidden-rule
//     fire (sent to ingest, not by the page) repaints the detail (the dirty card); the rule is
//     still closed and the fold still open after it;
//  2. with the outer fold closed again, a jump to a macro inside it opens the fold and the macro.
//
// The jump button is put into the detail by the case (data-jump="rule" data-target=<id>, the
// markup hintJumpsHTML draws): opening a real hint would write and spend points. The click is
// handled by the page's own delegated listener. Nothing in the case writes from the page.
func TestE2E_E7_FoldStateSurvivesARepaintAndAJumpOpensTheClosedFold(t *testing.T) {
	const current = "05-silent-search"
	e := NewEnv(t, harness.SeedClean05)
	b := e.B
	fr, _ := e.Detail(current)["falcoRule"].(map[string]any)
	rules, _ := fr["rules"].([]any)
	macros, _ := fr["macros"].([]any)
	if len(rules) == 0 || len(macros) == 0 {
		t.Fatalf("E7 needs %s to show at least one rule and one macro (rules %d, macros %d)", current, len(rules), len(macros))
	}
	name := func(v any) string {
		m, _ := v.(map[string]any)
		s, _ := m["name"].(string)
		return s
	}
	rule := "fr-rule-" + e7Slug(name(rules[0]))
	macro := "fr-macro-" + e7Slug(name(macros[0]))
	isOpen := func(id string) string { return `!!(document.getElementById(` + jsString(id) + `) || {}).open` }

	b.Open("/portal#s/" + current)
	b.Wait("the detail of 05 with its rule excerpt", missionIs(current)+` && !!document.getElementById(`+jsString(rule)+`)`)
	if !Eval[bool](b, isOpen(rule)) || Eval[bool](b, isOpen("fr-macros")) {
		t.Fatalf("on 05 (no rule to fire) the first rule %s must start open and the outer Macros fold closed", rule)
	}

	// --- 1. changed by the participant, kept through a repaint ---
	b.Click("#" + rule + " > summary")
	b.Click("#fr-macros > summary")
	b.Wait("the rule closed and the Macros fold opened", `!`+isOpen(rule)+` && `+isOpen("fr-macros"))
	if err := e.Seeder.TaintCurrent(e.Ctx, e.User, current); err != nil {
		t.Fatal(err)
	}
	b.Wait("the repaint to the dirty card", missionIs(current)+` && !!document.querySelector('#pane-journey-detail #pane-journey-reset-dirty')`)
	if Eval[bool](b, isOpen(rule)) || !Eval[bool](b, isOpen("fr-macros")) {
		t.Errorf("after the repaint, the rule %s open=%v (the participant closed it) and the Macros fold open=%v (opened)", rule,
			Eval[bool](b, isOpen(rule)), Eval[bool](b, isOpen("fr-macros")))
	}

	// --- 2. a jump into the closed fold ---
	b.Click("#fr-macros > summary")
	b.Wait("the Macros fold closed again", `!`+isOpen("fr-macros")+` && !`+isOpen(macro))
	Eval[bool](b, `(function () { var x = document.createElement('button'); x.type = 'button'; x.id = 'e2e-jump';
  x.dataset.jump = 'rule'; x.dataset.target = `+jsString(macro)+`; document.getElementById('pane-journey-detail').appendChild(x); return true; })()`)
	b.Click("#e2e-jump")
	b.Wait("the jump opened the Macros fold and the macro", isOpen("fr-macros")+` && `+isOpen(macro))

	b.AssertClean(0, nil)
}
