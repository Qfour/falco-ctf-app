package hintleak_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/hintleak"
	"github.com/Qfour/falco-ctf-app/internal/hintleak/scope"
)

// independentFixtureCount counts fixture files by a path that does not share
// code with the loader: `git ls-files` in a checkout, otherwise a walk of each
// challenges/*/fixtures tree.
func independentFixtureCount(t *testing.T, root string) int {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		b, err := exec.Command("git", "-C", root, "ls-files", "challenges/*/fixtures/**").Output()
		if err != nil {
			t.Fatalf("git ls-files: %v", err)
		}
		return len(strings.Fields(string(b)))
	}
	dirs, _ := filepath.Glob(filepath.Join(root, "challenges", "*", "fixtures"))
	n := 0
	for _, d := range dirs {
		_ = filepath.Walk(d, func(_ string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				n++
			}
			return nil
		})
	}
	return n
}

// TestFixtures_CarryNoHintOnlyNgrams is ADR-0026 V5 (the second sentence of the
// Hard Invariant I16, ADR-0026 D4; promoted in conventions 2026-10-14): in every scope — the full catalog and each
// stories/*/story.gen.yaml — no challenges/*/fixtures/** file contains a
// 10-rune n-gram that appears in a hint but in no free-display text of that
// scope. A violation is fixed by rewording the fixture; there is no exclusion
// list. In the same scopes, no card value (title, summary, ATT&CK values: free in
// every scope) carries a hint's n-gram that the hint's challenge does not show for
// free without the cards (scope.CardHintLeaks, fix A-M1), and no ranked challenge's
// journey row (title, tagline, and the bridge after the story's overlay) carries an n-gram
// of a hint of the seat that the hint's challenge does not show for free
// (scope.JourneyRowHintLeaks, ADR-0057 addendum 15 (2) and 16 (3) V20: every ranked
// challenge's title is held, journey.yaml requires it), and neither does the story's text that GET /api/story returns whatever the progress
// (scope.StoryTextHintLeaks, ADR-0057 addendum 16 V21: every story's scope holds 2 texts or
// more, its title and summary; "full" has no story and holds none).
func TestFixtures_CarryNoHintOnlyNgrams(t *testing.T) {
	root := repoRoot(t)
	r := loadRepo(t, root)
	if len(r.scopes) < 2 {
		t.Fatalf("scanned %d scope(s); want the full catalog plus at least one stories/*/story.gen.yaml", len(r.scopes))
	}
	want := independentFixtureCount(t, root)
	if r.fixtureCount == 0 || r.fixtureCount != want {
		t.Fatalf("fixture files scanned = %d, but %d are tracked under challenges/*/fixtures/** (0 or a mismatch means the scan is not covering what ships)", r.fixtureCount, want)
	}
	rowTexts := 0
	for _, s := range r.scopes {
		t.Run(s.name, func(t *testing.T) {
			if err := promptCountProblem(s); err != nil {
				t.Fatal(err)
			}
			vs, err := hintleak.Check(s.in)
			if err != nil {
				t.Fatalf("hintleak.Check: %v", err)
			}
			t.Logf("scope %s: %d hint items, %d free items (%d question prompts), fixture files scanned = %d (tracked = %d), %d violation(s), %d journey row text(s) held (V20), %d story text(s) held (V21)",
				s.name, len(s.in.Hints), len(s.in.Free), scope.CountPromptItems(s.in.Free), r.fixtureCount, want, len(vs), s.rowTexts, s.storyTexts)
			if len(vs) > 0 {
				t.Fatalf("%d (fixture file, distinct n-gram) violation(s) in scope %s — reword the fixture (ADR-0026 D5; no exclusions):\n%s",
					len(vs), s.name, describe(vs))
			}
			// The cards are free in every scope; a card must not make free what only a hint
			// says (fix A-M1). Not a reason to reword the hint: reword the card.
			if len(s.cardLeaks) > 0 {
				t.Fatalf("%d (card value, distinct n-gram) violation(s) in scope %s — a card carries a hint's words that the hint's challenge does not show for free without the cards; reword the card (no exclusions):\n%s",
					len(s.cardLeaks), s.name, describe(s.cardLeaks))
			}
			// V20: a ranked row's title, tagline and bridge are shown for free but are not Free;
			// they must not carry a hint's words that the hint's challenge does not show for free.
			// Reword the title, tagline or bridge.
			if len(s.rowLeaks) > 0 {
				t.Fatalf("%d (journey row text, distinct n-gram) violation(s) in scope %s — a ranked row's title, tagline or bridge (after the story's overlay) carries a hint's words that the hint's challenge does not show for free; reword it (ADR-0057 addendum 15 (2) and 16 (3) V20, no exclusions):\n%s",
					len(s.rowLeaks), s.name, describe(s.rowLeaks))
			}
			// Every ranked challenge's journey in this tree has a title (the key is optional
			// since ADR-0057 addendum 19 (8) PR-E1, and PR-E2a/E2b take it out: they move this
			// floor), so a scope that holds hints holds a text per ranked row at least. Fewer
			// means the titles are not reaching scope.JourneyRowHintLeaks.
			if len(s.in.Hints) > 0 && s.rowTexts < len(s.ids) {
				t.Fatalf("scope %s: %d journey row text(s) held (V20) for %d ranked challenge(s); want a title per ranked row at least", s.name, s.rowTexts, len(s.ids))
			}
			// V21: the story's text is shown for free from the start but is not Free. Reword the
			// story's text (story.yaml).
			if len(s.storyLeaks) > 0 {
				t.Fatalf("%d (story text, distinct n-gram) violation(s) in scope %s — the story's text (GET /api/story) carries a hint's words that the hint's challenge does not show for free; reword the story.yaml (ADR-0057 addendum 16 V21, no exclusions):\n%s",
					len(s.storyLeaks), s.name, describe(s.storyLeaks))
			}
			// A story's scope holds its title and summary at least (both required); a scope
			// with no story has no story text. 0 in a story's scope means the text is not
			// reaching scope.StoryTextHintLeaks.
			if isStory := strings.HasPrefix(s.name, "story/"); (isStory && s.storyTexts < 2) || (!isStory && s.storyTexts != 0) {
				t.Fatalf("scope %s: %d story text(s) held (V21); want 2 or more in a story's scope and 0 without a story", s.name, s.storyTexts)
			}
		})
		rowTexts += s.rowTexts
	}
	// A check that held no row text in any scope proves nothing (the journeys carry titles and
	// bridges today).
	if rowTexts == 0 {
		t.Fatal("V20 held no journey row text in any scope: the rows are not reaching scope.JourneyRowHintLeaks")
	}
}
