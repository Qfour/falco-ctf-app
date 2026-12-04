package hintleak_test

// ADR-0057 D4 security boundaries 2 and 3 (S5c), on replicas of the real tree (copyRepo, the
// real loaders through loadRepo):
//
//   - boundary 2: the values of a card's shown fields (title, summary) are free text in every
//     scope (the ATT&CK table shows every card without paying); a comment of the card file is
//     not (nobody is shown it);
//   - boundary 3: in a story with an unranked lane, an unranked challenge's hint or step that
//     carries a ranked challenge's hint word for word is RED, in that story only. What an
//     n-gram cannot see (the same hint said in other words) is the R1 text review's
//     (ADR-0057 amendment 6).

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/catalogtest"
)

// editCardLine sets the one top-level `<key>: ...` line of challenges/<id>/card.yaml to value.
func editCardLine(t *testing.T, root, id, key, value string) {
	t.Helper()
	p := filepath.Join(root, "challenges", id, catalog.CardFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(key) + `: .*$`)
	if n := len(re.FindAllIndex(b, -1)); n != 1 {
		t.Fatalf("content の前提が変わった: %s has %d top-level %s: line(s), want 1", p, n, key)
	}
	writeFile(t, p, re.ReplaceAll(b, []byte(key+": "+value)))
}

// TestHintLeak_CardFieldValuesAreFree: a card's value is free for the fixture rule, and the
// card itself is held to the hints (fix A-M1): a card that carries a sentence that only a
// hint says is RED (cardRed), even though the fixture that repeats it is then green. When
// the hint's challenge already shows the sentence for free (a step), the card adds nothing
// and both checks are green.
func TestHintLeak_CardFieldValuesAreFree(t *testing.T) {
	const id = "01-initial-recon"
	for _, tc := range []struct {
		name        string
		marker      string
		edit        func(t *testing.T, root, marker string)
		wantRed     bool // the fixture rule
		wantCardRed bool // scope.CardHintLeaks
		wantCard    string
	}{
		{"title", "card-marker-2b7c-title-omicron", func(t *testing.T, root, m string) { editCardLine(t, root, id, "title", m) }, false, true, id + " card.yaml title"},
		{"summary", "card-marker-4e1d-summary-mu-nu", func(t *testing.T, root, m string) { editCardLine(t, root, id, "summary", m) }, false, true, id + " card.yaml summary"},
		{"another challenge's summary", "card-marker-3a90-other-card-eta", func(t *testing.T, root, m string) {
			editCardLine(t, root, "13-archive-loot", "summary", m)
		}, false, true, "13-archive-loot card.yaml summary"},
		{"a summary that repeats what a step of the hint's challenge shows", "card-marker-77e1-shown-in-a-step-chi", func(t *testing.T, root, m string) {
			editCardLine(t, root, id, "summary", m)
			editJourney(t, root, id, func(j *catalog.Journey) {
				if len(j.Steps) == 0 {
					t.Fatalf("content の前提が変わった: %s has no step", id)
				}
				j.Steps[0].Detail += " " + m
			})
		}, false, false, ""},
		{"a comment of the card file", "card-marker-9f02-comment-xi-pi", func(t *testing.T, root, m string) {
			appendFile(t, filepath.Join(root, "challenges", id, catalog.CardFile), "# "+m+"\n")
		}, true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := copyRepo(t)
			tc.edit(t, root, tc.marker)
			editJourney(t, root, id, func(j *catalog.Journey) { addHint(j, "追加ヒント: "+tc.marker) })
			addFixture(t, root, "13-archive-loot/fixtures/MUTATION.txt", tc.marker)
			r := loadRepo(t, root)
			seen := 0
			for _, s := range r.scopes {
				if !s.has(id) {
					continue
				}
				seen++
				if got := len(check(t, r, s.name)) > 0; got != tc.wantRed {
					t.Errorf("scope %s: red=%v, want %v (%s)", s.name, got, tc.wantRed, tc.name)
				}
				if got := len(s.cardLeaks) > 0; got != tc.wantCardRed {
					t.Errorf("scope %s: card red=%v, want %v (%s):\n%s", s.name, got, tc.wantCardRed, tc.name, describe(s.cardLeaks))
				}
				for _, v := range s.cardLeaks {
					if v.Target != tc.wantCard {
						t.Errorf("scope %s: a card violation in %s, want only in %s", s.name, v.Target, tc.wantCard)
					}
				}
			}
			if seen < 2 {
				t.Fatalf("content の前提が変わった: %s is in %d scope(s), want the full catalog and a story", id, seen)
			}
		})
	}
}

// unrankedStory writes stories/zz-unranked of the replica at root: ranked the challenge
// ranked, unranked the challenge unranked, its requirements derived from the seat (as
// cmd/gen-stories writes them).
func unrankedStory(t *testing.T, root, ranked, unranked string) {
	t.Helper()
	cat, err := catalog.Load(filepath.Join(root, "challenges"))
	if err != nil {
		t.Fatal(err)
	}
	seat, err := cat.Restrict([]string{ranked, unranked})
	if err != nil {
		t.Fatalf("content の前提が変わった: %v", err)
	}
	r := catalog.DeriveRequirements(seat)
	catalogtest.WriteStoryLanesWith(t, filepath.Join(root, "stories"), "zz-unranked",
		catalogtest.Requirements{Answers: r.Answers, Detect: r.Detect, Exfil: r.Exfil, Rules: r.Rules},
		[]string{ranked}, []string{unranked})
}

func TestHintLeak_AnUnrankedTextMustNotCarryARankedHint(t *testing.T) {
	// Two challenges of unrelated topics, so the control (no marker) is clean on the real text.
	const ranked, unranked, marker = "01-initial-recon", "13-archive-loot", "unranked-marker-6c3d-sentence-rho-sigma"
	const scopeName = "story/zz-unranked"

	t.Run("control: the story with an unranked lane is green", func(t *testing.T) {
		root := copyRepo(t)
		unrankedStory(t, root, ranked, unranked)
		r := loadRepo(t, root)
		s := r.scope(t, scopeName)
		if !slices.Equal(s.ids, []string{ranked}) || !slices.Equal(s.unranked, []string{unranked}) {
			t.Fatalf("the scope's lanes are %v / %v, want [%s] / [%s]", s.ids, s.unranked, ranked, unranked)
		}
		if vs := check(t, r, scopeName); len(vs) > 0 {
			t.Fatalf("the unmutated story is not clean:\n%s", describe(vs))
		}
	})

	for _, tc := range []struct {
		name, target string
		edit         func(j *catalog.Journey)
	}{
		{"an unranked hint", unranked + " (unranked) hints[", func(j *catalog.Journey) { addHint(j, "別のヒント: "+marker) }},
		{"an unranked step", unranked + " (unranked) steps[1].detail", func(j *catalog.Journey) {
			if len(j.Steps) == 0 {
				j.Steps = append(j.Steps, catalog.JourneyStep{Label: "step"})
			}
			j.Steps[0].Detail += " " + marker
		}},
	} {
		t.Run(tc.name+" carrying a ranked hint is RED in that story only", func(t *testing.T) {
			root := copyRepo(t)
			unrankedStory(t, root, ranked, unranked)
			editJourney(t, root, ranked, func(j *catalog.Journey) { addHint(j, "追加ヒント: "+marker) })
			editJourney(t, root, unranked, tc.edit)
			r := loadRepo(t, root)
			for _, s := range r.scopes {
				vs := check(t, r, s.name)
				if s.name != scopeName {
					if len(vs) > 0 {
						t.Errorf("scope %s is red, want green (the marker is in no fixture, and %s is not unranked there):\n%s", s.name, unranked, describe(vs))
					}
					continue
				}
				if len(vs) == 0 {
					t.Fatalf("scope %s: the unranked text carrying the ranked hint was NOT detected", s.name)
				}
				for _, v := range vs {
					if !strings.HasPrefix(v.Target, tc.target) {
						t.Errorf("scope %s: a violation in %s, want only in %s*", s.name, v.Target, tc.target)
					}
				}
			}
		})
	}
}
