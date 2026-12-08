package catalog_test

// V17 (ADR-0057 addendum 13 (5), A7 PR0b-2): an act taken with from: that writes
// narrative: inherit takes over the overlay entries of the challenges it shows, resolved by
// catalog.LoadHintInputs alone. The generator's boundary rule and the decode of narrative: are
// in cmd/gen-stories/main_test.go and storydef_test.go.

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// v17Shown is what the scoreboard shows for the story at storyFile over the real challenges.
func v17Shown(t *testing.T, storyFile string) catalog.HintInputs {
	t.Helper()
	scored, err := catalog.LoadScored("../../challenges", storyFile, "")
	if err != nil {
		t.Fatalf("LoadScored(%s): %v", storyFile, err)
	}
	shown, err := catalog.LoadHintInputs("../../challenges", storyFile, scored.Catalog)
	if err != nil {
		t.Fatalf("LoadHintInputs(%s): %v", storyFile, err)
	}
	return shown
}

// v17Differ is the challenges of full's overlay (all of 01→10, or the test fails) whose briefing
// or bridge tut shows otherwise.
func v17Differ(t *testing.T, fullFile, tutFile string) []string {
	t.Helper()
	full, tut := v17Shown(t, fullFile), v17Shown(t, tutFile)
	ids := slices.Sorted(slices.Values(slices.Concat(full.Overridden, full.BridgeOverridden)))
	if len(ids) != 10 {
		t.Fatalf("the overlay of nimbusbreach-full names %d challenges, want the 10 of 01→10: %v", len(ids), ids)
	}
	var differ []string
	for _, id := range ids {
		f, w := full.Journeys[id], tut.Journeys[id]
		if f.Briefing != w.Briefing || f.Bridge != w.Bridge {
			differ = append(differ, id)
		}
	}
	return differ
}

// The positive case on the real tree: 01→10 read in nimbusbreach-with-tutorial as in
// nimbusbreach-full.
func TestNarrativeInherit_V17_WithTutorialReadsAsTheFullStory(t *testing.T) {
	if d := v17Differ(t, "../../stories/nimbusbreach-full/story.gen.yaml", "../../stories/nimbusbreach-with-tutorial/story.gen.yaml"); len(d) != 0 {
		t.Fatalf("nimbusbreach-with-tutorial shows another briefing or bridge for %v", d)
	}
}

// The mutant: a copy of the three stories, equal first (the control), and with the line
// narrative: inherit removed from the copy of nimbusbreach-with-tutorial, no longer equal.
func TestNarrativeInherit_V17_WithoutInheritTheTextsDiffer(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"onboarding", "nimbusbreach-full", "nimbusbreach-with-tutorial"} {
		entries, err := os.ReadDir(filepath.Join("../../stories", id))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, id), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join("../../stories", id, e.Name()))
			if err == nil {
				err = os.WriteFile(filepath.Join(root, id, e.Name()), b, 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	fullFile := filepath.Join(root, "nimbusbreach-full", "story.gen.yaml")
	tutFile := filepath.Join(root, "nimbusbreach-with-tutorial", "story.gen.yaml")
	if d := v17Differ(t, fullFile, tutFile); len(d) != 0 {
		t.Fatalf("the copy before the change differs in %v", d)
	}
	def := filepath.Join(root, "nimbusbreach-with-tutorial", catalog.StoryDefFile)
	b, err := os.ReadFile(def)
	if err != nil {
		t.Fatal(err)
	}
	const line = "    narrative: inherit\n"
	if strings.Count(string(b), line) != 1 {
		t.Fatalf("%s: %q occurs %d time(s), want 1", def, line, strings.Count(string(b), line))
	}
	writeNarrative(t, def, strings.Replace(string(b), line, "", 1))
	if d := v17Differ(t, fullFile, tutFile); len(d) == 0 {
		t.Fatal("without narrative: inherit, nimbusbreach-with-tutorial still shows the texts of nimbusbreach-full")
	}
}

const v17SrcDef = `id: src
title: Src
summary: s
outcomes: [a, b, c]
timebox: {minutes: 60}
acts:
  - {id: a1, title: A1, kind: main, challenges: [01-initial-recon]}
  - {id: a2, title: A2, kind: main, challenges: [03-stealth-read]}
`

const v17DstDef = `id: dst
title: Dst
summary: s
outcomes: [a, b, c]
timebox: {minutes: 60}
acts:
  - {id: a, title: A, kind: main, challenges: [01-initial-recon]}
  - {id: b, title: B, kind: main, from: src/a2, narrative: inherit}
`

// v17DstGen is the story.gen.yaml of v17DstDef, in flow style (LoadStory reads it; the layout is
// gen-stories --check's to hold).
const v17DstGen = `id: dst
title: Dst
challenges: [01-initial-recon, 03-stealth-read]
source:
  acts:
    - {id: a, kind: main, challenges: [01-initial-recon]}
    - {id: b, kind: main, from: src/a2, challenges: [03-stealth-read]}
requirements: {answers: [], detect: false, exfil: false, rules: []}
unranked: []
seat: [01-initial-recon, 03-stealth-read]
`

// The entries of the act only, the story's own entry over the inherited one as a whole, and a
// missing from story is an error (fail-closed), on a synthetic tree.
func TestNarrativeInherit_V17_TheActsEntriesOnlyAndTheOwnEntryWhole(t *testing.T) {
	chal, root := narrativeChallenges(t), t.TempDir()
	for _, f := range [][2]string{
		{"src/story.yaml", v17SrcDef},
		{"src/narrative.yaml", "overrides:\n  01-initial-recon:\n    briefing: src briefing 01\n    bridge: src bridge 01\n" +
			"  03-stealth-read:\n    briefing: src briefing 03\n    bridge: src bridge 03\n"},
		{"dst/story.yaml", v17DstDef},
		{"dst/story.gen.yaml", v17DstGen},
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f[0])), 0o755); err != nil {
			t.Fatal(err)
		}
		writeNarrative(t, filepath.Join(root, f[0]), f[1])
	}
	storyFile := filepath.Join(root, "dst", "story.gen.yaml")
	load := func() catalog.HintInputs {
		t.Helper()
		shown, err := catalog.LoadHintInputs(chal, storyFile, narrativeCatalog)
		if err != nil {
			t.Fatalf("LoadHintInputs: %v", err)
		}
		return shown
	}

	shown := load()
	if got := shown.Journeys["03-stealth-read"]; got.Briefing != "src briefing 03" || got.Bridge != "src bridge 03" {
		t.Fatalf("03 (in the act) = %+v, want the inherited entry", got)
	}
	if got := shown.Journeys["01-initial-recon"]; got.Briefing != "local briefing 01" || got.Bridge != "local bridge 01" {
		t.Fatalf("01 (outside the act) = %+v, want its journey: the entry of a challenge outside the act is not taken", got)
	}
	if !slices.Equal(shown.Overridden, []string{"03-stealth-read"}) || len(shown.BridgeOverridden) != 0 {
		t.Fatalf("Overridden %v, BridgeOverridden %v; want [03-stealth-read] and none", shown.Overridden, shown.BridgeOverridden)
	}

	writeNarrative(t, filepath.Join(root, "dst", catalog.NarrativeFile), "overrides:\n  03-stealth-read:\n    bridge: dst bridge 03\n")
	shown = load()
	if got := shown.Journeys["03-stealth-read"]; got.Briefing != "local briefing 03" || got.Bridge != "dst bridge 03" {
		t.Fatalf("03 = %+v, want the story's own bridge-only entry in place of the inherited one, whole (no field merge)", got)
	}
	if len(shown.Overridden) != 0 || !slices.Equal(shown.BridgeOverridden, []string{"03-stealth-read"}) {
		t.Fatalf("Overridden %v, BridgeOverridden %v; want none and [03-stealth-read]", shown.Overridden, shown.BridgeOverridden)
	}

	if err := os.RemoveAll(filepath.Join(root, "src")); err != nil {
		t.Fatal(err)
	}
	_, err := catalog.LoadHintInputs(chal, storyFile, narrativeCatalog)
	var he *catalog.HintInputsError
	if !errors.As(err, &he) || he.Stage != catalog.HintStageNarrative || !strings.Contains(err.Error(), `inherits the overlay of "src"`) {
		t.Fatalf("a missing from story: err = %v, want a narrative-stage error naming it", err)
	}
}
