package catalog_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

func writeNarrative(t *testing.T, path, yaml string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestApplyNarrativeOverrides_NoOverride_ExistingStoriesUnaffected is the
// regression test ADR-0014 Verification item 2 asks for: a story that
// ships no narrative.yaml at all (the common case — this was true of every
// story when ADR-0014 landed; as of P27-2 both nimbusbreach-full and
// tutorial-intro ship one, but new stories still start with none) must
// see zero behavior change. A story with no narrative.yaml beside it must
// leave every journey byte-for-byte as LoadJourneys produced it. Since ADR-0056
// A4e-2c the wiring is catalog.LoadHintInputs (the one place that reads the
// narrative and applies it; hintinputs_source_test.go), so that is what this
// test runs.
func TestApplyNarrativeOverrides_NoOverride_ExistingStoriesUnaffected(t *testing.T) {
	dir := t.TempDir()
	writeJourney(t, dir, "03-stealth-read", `
challengeId: 03-stealth-read
title: 静かな読み取り
briefing: "Mission 02 で正面から /etc/shadow を読んだら盛大に検知された。"
`)
	writeJourney(t, dir, "01-initial-recon", `
challengeId: 01-initial-recon
title: 潜入
briefing: "recon briefing"
`)
	cat := catalog.Catalog{
		"03-stealth-read":  {ID: "03-stealth-read", Type: "evade", ExpectedFlag: "FALCO{x}"},
		"01-initial-recon": {ID: "01-initial-recon", Type: "trigger", ExpectedRules: []string{"r"}},
	}
	js, err := catalog.LoadJourneys(dir, cat)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}
	before := map[string]catalog.Journey{}
	for k, v := range js {
		before[k] = v
	}

	// The start-up's wiring for a story with no narrative.yaml beside it:
	// the missing file degrades to a zero Narrative, and nothing is overridden.
	shown, err := catalog.LoadHintInputs(dir, filepath.Join(t.TempDir(), "story.gen.yaml"), cat)
	if err != nil {
		t.Fatalf("LoadHintInputs with no narrative.yaml must not error: %v", err)
	}
	if len(shown.BridgeOverridden) != 0 {
		t.Fatalf("no narrative.yaml, yet overridden: %v", shown.BridgeOverridden)
	}
	if len(shown.Journeys) != len(before) {
		t.Fatalf("LoadHintInputs gave %d journeys, LoadJourneys %d", len(shown.Journeys), len(before))
	}

	for id, want := range before {
		got := shown.Journeys[id]
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("journey %q changed with no narrative overlay applied:\nbefore: %+v\nafter:  %+v", id, want, got)
		}
	}
}

// TestLoadNarrative_MissingFileNoError mirrors LoadJourneys/LoadStory's
// graceful-degrade posture for the common "no narrative.yaml" case.
func TestLoadNarrative_MissingFileNoError(t *testing.T) {
	n, err := catalog.LoadNarrative(filepath.Join(t.TempDir(), "nope", "narrative.yaml"))
	if err != nil {
		t.Fatalf("missing narrative.yaml must not error: %v", err)
	}
	if len(n.Overrides) != 0 {
		t.Fatalf("expected no overrides, got %+v", n)
	}
}

// TestLoadNarrative_MalformedYAMLIsLoud is the content-mistake counterpart:
// a narrative.yaml that fails to parse must be a loud error, not silently
// treated as "no overrides" (same posture as a malformed journey.yaml).
func TestLoadNarrative_MalformedYAMLIsLoud(t *testing.T) {
	p := filepath.Join(t.TempDir(), "narrative.yaml")
	writeNarrative(t, p, "overrides: [this, is, not, a, map]")
	if _, err := catalog.LoadNarrative(p); err == nil {
		t.Fatal("malformed narrative.yaml must error, not silently degrade")
	}
}

// TestApplyNarrativeOverrides_UnknownChallengeIDFailsLoud proves the
// fail-loud requirement: overriding a challengeId that has no corresponding
// entry in the loaded Journeys (never existed, or was restricted out of the
// active story) must error, mirroring Catalog.Restrict's "story
// references unknown challenge" posture rather than silently doing nothing.
func TestApplyNarrativeOverrides_UnknownChallengeIDFailsLoud(t *testing.T) {
	dir := t.TempDir()
	writeJourney(t, dir, "01-initial-recon", `
challengeId: 01-initial-recon
title: 潜入
`)
	cat := catalog.Catalog{
		"01-initial-recon": {ID: "01-initial-recon", Type: "trigger", ExpectedRules: []string{"r"}},
	}
	js, err := catalog.LoadJourneys(dir, cat)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}

	n := catalog.Narrative{
		Overrides: map[string]catalog.NarrativeOverride{
			"99-ghost": {Bridge: "no such mission"},
		},
	}
	err = catalog.ApplyNarrativeOverrides(js, n)
	if err == nil {
		t.Fatal("override referencing a challengeId absent from Journeys must fail loud")
	}
	if !strings.Contains(err.Error(), "99-ghost") {
		t.Fatalf("error should name the offending challengeId; got: %v", err)
	}
}

// TestApplyNarrativeOverrides_RestrictedOutChallengeIDFailsLoud covers the
// story-restriction flavor of the same fail-loud rule: a challenge that
// genuinely exists in challenges/ but was restricted out of the active
// story's catalog (so LoadJourneys skipped it) must still be rejected as
// an orphan override, not silently ignored.
func TestApplyNarrativeOverrides_RestrictedOutChallengeIDFailsLoud(t *testing.T) {
	dir := t.TempDir()
	writeJourney(t, dir, "02-credential-files", `
challengeId: 02-credential-files
title: 認証情報探索
`)
	writeJourney(t, dir, "01-initial-recon", `
challengeId: 01-initial-recon
title: 潜入
`)
	// Active catalog is restricted to 01 only (mirrors tutorial-intro
	// excluding 02) — LoadJourneys skips 02-credential-files as RESTRICT-OUT.
	restricted := catalog.Catalog{
		"01-initial-recon": {ID: "01-initial-recon", Type: "trigger", ExpectedRules: []string{"r"}},
	}
	js, err := catalog.LoadJourneys(dir, restricted)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}
	if _, ok := js["02-credential-files"]; ok {
		t.Fatal("test setup invariant broken: 02-credential-files should have been restricted out")
	}

	n := catalog.Narrative{
		Overrides: map[string]catalog.NarrativeOverride{
			"02-credential-files": {Bridge: "leftover override for a mission not in this story"},
		},
	}
	if err := catalog.ApplyNarrativeOverrides(js, n); err == nil {
		t.Fatal("override for a challenge restricted out of the active story must fail loud")
	}
}

// TestStoryNarratives_ShowTheChallengeBriefing is the successor of the P27-2 proof
// (ADR-0014 Verification item 3) after ADR-0057 A7 PR1 and PR2 (addendum 13 (1)(6), addendum
// 18). It reads the REAL challenges/ and stories/ trees (not fixtures) and confirms:
//
//   - the challenge-local briefing of 03-stealth-read names no other challenge (the
//     callback to 02 that P27-2 removed stays removed), and
//   - every story (each stories/*/story.gen.yaml) shows, for every challenge it ranks, the
//     challenge's own briefing: no overlay replaces a briefing (a story's voice is its bridge
//     and its act intros, addendum 13 (1); the schema has no briefing since A7 PR2b, V19).
//     main.go's wiring (LoadStory -> Restrict -> LoadHintInputs, which reads the journeys and
//     applies the narrative) is replayed end-to-end.
func TestStoryNarratives_ShowTheChallengeBriefing(t *testing.T) {
	// A callback to 02 as the earlier overlay wrote it, without the display word for a
	// challenge (that word may change; the reference to 02 is what is pinned).
	const mission02Ref = "02 で正面から"

	loadStoryInputs := func(storyPath string) catalog.HintInputs {
		t.Helper()
		full, err := catalog.Load("../../challenges")
		if err != nil {
			t.Fatalf("Load real challenges: %v", err)
		}
		sc, err := catalog.LoadStory(storyPath)
		if err != nil {
			t.Fatalf("LoadStory(%s): %v", storyPath, err)
		}
		restricted, err := full.Restrict(sc.Challenges)
		if err != nil {
			t.Fatalf("Restrict(%s): %v", storyPath, err)
		}
		// The journeys with the story's narrative applied, by the one reader
		// the start-up uses (ADR-0056 A4e-2c).
		shown, err := catalog.LoadHintInputs("../../challenges", storyPath, restricted)
		if err != nil {
			t.Fatalf("LoadHintInputs(%s): %v", storyPath, err)
		}
		if len(shown.Journeys) != len(sc.Challenges) {
			t.Fatalf("%s: %d journeys for %d ranked challenges", storyPath, len(shown.Journeys), len(sc.Challenges))
		}
		return shown
	}

	// The challenge-local text (loaded with no restriction or overlay) must not
	// carry the callback to 02: a story that skips 02 would show a contradiction.
	full, err := catalog.Load("../../challenges")
	if err != nil {
		t.Fatalf("Load real challenges: %v", err)
	}
	baseline, err := catalog.LoadJourneys("../../challenges", full)
	if err != nil {
		t.Fatalf("LoadJourneys baseline: %v", err)
	}
	if strings.Contains(baseline["03-stealth-read"].Briefing, mission02Ref) {
		t.Fatalf("challenges/03-stealth-read/journey.yaml contains %q: the challenge's text names another challenge", mission02Ref)
	}

	// Every story of the tree, not a list written here: a story added later is checked too.
	stories, err := filepath.Glob("../../stories/*/story.gen.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(stories) < 6 {
		t.Fatalf("found %d stories/*/story.gen.yaml; the tree has at least 6", len(stories))
	}
	checked := 0
	for _, storyPath := range stories {
		shown := loadStoryInputs(storyPath)
		for id, j := range shown.Journeys {
			if baseline[id].Briefing == "" {
				t.Fatalf("%s: the challenge-local briefing is empty", id)
			}
			if j.Briefing != baseline[id].Briefing {
				t.Errorf("%s shows another briefing for %s than its journey.yaml: %q", storyPath, id, j.Briefing)
			}
			checked++
		}
	}
	// The ranked challenges of the six stories: nimbusbreach-full 10, nimbusbreach-with-tutorial
	// 11, tutorial-intro 3, onboarding 1, nimbus-desk-incident 4, ir-nimbus-desk 2.
	if checked < 10+11+3+1+4+2 {
		t.Fatalf("checked %d (story, challenge) pairs; the stories rank fewer challenges than expected", checked)
	}
}

// narrativeCatalog is the two challenges of narrativeJourneys.
var narrativeCatalog = catalog.Catalog{
	"01-initial-recon": {ID: "01-initial-recon", Type: "trigger", ExpectedRules: []string{"r"}},
	"03-stealth-read":  {ID: "03-stealth-read", Type: "evade", ExpectedFlag: "FALCO{x}"},
}

// narrativeChallenges writes two journeys with a local briefing (and no bridge: a journey has
// none, V22), for the ADR-0057 addendum 13 (2) tests below, and returns the challenges dir.
func narrativeChallenges(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeJourney(t, dir, "01-initial-recon", `
challengeId: 01-initial-recon
title: t1
briefing: "local briefing 01"
`)
	writeJourney(t, dir, "03-stealth-read", `
challengeId: 03-stealth-read
title: t3
briefing: "local briefing 03"
`)
	return dir
}

// TestLoadNarrative_EntryIsABridge: the one shape of an entry (ADR-0057 addendum 13 (2)).
func TestLoadNarrative_EntryIsABridge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "narrative.yaml")
	writeNarrative(t, p, "overrides:\n  01-initial-recon:\n    bridge: story bridge 01\n  03-stealth-read:\n    bridge: story bridge 03\n")
	n, err := catalog.LoadNarrative(p)
	if err != nil {
		t.Fatalf("LoadNarrative: %v", err)
	}
	want := map[string]catalog.NarrativeOverride{"01-initial-recon": {Bridge: "story bridge 01"}, "03-stealth-read": {Bridge: "story bridge 03"}}
	if !reflect.DeepEqual(n.Overrides, want) {
		t.Fatalf("overrides:\n got %+v\nwant %+v", n.Overrides, want)
	}
}

// TestApplyNarrativeOverrides_SetsTheBridgeAndNothingElse: an entry replaces the bridge and
// leaves the journey's briefing, title and every other field as they were; a challenge with no
// entry is untouched.
func TestApplyNarrativeOverrides_SetsTheBridgeAndNothingElse(t *testing.T) {
	js, err := catalog.LoadJourneys(narrativeChallenges(t), narrativeCatalog)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}
	want := js["03-stealth-read"]
	want.Bridge = "story bridge 03"
	n := catalog.Narrative{Overrides: map[string]catalog.NarrativeOverride{"03-stealth-read": {Bridge: "story bridge 03"}}}
	if err := catalog.ApplyNarrativeOverrides(js, n); err != nil {
		t.Fatalf("ApplyNarrativeOverrides: %v", err)
	}
	if got := js["03-stealth-read"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("an entry must set the bridge only:\n got %+v\nwant %+v", got, want)
	}
	if other := js["01-initial-recon"]; other.Briefing != "local briefing 01" || other.Bridge != "" {
		t.Fatalf("a challenge with no entry must be untouched: %+v", other)
	}
}

// TestLoadHintInputs_V19_ABriefingStopsTheReader: V19 on the one reader's path (the scoreboard's
// start-up, edition check's B5 and the hint-leak tests): the entries of a narrative.yaml are
// applied and reported, and the same file with a briefing in one entry stops LoadHintInputs at
// the narrative stage, naming the file, the entry and the schema.
func TestLoadHintInputs_V19_ABriefingStopsTheReader(t *testing.T) {
	challenges := narrativeChallenges(t)
	storyDir := t.TempDir()
	np := filepath.Join(storyDir, "narrative.yaml")
	const good = "overrides:\n  01-initial-recon:\n    bridge: story bridge 01\n  03-stealth-read:\n    bridge: story bridge 03\n"
	writeNarrative(t, np, good)
	shown, err := catalog.LoadHintInputs(challenges, filepath.Join(storyDir, "story.gen.yaml"), narrativeCatalog)
	if err != nil {
		t.Fatalf("LoadHintInputs: %v", err)
	}
	if got := shown.Journeys["03-stealth-read"]; got.Briefing != "local briefing 03" || got.Bridge != "story bridge 03" {
		t.Fatalf("the entry must set the bridge alone: %+v", got)
	}
	if want := []string{"01-initial-recon", "03-stealth-read"}; !reflect.DeepEqual(shown.BridgeOverridden, want) {
		t.Fatalf("BridgeOverridden = %v, want %v", shown.BridgeOverridden, want)
	}

	writeNarrative(t, np, strings.Replace(good, "    bridge: story bridge 03\n", "    briefing: story briefing 03\n    bridge: story bridge 03\n", 1))
	_, err = catalog.LoadHintInputs(challenges, filepath.Join(storyDir, "story.gen.yaml"), narrativeCatalog)
	var he *catalog.HintInputsError
	if !errors.As(err, &he) || he.Stage != catalog.HintStageNarrative || he.Path != np {
		t.Fatalf("err = %v; want a narrative-stage error on %s", err, np)
	}
	for _, s := range []string{"03-stealth-read", "briefing is not in the schema", "addendum 13 (2)"} {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("the error must say %q: %v", s, err)
		}
	}
}

// TestLoadHintInputs_InvalidNarrativeNamesTheStageAndFile: a bridge-only entry with an empty
// bridge stops the one reader at the narrative stage, naming the story's file and the entry.
func TestLoadHintInputs_InvalidNarrativeNamesTheStageAndFile(t *testing.T) {
	storyDir := t.TempDir()
	np := filepath.Join(storyDir, "narrative.yaml")
	writeNarrative(t, np, "overrides:\n  03-stealth-read:\n    bridge: \"\"\n")
	_, err := catalog.LoadHintInputs(narrativeChallenges(t), filepath.Join(storyDir, "story.gen.yaml"), narrativeCatalog)
	if err == nil {
		t.Fatal("an empty bridge-only entry must stop LoadHintInputs")
	}
	if !strings.Contains(err.Error(), np) || !strings.Contains(err.Error(), "03-stealth-read") {
		t.Fatalf("the error must name %q and the entry: %v", np, err)
	}
}

// TestLoadNarrative_V19_StrictSchema is V19 (ADR-0057 addendum 13 (5)): the strict decode of
// narrative.yaml. A briefing (with a bridge or alone, any value, a null too), an unknown key
// and an empty bridge each fail, and the error names the file and the entry (which Story is the
// file's dir). The real overlays pass: TestLoadNarrative_V19_EveryRealOverlayDecodes.
func TestLoadNarrative_V19_StrictSchema(t *testing.T) {
	const noBriefing = "briefing is not in the schema"
	cases := []struct {
		name, yaml, wantInErr string
	}{
		{"an entry with a briefing and a bridge", "overrides:\n  03-stealth-read:\n    briefing: b\n    bridge: c\n", noBriefing},
		{"an entry with a briefing only", "overrides:\n  03-stealth-read:\n    briefing: b\n", noBriefing},
		{"an entry with a null briefing", "overrides:\n  03-stealth-read:\n    briefing:\n    bridge: b\n", noBriefing},
		{"an entry with an empty briefing", "overrides:\n  03-stealth-read:\n    briefing: \"\"\n    bridge: b\n", noBriefing},
		{"a briefing in the second entry", "overrides:\n  01-initial-recon:\n    bridge: a\n  03-stealth-read:\n    bridge: b\n    briefing: c\n", noBriefing},
		{"an empty bridge", "overrides:\n  03-stealth-read:\n    bridge: \"\"\n", "03-stealth-read"},
		{"a blank bridge", "overrides:\n  03-stealth-read:\n    bridge: \"  \"\n", "03-stealth-read"},
		{"a null bridge", "overrides:\n  03-stealth-read:\n    bridge:\n", "03-stealth-read"},
		{"a bridge that is a list", "overrides:\n  03-stealth-read:\n    bridge: [a]\n", "bridge: line"},
		{"an entry with no bridge", "overrides:\n  03-stealth-read: {}\n", "has no bridge"},
		{"an unknown key in an entry", "overrides:\n  03-stealth-read:\n    bridge: b\n    lead: x\n", "lead"},
		{"a misspelt bridge", "overrides:\n  03-stealth-read:\n    bridge: b\n    brige: typo\n", "brige"},
		{"an unknown top-level key", "overrides:\n  03-stealth-read:\n    bridge: b\nextra: 1\n", "extra"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "narrative.yaml")
			writeNarrative(t, p, tc.yaml)
			_, err := catalog.LoadNarrative(p)
			if err == nil {
				t.Fatal("must be a load error")
			}
			if !strings.Contains(err.Error(), tc.wantInErr) || !strings.Contains(err.Error(), p) {
				t.Fatalf("the error must name the file %q and %q: %v", p, tc.wantInErr, err)
			}
			if _, err := catalog.NarrativeOverrideIDs(p); err == nil {
				t.Fatal("NarrativeOverrideIDs reads the file the same way, so it must fail too")
			}
		})
	}
}

// TestLoadNarrative_EmptyFileIsNoOverride: an empty file (or one with no overrides) is no
// override, as it was before the decode became strict.
func TestLoadNarrative_EmptyFileIsNoOverride(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "comment only": "# nothing\n", "empty overrides": "overrides: {}\n"} {
		p := filepath.Join(t.TempDir(), "narrative.yaml")
		writeNarrative(t, p, body)
		n, err := catalog.LoadNarrative(p)
		if err != nil || len(n.Overrides) != 0 {
			t.Fatalf("%s: want no override and no error, got %+v, %v", name, n, err)
		}
	}
}

// TestLoadNarrative_ReadLikeTheOtherSourceFiles: narrative.yaml is read as story.yaml is (a
// regular file, one document, no anchor, alias or merge key), so a file that the strict decode
// alone would take is still an error.
func TestLoadNarrative_ReadLikeTheOtherSourceFiles(t *testing.T) {
	const entry = "overrides:\n  03-stealth-read:\n    bridge: story bridge 03\n"
	cases := []struct{ name, yaml string }{
		{"two documents", entry + "---\noverrides:\n  01-initial-recon:\n    bridge: second\n"},
		{"an anchor", "overrides:\n  03-stealth-read:\n    bridge: &b story bridge 03\n"},
		{"an alias", "overrides:\n  03-stealth-read:\n    bridge: &b story bridge 03\n  01-initial-recon:\n    bridge: *b\n"},
		{"a merge key", "overrides:\n  03-stealth-read:\n    <<: {bridge: story bridge 03}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "narrative.yaml")
			writeNarrative(t, p, tc.yaml)
			if _, err := catalog.LoadNarrative(p); err == nil {
				t.Fatal("must be a load error")
			}
			if _, err := catalog.NarrativeOverrideIDs(p); err == nil {
				t.Fatal("NarrativeOverrideIDs reads the file the same way, so it must fail too")
			}
		})
	}
	t.Run("a symlink", func(t *testing.T) {
		dir := t.TempDir()
		real := filepath.Join(dir, "real.yaml")
		writeNarrative(t, real, entry)
		link := filepath.Join(dir, "narrative.yaml")
		if err := os.Symlink(real, link); err != nil {
			t.Skipf("no symlink here: %v", err)
		}
		if _, err := catalog.LoadNarrative(link); err == nil {
			t.Fatal("a symlink must be refused, as it is for story.yaml")
		}
	})
}

// TestLoadNarrative_V19_EveryRealOverlayDecodes: every stories/*/narrative.yaml of the tree
// passes the strict decode with at least one entry, and the same file with a briefing written
// into its first entry does not (the mutant).
func TestLoadNarrative_V19_EveryRealOverlayDecodes(t *testing.T) {
	files, err := filepath.Glob("../../stories/*/" + catalog.NarrativeFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 2 {
		t.Fatalf("found %d stories/*/%s; the tree has at least 2", len(files), catalog.NarrativeFile)
	}
	for _, p := range files {
		if n, err := catalog.LoadNarrative(p); err != nil || len(n.Overrides) == 0 {
			t.Fatalf("%s: %d entries, %v; want a decode with entries", p, len(n.Overrides), err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		const at = "\n    bridge:"
		if !strings.Contains(string(b), at) {
			t.Fatalf("%s: no line %q to write a briefing before", p, at)
		}
		mutant := filepath.Join(t.TempDir(), catalog.NarrativeFile)
		writeNarrative(t, mutant, strings.Replace(string(b), at, "\n    briefing: a briefing written by the mutant"+at, 1))
		if _, err := catalog.LoadNarrative(mutant); err == nil || !strings.Contains(err.Error(), "briefing is not in the schema") {
			t.Fatalf("%s with a briefing in its first entry: %v; want the schema's error", p, err)
		}
	}
}

// v18MinJourneys is the fewest journeys V18 accepts to have read (the tree has 16).
const v18MinJourneys = 16

// v18Check is V18 on the challenges directory dir: no journey.yaml of dir has a top-level
// bridge key, and the journeys read by the reader the scoreboard uses (catalog.Load and
// LoadJourneys, no story) are every journey.yaml of dir and at least v18MinJourneys. The key is
// looked for in the bytes, before and apart from the reader: since ADR-0057 addendum 19 (3) the
// reader refuses the key itself (V22), and V18 stays the second check of the tree that does not
// go through that rule (Journey.Bridge is no longer read from yaml, so a check of the read
// value would hold nothing).
func v18Check(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*", "journey.yaml"))
	if err != nil {
		return err
	}
	var with []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var top map[string]any
		if err := yaml.Unmarshal(b, &top); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if _, has := top["bridge"]; has {
			with = append(with, filepath.Base(filepath.Dir(f)))
		}
	}
	if len(with) > 0 {
		slices.Sort(with)
		return fmt.Errorf("the journey.yaml of %v has a bridge: the bridge is the story's, in stories/<id>/%s (ADR-0057 addendum 13 (1))", with, catalog.NarrativeFile)
	}
	full, err := catalog.Load(dir)
	if err != nil {
		return err
	}
	js, err := catalog.LoadJourneys(dir, full)
	if err != nil {
		return err
	}
	if len(js) < v18MinJourneys || len(js) != len(files) {
		return fmt.Errorf("read %d journeys of %d journey.yaml files; want them all, and at least %d (a scan that reads nothing must not pass)", len(js), len(files), v18MinJourneys)
	}
	return nil
}

// TestJourneys_V18_NoBridgeInTheChallenges is V18 (ADR-0057 addendum 13 (5)): no
// challenges/*/journey.yaml has a non-empty bridge. The mutants run on a copy of the tree: a
// bridge added to one journey is red, and so is a tree with one journey fewer than the floor.
func TestJourneys_V18_NoBridgeInTheChallenges(t *testing.T) {
	const real = "../../challenges"
	if err := v18Check(real); err != nil {
		t.Fatalf("V18: %v", err)
	}
	mutate := func(t *testing.T, edit func(dir string)) error {
		t.Helper()
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(real)); err != nil {
			t.Fatal(err)
		}
		if err := v18Check(dir); err != nil {
			t.Fatalf("the unmutated copy: %v", err)
		}
		edit(dir)
		return v18Check(dir)
	}
	const id = "01-initial-recon"
	t.Run("mutant: a bridge in one journey", func(t *testing.T) {
		err := mutate(t, func(dir string) {
			p := filepath.Join(dir, id, "journey.yaml")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			writeNarrative(t, p, string(b)+"\nbridge: a bridge written by the mutant\n")
		})
		if err == nil || !strings.Contains(err.Error(), "["+id+"] has a bridge") {
			t.Fatalf("err = %v; want V18 to name %s", err, id)
		}
	})
	t.Run("mutant: fewer journeys than the floor", func(t *testing.T) {
		err := mutate(t, func(dir string) {
			files, err := filepath.Glob(filepath.Join(dir, "*", "journey.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			// Remove journeys until one fewer than the floor is left; an investigate challenge's
			// journey (it has questions:) is kept, as LoadJourneys requires it.
			left := len(files)
			for _, p := range files {
				if left < v18MinJourneys {
					break
				}
				if b, err := os.ReadFile(p); err != nil || strings.Contains(string(b), "\nquestions:") {
					continue
				}
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				left--
			}
			if left != v18MinJourneys-1 {
				t.Fatalf("could not bring the copy to %d journeys", v18MinJourneys-1)
			}
		})
		if err == nil || !strings.Contains(err.Error(), "at least 16") {
			t.Fatalf("err = %v; want V18's floor", err)
		}
	})
}

// a57v22Tree writes one journey for each challenge of a catalog of one challenge of each type
// (trigger, evade, detect, investigate: invCatalog's 14-ir-demo) into a new dir and returns the
// dir, the catalog and the id of type typ, whose journey has hint inside its structured hint
// and top appended to its top level.
func a57v22Tree(t *testing.T, typ, hint, top string) (string, catalog.Catalog, string) {
	t.Helper()
	cat := invCatalog(t, invTwoQ)
	cat["01-initial-recon"] = catalog.Challenge{ID: "01-initial-recon", Type: catalog.TypeTrigger, ExpectedRules: []string{"r"}}
	cat["05-silent-search"] = catalog.Challenge{ID: "05-silent-search", Type: catalog.TypeEvade, ExpectedFlag: "FALCO{x}"}
	cat["07-detect-x"] = catalog.Challenge{ID: "07-detect-x", Type: catalog.TypeDetect}
	dir, target := t.TempDir(), ""
	for id, ch := range cat {
		h, x := "", ""
		if ch.Type == typ {
			h, x, target = hint, top, id
		}
		body := fmt.Sprintf("challengeId: %s\ntitle: a synthetic title\nhints:\n  - a legacy scalar hint\n  - {kind: command, text: a synthetic hint, ruleRefs: [r]%s}\n%s", id, h, x)
		if ch.Type == catalog.TypeInvestigate {
			body += "questions:\n  - {id: q1, prompt: first}\n  - {id: q2, prompt: second}\n"
		}
		writeJourney(t, dir, id, body)
	}
	if target == "" {
		t.Fatalf("no challenge of type %q in the catalog", typ)
	}
	return dir, cat, target
}

// TestLoadJourneys_A57V22_EveryTypeIsStrictAndRefusesABridge is ADR-0057 V22 (addendum 19 (3),
// widening ADR-0056 V25). For every type: an unknown top-level key and an unknown key in a
// mapping element of hints[] fail LoadJourneys, naming the file; `bridge` with any value (a
// text, an empty string, a null, a list) fails with the file and the reason, not as a key the
// schema merely does not know; the same tree without the key loads. The real tree's floor
// (every journey.yaml read, at least 16) is v18Check's, which reads it through LoadJourneys.
func TestLoadJourneys_A57V22_EveryTypeIsStrictAndRefusesABridge(t *testing.T) {
	bridge := []string{"bridge is not in the schema of journey.yaml", catalog.NarrativeFile, "addendum 19 (3)"}
	for _, typ := range []string{catalog.TypeTrigger, catalog.TypeEvade, catalog.TypeDetect, catalog.TypeInvestigate} {
		dir, cat, _ := a57v22Tree(t, typ, "", "")
		if js, err := catalog.LoadJourneys(dir, cat); err != nil || len(js) != 4 {
			t.Fatalf("the control tree (one journey of each type) must load all 4: %d %v", len(js), err)
		}
		for _, c := range []struct {
			name, hint, top string
			want            []string
		}{
			{"an unknown top-level key", "", "futureKey: 1\n", []string{"field futureKey not found"}},
			{"a misspelt key", "", "tagLine: a synthetic tagline\n", []string{"field tagLine not found"}},
			{"an answer-looking key", "", "answer: deadbeef\n", []string{"field answer not found"}},
			{"an unknown key in a hint", ", future: 1", "", []string{"hints[1]", "field future not found"}},
			{"a bridge", "", "bridge: a synthetic bridge\n", bridge},
			{"an empty bridge", "", "bridge: \"\"\n", bridge},
			{"a null bridge", "", "bridge:\n", bridge},
			{"a bridge that is a list", "", "bridge: [a]\n", bridge},
		} {
			t.Run(typ+": "+c.name, func(t *testing.T) {
				dir, cat, id := a57v22Tree(t, typ, c.hint, c.top)
				_, err := catalog.LoadJourneys(dir, cat)
				for _, w := range append(c.want, filepath.Join(dir, id, "journey.yaml")) {
					wantLoadError(t, err, w)
				}
			})
		}
	}
	// A journey outside the catalog (restricted out of a story) is held to it too: it is
	// parsed before the skip.
	dir, cat, _ := a57v22Tree(t, catalog.TypeTrigger, "", "")
	writeJourney(t, dir, "09-outside", "title: a synthetic title\nbridge: a synthetic bridge\n")
	_, err := catalog.LoadJourneys(dir, cat)
	for _, w := range append(bridge, filepath.Join(dir, "09-outside", "journey.yaml")) {
		wantLoadError(t, err, w)
	}
}
