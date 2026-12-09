package catalog_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

func writeNarrative(t *testing.T, path, yaml string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestApplyNarrativeOverrides_ReplacesLocalWholesale proves the ADR-0014
// invariant: when an override exists for a challengeId, the challenge-local
// briefing/bridge is completely ignored (not merged field-by-field) and
// replaced by the override's values.
func TestApplyNarrativeOverrides_ReplacesLocalWholesale(t *testing.T) {
	dir := t.TempDir()
	writeJourney(t, dir, "03-stealth-read", `
challengeId: 03-stealth-read
title: 静かな読み取り
tagline: obj
briefing: "Mission 02 の前提が入った課題ローカルの文章"
bridge: "次は 04 だ、という課題ローカルの予告"
`)
	cat := catalog.Catalog{
		"03-stealth-read": {ID: "03-stealth-read", Type: "evade", ExpectedFlag: "FALCO{x}"},
	}
	js, err := catalog.LoadJourneys(dir, cat)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}

	n := catalog.Narrative{
		Overrides: map[string]catalog.NarrativeOverride{
			"03-stealth-read": {
				Briefing: "オーバーライド後の中立ブリーフィング",
				Bridge:   "オーバーライド後のブリッジ",
			},
		},
	}
	if err := catalog.ApplyNarrativeOverrides(js, n); err != nil {
		t.Fatalf("ApplyNarrativeOverrides: %v", err)
	}

	got := js["03-stealth-read"]
	if got.Briefing != "オーバーライド後の中立ブリーフィング" {
		t.Fatalf("briefing not replaced: %+v", got)
	}
	if got.Bridge != "オーバーライド後のブリッジ" {
		t.Fatalf("bridge not replaced: %+v", got)
	}
	if strings.Contains(got.Briefing, "Mission 02") || strings.Contains(got.Bridge, "04") {
		t.Fatalf("challenge-local text leaked through override: %+v", got)
	}
	// Fields the override doesn't own must be untouched.
	if got.Title != "静かな読み取り" || got.Tagline != "obj" {
		t.Fatalf("non-overlay fields must survive untouched: %+v", got)
	}
}

// TestApplyNarrativeOverrides_OmittedBridgeIsClearedNotFallback proves the
// "no silent partial merge" invariant from the opposite angle: an override
// entry that only sets briefing (bridge omitted, defaults to "") must NOT
// fall back to the challenge-local bridge — it must clear it, because the
// pair is replaced together.
func TestApplyNarrativeOverrides_OmittedBridgeIsClearedNotFallback(t *testing.T) {
	dir := t.TempDir()
	writeJourney(t, dir, "03-stealth-read", `
challengeId: 03-stealth-read
title: t
briefing: "local briefing"
bridge: "local bridge that must not survive"
`)
	cat := catalog.Catalog{
		"03-stealth-read": {ID: "03-stealth-read", Type: "evade", ExpectedFlag: "FALCO{x}"},
	}
	js, err := catalog.LoadJourneys(dir, cat)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}

	n := catalog.Narrative{
		Overrides: map[string]catalog.NarrativeOverride{
			"03-stealth-read": {Briefing: "override briefing only"},
		},
	}
	if err := catalog.ApplyNarrativeOverrides(js, n); err != nil {
		t.Fatalf("ApplyNarrativeOverrides: %v", err)
	}
	got := js["03-stealth-read"]
	if got.Bridge != "" {
		t.Fatalf("omitted bridge in override must clear, not fall back to local: got %q", got.Bridge)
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
bridge: "次は 04 だ。"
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
	if len(shown.Overridden) != 0 {
		t.Fatalf("no narrative.yaml, yet overridden: %v", shown.Overridden)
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
			"99-ghost": {Briefing: "no such mission"},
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
			"02-credential-files": {Briefing: "leftover override for a mission not in this story"},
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
//     challenge's own briefing: no overlay replaces a briefing any more (a story's voice is
//     its bridge and its act intros, addendum 13 (1)), so LoadHintInputs reports no replaced
//     briefing for any story. main.go's wiring (LoadStory -> Restrict -> LoadHintInputs,
//     which reads the journeys and applies the narrative) is replayed end-to-end.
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
		if len(shown.Overridden) != 0 {
			t.Errorf("%s: the narrative replaces the briefing of %v; a story's voice is its bridge (ADR-0057 addendum 13 (1))", storyPath, shown.Overridden)
		}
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

// narrativeChallenges writes two journeys with a local briefing and bridge, for the
// ADR-0057 addendum 13 (2) tests below, and returns the challenges dir.
func narrativeChallenges(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeJourney(t, dir, "01-initial-recon", `
challengeId: 01-initial-recon
title: t1
briefing: "local briefing 01"
bridge: "local bridge 01"
`)
	writeJourney(t, dir, "03-stealth-read", `
challengeId: 03-stealth-read
title: t3
briefing: "local briefing 03"
bridge: "local bridge 03"
`)
	return dir
}

// TestLoadNarrative_EntryShapes: an entry with a briefing key is the pair (an omitted bridge is
// empty, as before addendum 13); an entry without one is bridge-only.
func TestLoadNarrative_EntryShapes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "narrative.yaml")
	writeNarrative(t, p, `overrides:
  01-initial-recon:
    briefing: story briefing 01
    bridge: story bridge 01
  02-credential-files:
    briefing: story briefing 02
  03-stealth-read:
    bridge: story bridge 03
`)
	n, err := catalog.LoadNarrative(p)
	if err != nil {
		t.Fatalf("LoadNarrative: %v", err)
	}
	want := map[string]catalog.NarrativeOverride{
		"01-initial-recon":    {Briefing: "story briefing 01", Bridge: "story bridge 01"},
		"02-credential-files": {Briefing: "story briefing 02"},
		"03-stealth-read":     {Bridge: "story bridge 03", BridgeOnly: true},
	}
	if !reflect.DeepEqual(n.Overrides, want) {
		t.Fatalf("overrides:\n got %+v\nwant %+v", n.Overrides, want)
	}
}

// TestApplyNarrativeOverrides_BridgeOnlyKeepsBriefing: a bridge-only entry replaces the bridge
// and leaves the journey's briefing as it was (ADR-0057 addendum 13 (2), transition).
func TestApplyNarrativeOverrides_BridgeOnlyKeepsBriefing(t *testing.T) {
	js, err := catalog.LoadJourneys(narrativeChallenges(t), narrativeCatalog)
	if err != nil {
		t.Fatalf("LoadJourneys: %v", err)
	}
	n := catalog.Narrative{Overrides: map[string]catalog.NarrativeOverride{
		"03-stealth-read": {Bridge: "story bridge 03", BridgeOnly: true},
	}}
	if err := catalog.ApplyNarrativeOverrides(js, n); err != nil {
		t.Fatalf("ApplyNarrativeOverrides: %v", err)
	}
	got := js["03-stealth-read"]
	if got.Briefing != "local briefing 03" {
		t.Fatalf("a bridge-only entry must leave the briefing alone: %+v", got)
	}
	if got.Bridge != "story bridge 03" {
		t.Fatalf("a bridge-only entry must replace the bridge: %+v", got)
	}
	if other := js["01-initial-recon"]; other.Briefing != "local briefing 01" || other.Bridge != "local bridge 01" {
		t.Fatalf("a challenge with no entry must be untouched: %+v", other)
	}
}

// TestLoadHintInputs_MixedEntryShapesInOneNarrative: the two shapes in one narrative.yaml, read
// and applied by the one reader, each keep their own meaning; an unchanged pair-shaped file
// gives the journeys it always gave.
func TestLoadHintInputs_MixedEntryShapesInOneNarrative(t *testing.T) {
	challenges := narrativeChallenges(t)
	storyDir := t.TempDir()
	writeNarrative(t, filepath.Join(storyDir, "narrative.yaml"), `overrides:
  01-initial-recon:
    briefing: story briefing 01
    bridge: story bridge 01
  03-stealth-read:
    bridge: story bridge 03
`)
	shown, err := catalog.LoadHintInputs(challenges, filepath.Join(storyDir, "story.gen.yaml"), narrativeCatalog)
	if err != nil {
		t.Fatalf("LoadHintInputs: %v", err)
	}
	if got := shown.Journeys["01-initial-recon"]; got.Briefing != "story briefing 01" || got.Bridge != "story bridge 01" {
		t.Fatalf("the briefing-shaped entry must replace the pair: %+v", got)
	}
	if got := shown.Journeys["03-stealth-read"]; got.Briefing != "local briefing 03" || got.Bridge != "story bridge 03" {
		t.Fatalf("the bridge-only entry must replace the bridge alone: %+v", got)
	}
	// Overridden keeps its meaning (a replaced briefing: the hint-leak oracle reads it); the
	// bridge-only entry is in BridgeOverridden and not in Overridden.
	if want := []string{"01-initial-recon"}; !reflect.DeepEqual(shown.Overridden, want) {
		t.Fatalf("Overridden = %v, want %v (a bridge-only entry does not replace the briefing)", shown.Overridden, want)
	}
	if want := []string{"03-stealth-read"}; !reflect.DeepEqual(shown.BridgeOverridden, want) {
		t.Fatalf("BridgeOverridden = %v, want %v", shown.BridgeOverridden, want)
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

// TestLoadNarrative_InvalidFilesFailLoud: the strict decode and the entry shape checks. Each
// error names the file and the challengeId of the entry (which Story is the file's dir).
func TestLoadNarrative_InvalidFilesFailLoud(t *testing.T) {
	cases := []struct {
		name, yaml, wantInErr string
	}{
		{"bridge-only entry with an empty bridge", "overrides:\n  03-stealth-read:\n    bridge: \"\"\n", "03-stealth-read"},
		{"bridge-only entry with a blank bridge", "overrides:\n  03-stealth-read:\n    bridge: \"  \"\n", "03-stealth-read"},
		{"bridge-only entry with a null bridge", "overrides:\n  03-stealth-read:\n    bridge:\n", "03-stealth-read"},
		{"entry with a null briefing", "overrides:\n  03-stealth-read:\n    briefing:\n    bridge: b\n", "briefing is null"},
		{"entry with a bridge that is a list", "overrides:\n  03-stealth-read:\n    briefing: b\n    bridge: [a]\n", "bridge: line"},
		{"entry with neither briefing nor bridge", "overrides:\n  03-stealth-read: {}\n", "03-stealth-read"},
		{"unknown key in an entry", "overrides:\n  03-stealth-read:\n    briefing: b\n    lead: x\n", "lead"},
		{"unknown key in a bridge-only entry", "overrides:\n  03-stealth-read:\n    bridge: b\n    brige: typo\n", "brige"},
		{"unknown top-level key", "overrides:\n  03-stealth-read:\n    bridge: b\nextra: 1\n", "extra"},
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

// v18MinJourneys is the fewest journeys V18 accepts to have read (the tree has 16).
const v18MinJourneys = 16

// v18Check is V18 on the challenges directory dir: the journeys read by the reader the
// scoreboard uses (catalog.Load and LoadJourneys, no story) are every journey.yaml of dir and at
// least v18MinJourneys, and none has a non-blank bridge.
func v18Check(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*", "journey.yaml"))
	if err != nil {
		return err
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
	var with []string
	for id, j := range js {
		if strings.TrimSpace(j.Bridge) != "" {
			with = append(with, id)
		}
	}
	if len(with) > 0 {
		slices.Sort(with)
		return fmt.Errorf("the journey.yaml of %v has a bridge: the bridge is the story's, in stories/<id>/%s (ADR-0057 addendum 13 (1))", with, catalog.NarrativeFile)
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
