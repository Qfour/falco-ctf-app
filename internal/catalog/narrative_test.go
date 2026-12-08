package catalog_test

import (
	"os"
	"path/filepath"
	"reflect"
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

// TestNimbusbreachFullNarrative_RestoresMission02Callback is the P27-2
// successor to the original ADR-0014 Verification item 3 proof. It reads the
// REAL challenges/ and stories/ trees (not fixtures) and confirms the
// post-neutralization state:
//
//   - challenges/03-stealth-read/journey.yaml's challenge-local briefing
//     (the fallback every story without an override sees) no longer
//     contains a "Mission 02" reference — content-engineer's P27-2
//     neutralization pass rewrote it to a technique-name reference instead,
//     so it no longer contradicts stories that skip mission 02,
//   - story `tutorial-intro` (00, 01, 03 — no 02), which still ships
//     stories/tutorial-intro/narrative.yaml (now kept for its `bridge: ""`
//     clear rather than to fix a briefing contradiction — see that file's
//     header comment), sees no "Mission 02" reference either, once main.go's
//     wiring (LoadStory -> Restrict -> LoadHintInputs, which reads the
//     journeys and applies the narrative) is replayed end-to-end, and
//   - story `nimbusbreach-full`, which as of P27-2 ships its own
//     stories/nimbusbreach-full/narrative.yaml, uses the ADR-0014
//     mechanism in the opposite direction from tutorial-intro: it restores
//     the "Mission 02" callback into 03's briefing for this story only,
//     because the full 01->10 order it runs makes that callback true rather
//     than contradictory. This is what keeps nimbusbreach-full's narrative
//     from losing punch to the neutralization (ADR-0014 Consequences).
func TestNimbusbreachFullNarrative_RestoresMission02Callback(t *testing.T) {
	// The callback to 02 as the overlay writes it, without the display word for a
	// challenge (that word may change; the reference to 02 is what is pinned).
	const mission02Ref = "02 で正面から"

	loadStoryJourneys := func(storyPath string) catalog.Journeys {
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
		return shown.Journeys
	}

	// Sanity check the premise: the challenge-local fallback (as loaded with
	// no restriction/override at all) must NOT contain the "Mission 02"
	// reference — P27-2's neutralization pass removed it from
	// challenges/03-stealth-read/journey.yaml directly. If a future change
	// reintroduces a direct mission-number reference in the fallback, this
	// assertion (not the override behavior below) is the one that should go
	// red first, since it would reopen the contradiction ADR-0014/P27-2 both
	// exist to prevent for stories that skip mission 02.
	full, err := catalog.Load("../../challenges")
	if err != nil {
		t.Fatalf("Load real challenges: %v", err)
	}
	baseline, err := catalog.LoadJourneys("../../challenges", full)
	if err != nil {
		t.Fatalf("LoadJourneys baseline: %v", err)
	}
	if strings.Contains(baseline["03-stealth-read"].Briefing, mission02Ref) {
		t.Fatalf("premise broken: challenges/03-stealth-read/journey.yaml still contains %q; "+
			"P27-2 neutralization of the challenge-local fallback needs re-validating", mission02Ref)
	}

	tutorial := loadStoryJourneys("../../stories/tutorial-intro/story.gen.yaml")
	if strings.Contains(tutorial["03-stealth-read"].Briefing, mission02Ref) {
		t.Fatalf("tutorial-intro must not surface a Mission 02 reference (it never runs mission 02); got briefing: %q",
			tutorial["03-stealth-read"].Briefing)
	}

	full1010 := loadStoryJourneys("../../stories/nimbusbreach-full/story.gen.yaml")
	if !strings.Contains(full1010["03-stealth-read"].Briefing, mission02Ref) {
		t.Fatalf("nimbusbreach-full ships stories/nimbusbreach-full/narrative.yaml to restore the "+
			"Mission 02 callback for its own full 01->10 order; got: %q",
			full1010["03-stealth-read"].Briefing)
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
