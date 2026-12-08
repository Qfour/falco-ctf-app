package catalog

// hintinputs.go is the ONE reader of what a participant is shown of a scope's journeys and
// rules (ADR-0056 A4e-2c, V89): the journeys of the scope (LoadJourneys), the story's
// narrative overrides applied to them (LoadNarrative and ApplyNarrativeOverrides, ADR-0014, with
// the entries an act inherits, ADR-0057 addendum 13 (3)), and the excerpts of the Falco rules
// (LoadRuleExcerpts). Three callers read them through
// LoadHintInputs and through nothing else:
//
//   - the scoreboard's start-up (cmd/scoreboard/main.go), which shows what it returns;
//   - the event validator (internal/edition/checkevent.go, hintInputs), whose B5 holds the
//     bundles to the hints and the free texts built from what it returns;
//   - the hint-leak tests of the real tree (internal/hintleak/content_test.go).
//
// So what B5 checks is what the server shows: an override that the server applies cannot be
// missing from what B5 is given. The overrides are applied here and nowhere else, in a test
// either (hintinputs_source_test.go). The callers that read the journeys or the rule excerpts
// alone, with no override (the e2e harness's seed and a few tests that build no hint and no
// free text), are not this function's business.

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
)

// HintInputsStage names the step of LoadHintInputs that failed.
type HintInputsStage string

// The steps of LoadHintInputs, in the order it runs them. The value is the prefix of
// HintInputsError's message.
const (
	HintStageJourneys           HintInputsStage = "journeys"
	HintStageNarrative          HintInputsStage = "narrative"
	HintStageNarrativeOverrides HintInputsStage = "narrative overrides"
	HintStageRuleExcerpts       HintInputsStage = "rule excerpts"
)

// HintInputsError is the error of LoadHintInputs: the step that failed, the path that step
// read (the challenges directory for the journeys and the rule excerpts, the narrative file
// for the two narrative steps), and the loader's own error, unchanged, as the cause. A caller
// that logs the failure can name the step and the file without parsing a message.
type HintInputsError struct {
	Stage HintInputsStage
	Path  string
	Err   error
}

func (e *HintInputsError) Error() string { return string(e.Stage) + ": " + e.Err.Error() }

func (e *HintInputsError) Unwrap() error { return e.Err }

// HintInputs is what LoadHintInputs read for a scope.
type HintInputs struct {
	// Journeys are the journeys of the scope, with the story's narrative overrides applied:
	// what the participant is shown.
	Journeys Journeys
	// Excerpts are the excerpts of the Falco rules of the scope (the Story tab's panel).
	Excerpts FalcoRuleExcerpts
	// NarrativeFile is the narrative file that was looked for, beside the story file; it
	// is "" when there is no story (the full catalog), and then nothing was overridden.
	NarrativeFile string
	// Overridden are the ids of the challenges whose briefing the narrative replaced (the
	// entry has a briefing key; its bridge was replaced with it), in byte order. It is
	// what the hint-leak oracle reads: a replaced briefing is no longer free text. An entry
	// without a briefing is not here.
	Overridden []string
	// BridgeOverridden are the ids of the challenges whose bridge alone the narrative replaced
	// (the entry has no briefing key; the briefing is the journey's), in byte order. Disjoint
	// from Overridden: the two together are every id the narrative names.
	BridgeOverridden []string
}

// narrativeFileOf is stories/<name>/narrative.yaml, beside the story file.
func narrativeFileOf(storyFile string) string {
	return filepath.Join(filepath.Dir(storyFile), "narrative.yaml")
}

// inheritedNarrative is the overlay entries the story at storyFile takes over (ADR-0057
// addendum 13 (3)): per act of its story.yaml that writes narrative: inherit, the entries of the
// challenges the act shows (source.acts[].challenges: not a shared one an earlier act shows) in
// the narrative.yaml of the story its from names, beside the story's own directory. A missing
// from story is an error. path names the file a failure read. A story file with no story.yaml
// beside it inherits nothing: LoadStory refuses that story, and the scoreboard and the
// validator load it (LoadScored) first; the tests of the overlay alone give no source.
func inheritedNarrative(storyFile string) (n Narrative, path string, err error) {
	defFile := filepath.Join(filepath.Dir(storyFile), StoryDefFile)
	if ok, err := regularFile(defFile); err != nil || !ok {
		return Narrative{}, defFile, err
	}
	s, def, err := loadStoryAndDef(storyFile)
	if err != nil {
		return Narrative{}, storyFile, err
	}
	for i, a := range def.Acts {
		if !a.InheritsNarrative() {
			continue
		}
		from, _, err := ParseActRef(a.From)
		if err != nil {
			return Narrative{}, defFile, err
		}
		dir := filepath.Join(filepath.Dir(filepath.Dir(storyFile)), from)
		if _, err := LoadStoryDefDir(dir); err != nil {
			return Narrative{}, dir, fmt.Errorf("act %q inherits the overlay of %q: %w", a.ID, from, err)
		}
		file := filepath.Join(dir, NarrativeFile)
		src, err := readNarrative(file)
		if err != nil {
			return Narrative{}, file, err
		}
		for _, id := range s.Source.Acts[i].Challenges {
			if ov, ok := src.Overrides[id]; ok {
				if n.Overrides == nil {
					n.Overrides = map[string]NarrativeOverride{}
				}
				n.Overrides[id] = ov
			}
		}
	}
	return n, "", nil
}

// LoadHintInputs reads the journeys of cat from challengesDir, applies the narrative overrides
// of the story (the narrative.yaml beside storyFile, over the entries its acts inherit with
// narrative: inherit, inheritedNarrative; storyFile "" is the full catalog, which has no
// narrative, and an absent narrative file is no override) and reads the excerpts
// of the Falco rules of cat, in that order, and stops at the first step that fails, with a
// *HintInputsError that names the step and the path it read.
func LoadHintInputs(challengesDir, storyFile string, cat Catalog) (HintInputs, error) {
	journeys, err := LoadJourneys(challengesDir, cat)
	if err != nil {
		return HintInputs{}, &HintInputsError{Stage: HintStageJourneys, Path: challengesDir, Err: err}
	}
	out := HintInputs{Journeys: journeys}
	if storyFile != "" {
		out.NarrativeFile = narrativeFileOf(storyFile)
		narrative, err := LoadNarrative(out.NarrativeFile)
		if err != nil {
			return HintInputs{}, &HintInputsError{Stage: HintStageNarrative, Path: out.NarrativeFile, Err: err}
		}
		inherited, path, err := inheritedNarrative(storyFile)
		if err != nil {
			return HintInputs{}, &HintInputsError{Stage: HintStageNarrative, Path: path, Err: err}
		}
		// The story's own entry of a challenge replaces the inherited one as a whole (no field
		// merge, ADR-0014).
		if len(inherited.Overrides) > 0 {
			maps.Copy(inherited.Overrides, narrative.Overrides)
			narrative = inherited
		}
		if err := ApplyNarrativeOverrides(journeys, narrative); err != nil {
			return HintInputs{}, &HintInputsError{Stage: HintStageNarrativeOverrides, Path: out.NarrativeFile, Err: err}
		}
		for id, ov := range narrative.Overrides {
			if ov.BridgeOnly {
				out.BridgeOverridden = append(out.BridgeOverridden, id)
			} else {
				out.Overridden = append(out.Overridden, id)
			}
		}
		slices.Sort(out.Overridden)
		slices.Sort(out.BridgeOverridden)
	}
	excerpts, err := LoadRuleExcerpts(challengesDir, cat)
	if err != nil {
		return HintInputs{}, &HintInputsError{Stage: HintStageRuleExcerpts, Path: challengesDir, Err: err}
	}
	out.Excerpts = excerpts
	return out, nil
}
