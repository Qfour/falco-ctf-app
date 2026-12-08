package catalog

// narrative.go loads the optional, story-owned narrative overlay
// (ADR-0014: docs/adr/0014-journey-narrative-*.md; the file keeps its pre-ADR-0057 name).
//
// Problem this solves: challenges/<NN>-<slug>/journey.yaml's `briefing`/
// `bridge` are content contract fields (see journey.go's schema comment) that
// were authored assuming the single 01-10 killchain (story
// `nimbusbreach-full`). They directly reference other mission numbers (e.g.
// 03's briefing says "Mission 02 で..."). A story that selects a different
// subset/order (e.g. `tutorial-intro`: 00,01,03 — no 02) inherits those
// references verbatim and the narrative contradicts itself.
//
// Fix (ADR-0014 Option 2): a story may ship
// `stories/<name>/narrative.yaml` with a challengeId -> {briefing, bridge}
// map. If a challengeId appears here, it REPLACES that mission's
// briefing/bridge from journey.yaml wholesale — never a field-by-field merge
// with the challenge-local fallback (ADR-0014 Consequences: "静かな部分マージは
// 禁止"). All other Journey fields (title/tagline/steps/hints/docsUrl) still
// come from journey.yaml; narrative.yaml only ever speaks about the two
// fields that carry inter-mission references.
//
// No narrative.yaml (the common case today — neither nimbusbreach-full nor
// tutorial-intro ships one) is a no-op: LoadNarrative returns a zero-value
// Narrative and ApplyNarrativeOverrides does nothing, so existing story
// behavior is byte-for-byte unchanged.
//
// Schema (content contract, same governance as journey.yaml — VP approval to
// change):
//
//	overrides:
//	  <challengeId>:
//	    briefing: <replaces this mission's journey.yaml briefing entirely>
//	    bridge:   <replaces this mission's journey.yaml bridge entirely>
//
// Transition (ADR-0057 addendum 13 (2), A7 PR0b-1): an entry has one of two shapes. An
// entry with a `briefing` key is the meaning above (the pair is replaced, an omitted bridge
// is empty). An entry without one replaces the bridge only and leaves the briefing alone, and
// its bridge must then be a non-empty sentence. An entry with neither key is an error, and so
// is an unknown key anywhere in the file (the decode is strict). The final form, bridge only,
// is reached when the briefing key is removed from the schema (A7 PR2b).

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

// NarrativeFile is the name of the overlay of a story directory.
const NarrativeFile = "narrative.yaml"

// NarrativeOverrideIDs is the challengeIds the overlay at path overrides, sorted, and nothing
// else: the override texts are not returned, and nothing is applied. It is the generator's
// reader for CheckNarrativeScope. Reading the overrides in order to apply them stays
// LoadHintInputs's alone (ADR-0056 V89: LoadNarrative and ApplyNarrativeOverrides are called
// there only); this function parses the file the same way (readNarrative), so the two cannot
// read one file two ways. A missing file is no override.
func NarrativeOverrideIDs(path string) ([]string, error) {
	n, err := readNarrative(path)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(n.Overrides)), nil
}

// CheckNarrativeScope is ADR-0055 C8 for the overlay (kept by ADR-0057 D3, overlay =
// "Story > challenge"): every challengeId the overlay overrides (ids, NarrativeOverrideIDs)
// is a ranked challenge of s, the composition of the story whose directory holds the overlay.
// The scoreboard refuses the same at its start (ApplyNarrativeOverrides on the journeys of
// the scored catalog); the generator checks it before a file is written, so a stale overlay
// is red in CI first.
//
// An act taken with from: brings its challenges only (ADR-0057 addendum 2): the overlay of
// the story it is taken from is not read for the story that takes it, and an override for
// one of those challenges is written in the overlay of the story that takes it.
func CheckNarrativeScope(ids []string, s Story) error {
	for _, id := range ids {
		if !slices.Contains(s.Challenges, id) {
			return fmt.Errorf("%s overrides %q, which is not a ranked challenge of the story %q (ADR-0055 C8)", NarrativeFile, id, s.ID)
		}
	}
	return nil
}

// NarrativeOverride replaces a Journey's briefing/bridge pair, or (BridgeOnly) the bridge
// alone. In the pair form both fields are always applied together (no partial merge) — an
// override that omits `bridge` sets it to "" (no teaser for that mission in this story), it
// does NOT fall back to the challenge-local bridge. The zero value of BridgeOnly is the pair
// form, so an entry built without it keeps the meaning it had before addendum 13.
type NarrativeOverride struct {
	Briefing string
	Bridge   string
	// BridgeOnly is true for an entry that had no `briefing` key: it replaces the bridge and
	// does not touch the briefing. readNarrative guarantees its Bridge is not empty.
	BridgeOnly bool
}

// narrativeFile and narrativeEntry are the strict-decoded shape of narrative.yaml. The
// entry's fields are pointers so that an absent key is told from an empty one.
type narrativeFile struct {
	Overrides map[string]narrativeEntry `yaml:"overrides"`
}

type narrativeEntry struct {
	Briefing *string `yaml:"briefing"`
	Bridge   *string `yaml:"bridge"`
}

// Narrative is the parsed stories/<name>/narrative.yaml. A nil/empty
// Overrides map means "no overrides" (the file is absent or declares none).
type Narrative struct {
	Overrides map[string]NarrativeOverride `yaml:"overrides"`
}

// LoadNarrative reads stories/<name>/narrative.yaml. A missing file is not
// an error — narrative overlays are optional, and most stories (today: all
// of them) will not have one. A malformed file IS an error (content mistake,
// same fail-loud posture as LoadStory/LoadJourneys for parse failures).
func LoadNarrative(path string) (Narrative, error) {
	return readNarrative(path)
}

// readNarrative is the read and the parse of LoadNarrative, shared with NarrativeOverrideIDs.
func readNarrative(path string) (Narrative, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Narrative{}, nil
		}
		return Narrative{}, fmt.Errorf("read narrative %q: %w", path, err)
	}
	// Strict (KnownFields): an unknown key is an error, where yaml.Unmarshal dropped it
	// silently (ADR-0057 addendum 13 (2)). An empty file is no override, as before.
	var f narrativeFile
	if err := decodeStrictBytes(data, &f); err != nil && !errors.Is(err, io.EOF) {
		return Narrative{}, fmt.Errorf("parse narrative %q: %w", path, err)
	}
	if f.Overrides == nil {
		return Narrative{}, nil
	}
	n := Narrative{Overrides: make(map[string]NarrativeOverride, len(f.Overrides))}
	for _, id := range slices.Sorted(maps.Keys(f.Overrides)) {
		e := f.Overrides[id]
		switch {
		case e.Briefing != nil:
			ov := NarrativeOverride{Briefing: *e.Briefing}
			if e.Bridge != nil {
				ov.Bridge = *e.Bridge
			}
			n.Overrides[id] = ov
		case e.Bridge == nil:
			return Narrative{}, fmt.Errorf("narrative %q: overrides.%s has neither briefing nor bridge", path, id)
		case strings.TrimSpace(*e.Bridge) == "":
			return Narrative{}, fmt.Errorf("narrative %q: overrides.%s has no briefing, so it replaces the bridge only, and its bridge is empty", path, id)
		default:
			n.Overrides[id] = NarrativeOverride{Bridge: *e.Bridge, BridgeOnly: true}
		}
	}
	return n, nil
}

// ApplyNarrativeOverrides replaces the briefing/bridge of each journey named
// in n.Overrides (the bridge alone for a BridgeOnly entry), mutating j in place. Journeys not named in n.Overrides are
// left completely untouched — this is what guarantees zero behavior change
// for stories with no narrative.yaml (n.Overrides is nil, the loop body
// never runs).
//
// Fail-loud: an override naming a challengeId that has no entry in j (either
// because no such challenge/journey exists at all, or because it was
// restricted out of the active story's catalog before LoadJourneys ran)
// is an error. This mirrors Catalog.Restrict's "story references unknown
// challenge" posture — an orphan override is a content mistake (typo, or a
// leftover override for a mission the story no longer includes) that must
// not be silently dropped, matching the existing "orphan journey is loud"
// philosophy in journey.go.
func ApplyNarrativeOverrides(j Journeys, n Narrative) error {
	for id, ov := range n.Overrides {
		existing, ok := j[id]
		if !ok {
			return fmt.Errorf("narrative override references unknown or out-of-story challengeId %q", id)
		}
		if !ov.BridgeOnly {
			existing.Briefing = ov.Briefing
		}
		existing.Bridge = ov.Bridge
		j[id] = existing
	}
	return nil
}
