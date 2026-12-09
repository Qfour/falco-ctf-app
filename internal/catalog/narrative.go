package catalog

// narrative.go loads the optional, story-owned narrative overlay
// (ADR-0014: docs/adr/0014-journey-narrative-*.md; the file keeps its pre-ADR-0057 name).
//
// The text of a challenge (title, tagline, briefing, steps, hints of
// challenges/<NN>-<slug>/journey.yaml) is the challenge's own and names no other challenge
// and no story (ADR-0057 A7). What leads from one challenge to the next is the story's: the
// story decides which challenge comes next, so the `bridge` (the pull toward the next
// challenge, shown above its briefing and in the banner when this one clears) is written in
// the story's overlay, `stories/<name>/narrative.yaml`, and nowhere in journey.yaml
// (ADR-0057 addendum 13 (1); the tree holds that, V18). A story's voice is that bridge and the
// intro and bridge of its acts (story.yaml).
//
// Schema (content contract, same governance as journey.yaml — VP approval to change; the
// final form of ADR-0057 addendum 13 (2), reached in A7 PR2b):
//
//	overrides:
//	  <challengeId>:
//	    bridge: <a non-empty sentence: this challenge's bridge in this story>
//
// The decode is strict (V19): an unknown key anywhere in the file is an error, and so is an
// entry with no bridge, an empty or blank one, or a `briefing` key. The overlay replaced the
// briefing until A7 PR2b; it now adds the bridge the challenge does not have and leaves every
// other Journey field as journey.yaml has it, so ADR-0014's "replace wholesale, no partial
// merge" holds with nothing left to merge.
//
// A story with no narrative.yaml is a no-op: LoadNarrative returns a zero-value Narrative and
// ApplyNarrativeOverrides does nothing.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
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
// An act taken with from: brings its challenges only (ADR-0057 addendum 2), and the entries of
// the overlay of the story it is taken from only when it writes narrative: inherit (addendum
// 13 (3), CheckNarrativeInherit); an override written in the overlay of the story that takes
// it replaces the inherited entry of that challenge.
func CheckNarrativeScope(ids []string, s Story) error {
	for _, id := range ids {
		if !slices.Contains(s.Challenges, id) {
			return fmt.Errorf("%s overrides %q, which is not a ranked challenge of the story %q (ADR-0055 C8)", NarrativeFile, id, s.ID)
		}
	}
	return nil
}

// CheckNarrativeInherit is the boundary rule of ADR-0057 addendum 13 (3) on s, the composition
// of d (Compose over pool and cat), with ids, the challengeIds of d's own overlay
// (NarrativeOverrideIDs). For each challenge an act that writes narrative: inherit shows: when
// the next ranked challenge ("none" after the last) differs between s and the composition of the
// story the act's from names, ids must hold it (an inherited bridge can lead elsewhere). The
// addendum names the act's last challenge; one in the middle can differ too when an earlier act
// shows a challenge of the act (shared), and is held the same way. cmd/gen-stories calls it.
func CheckNarrativeInherit(d StoryDef, s Story, ids []string, pool map[string]StoryDef, cat Catalog) error {
	if d.ID != s.ID || len(d.Acts) != len(s.Source.Acts) {
		return fmt.Errorf("story %q: the composition is not of this story", d.ID)
	}
	for i, a := range d.Acts {
		if !a.InheritsNarrative() {
			continue
		}
		from, _, err := ParseActRef(a.From)
		if err != nil {
			return fmt.Errorf("story %q: act %q: %w", d.ID, a.ID, err)
		}
		t, err := Compose(pool[from], pool, cat)
		if err != nil {
			return fmt.Errorf("story %q: act %q inherits the overlay of %q: %w", d.ID, a.ID, from, err)
		}
		for _, id := range s.Source.Acts[i].Challenges {
			here, there := nextRanked(s.Challenges, id), nextRanked(t.Challenges, id)
			if here != there && !slices.Contains(ids, id) {
				return fmt.Errorf("story %q: act %q inherits the overlay of %q, where %q is followed by %s, and here by %s: "+
					"write the entry of %q in this story's %s (ADR-0057 addendum 13 (3))", d.ID, a.ID, from, id, there, here, id, NarrativeFile)
			}
		}
	}
	return nil
}

// nextRanked is the challenge after id in order, quoted, or "none".
func nextRanked(order []string, id string) string {
	if i := slices.Index(order, id); i >= 0 && i+1 < len(order) {
		return strconv.Quote(order[i+1])
	}
	return "none"
}

// NarrativeOverride is a story's bridge of one challenge. readNarrative guarantees Bridge is
// not blank.
type NarrativeOverride struct {
	Bridge string
}

// narrativeFile and narrativeEntry are the strict-decoded shape of narrative.yaml. The
// entry's fields are yaml.Node so that an absent key (Kind 0) is told from an empty string
// and from a null.
type narrativeFile struct {
	Overrides map[string]narrativeEntry `yaml:"overrides"`
}

type narrativeEntry struct {
	Bridge yaml.Node `yaml:"bridge"`
	// Briefing is not in the schema (ADR-0057 addendum 13 (2), A7 PR2b). It is decoded only so
	// that the error names why the key is refused; any value of it, a null too, is an error.
	Briefing yaml.Node `yaml:"briefing"`
}

// Narrative is the parsed stories/<name>/narrative.yaml. A nil/empty
// Overrides map means "no overrides" (the file is absent or declares none).
type Narrative struct {
	Overrides map[string]NarrativeOverride
}

// LoadNarrative reads stories/<name>/narrative.yaml. A missing file is not
// an error — narrative overlays are optional, and most stories (today: all
// of them) will not have one. A malformed file IS an error (content mistake,
// same fail-loud posture as LoadStory/LoadJourneys for parse failures).
func LoadNarrative(path string) (Narrative, error) {
	return readNarrative(path)
}

// readNarrative is the read and the parse of LoadNarrative, shared with NarrativeOverrideIDs.
// It reads the file as the other source files of a story directory are read: a regular file
// (a symlink is refused, readRegular), exactly one document with no anchor, alias or merge key
// (sourceDocument), then KnownFields(true) (decodeStrictBytes), which is what a story.yaml gets
// (decodeSource). The one difference is a file that holds no document (empty, or only comments):
// that is no override, as it was before the decode became strict (ADR-0057 addendum 13 (2)).
func readNarrative(path string) (Narrative, error) {
	data, err := readRegular(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Narrative{}, nil
		}
		return Narrative{}, fmt.Errorf("read narrative: %w", err)
	}
	var probe yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&probe); errors.Is(err, io.EOF) {
		return Narrative{}, nil
	}
	if _, err := sourceDocument(data); err != nil {
		return Narrative{}, fmt.Errorf("parse narrative %q: %w", path, err)
	}
	var f narrativeFile
	if err := decodeStrictBytes(data, &f); err != nil {
		return Narrative{}, fmt.Errorf("parse narrative %q: %w", path, err)
	}
	if f.Overrides == nil {
		return Narrative{}, nil
	}
	n := Narrative{Overrides: make(map[string]NarrativeOverride, len(f.Overrides))}
	for _, id := range slices.Sorted(maps.Keys(f.Overrides)) {
		e := f.Overrides[id]
		fail := func(format string, a ...any) error {
			return fmt.Errorf("narrative %q: overrides.%s %s", path, id, fmt.Sprintf(format, a...))
		}
		if e.Briefing.Kind != 0 {
			return Narrative{}, fail("has a briefing (line %d): briefing is not in the schema of %s (ADR-0057 addendum 13 (2)); "+
				"the challenge's briefing is its journey.yaml's, and the entry holds the bridge only", e.Briefing.Line, NarrativeFile)
		}
		bridge, hasBridge, err := narrativeText(e.Bridge)
		if err != nil {
			return Narrative{}, fail("bridge: %v", err)
		}
		if !hasBridge {
			return Narrative{}, fail("has no bridge (ADR-0057 addendum 13 (2): an entry is a non-empty bridge)")
		}
		if strings.TrimSpace(bridge) == "" {
			return Narrative{}, fail("has an empty bridge (ADR-0057 addendum 13 (2): an entry is a non-empty bridge)")
		}
		n.Overrides[id] = NarrativeOverride{Bridge: bridge}
	}
	return n, nil
}

// narrativeText is the string of a bridge node: ("", false) when the key is absent (the zero
// Node), ("", true) for a null, the scalar's text otherwise; a mapping or a sequence is an
// error.
func narrativeText(n yaml.Node) (text string, present bool, err error) {
	switch {
	case n.Kind == 0:
		return "", false, nil
	case n.Kind != yaml.ScalarNode:
		return "", true, fmt.Errorf("line %d: want a string", n.Line)
	case n.ShortTag() == "!!null":
		return "", true, nil
	}
	return n.Value, true, nil
}

// ApplyNarrativeOverrides sets the bridge of each journey named in n.Overrides, mutating j in
// place; no other field of the journey is touched.
// Journeys not named in n.Overrides are left completely untouched — this is what guarantees zero behavior change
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
		existing.Bridge = ov.Bridge
		j[id] = existing
	}
	return nil
}
