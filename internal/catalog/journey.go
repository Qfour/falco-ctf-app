package catalog

// journey.go loads the game-style mission narrative for the /journey UI from
// `challenges/<NN>-<slug>/journey.yaml`. This is participant-facing *content*
// only — it never influences scoring. A challenge with no journey.yaml simply
// has no journey entry, and the UI degrades gracefully ("ブリーフィング準備中").
//
// Schema (content contract — changing it requires VP approval):
//
//	challengeId: <must equal the challenge's catalog id>
//	title:       <optional; non-empty when written. The card's title is the name: a row
//	             and a detail with no journey title show the card's (ADR-0057 addendum 19 (5))>
//	tagline:     <one-line objective>
//	briefing:    <2-4 sentence intro narrative>
//	steps:
//	  - label:   <short heading>
//	    detail:  <guidance; may include commands>
//	hints:
//	  - <staged hint; 1 -> N approaches the answer>
//	    # OR the structured (unified hints Phase 1) form:
//	  - kind: rule | command | solution
//	    text: <staged hint; 1 -> N approaches the answer>
//	    ruleRefs: [<Falco rule name>, ...]      # optional, omit for "no link"
//	    cheatsheetRef: <cheatsheet anchor/id>    # optional, omit for "no link"
//	docsUrl:     </missions/<NN>-<slug>/>
//
// Every type's top level and every mapping element of hints[] are read strictly: a key not
// above is an error (ADR-0057 addendum 19 (3), V22; it widens ADR-0056 V25 from the
// investigate type to all of them).
//
// bridge is not a key of journey.yaml: the reader refuses it with any value (V22). The pull
// toward the next challenge is the story's (stories/<id>/narrative.yaml; ADR-0057 addendum
// 13 (1), 19 (3)). Journey.Bridge carries the story's bridge to the API; only
// ApplyNarrativeOverrides sets it.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// JourneyStep is one guided step of a mission. `label` is a short heading;
// `detail` is the how-to (commands allowed).
type JourneyStep struct {
	Label  string `yaml:"label" json:"label"`
	Detail string `yaml:"detail" json:"detail"`
}

// JourneyHint is one staged hint (unified hints Phase 1: Hint1=Rule+link /
// Hint2=Command+link / Hint3=想定解). `Kind` is a display label only — it does
// NOT change the HINT1/HINT2/HINT3 point-cost tier, which stays keyed to the
// hint's 1-based array index (internal/scoreboard/scoring/points.go is
// unmodified by this type). `RuleRefs` names Falco rules from THIS mission's
// rule.yaml/falco-rule.yaml (portal renders them as links); `CheatsheetRef`
// points at a command cheatsheet entry. Both are optional — omitted means "no
// link", not an error.
type JourneyHint struct {
	Kind          string   `yaml:"kind" json:"kind"`
	Text          string   `yaml:"text" json:"text"`
	RuleRefs      []string `yaml:"ruleRefs,omitempty" json:"ruleRefs,omitempty"`
	CheatsheetRef string   `yaml:"cheatsheetRef,omitempty" json:"cheatsheetRef,omitempty"`
}

// hintKindForIndex infers a Kind for a legacy scalar-string hint from its
// 0-based position in the array, mirroring the historical HINT1/HINT2/HINT3
// staging: the 1st hint nudges toward the relevant rule, the 2nd toward the
// command, and the 3rd (and any further hint) toward the solution.
func hintKindForIndex(i int) string {
	switch i {
	case 0:
		return "rule"
	case 1:
		return "command"
	default:
		return "solution"
	}
}

// JourneyHints is Journey.Hints' type. It carries a custom UnmarshalYAML so a
// journey.yaml written in the OLD `hints: [<string>, ...]` form keeps
// decoding unchanged (back-compat — no existing journey.yaml needs to be
// rewritten by this change): each scalar element becomes a JourneyHint with
// Kind inferred from its index (hintKindForIndex) and no RuleRefs/
// CheatsheetRef. A mapping element (the new structured form) decodes as a
// JourneyHint directly. The two forms may be freely mixed within one file.
type JourneyHints []JourneyHint

func (hs *JourneyHints) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("hints: expected a YAML sequence, got kind %d", node.Kind)
	}
	out := make(JourneyHints, 0, len(node.Content))
	for i, item := range node.Content {
		switch item.Kind {
		case yaml.ScalarNode:
			var text string
			if err := item.Decode(&text); err != nil {
				return fmt.Errorf("hints[%d]: %w", i, err)
			}
			out = append(out, JourneyHint{Kind: hintKindForIndex(i), Text: text})
		case yaml.MappingNode:
			var h JourneyHint
			if err := item.Decode(&h); err != nil {
				return fmt.Errorf("hints[%d]: %w", i, err)
			}
			out = append(out, h)
		default:
			return fmt.Errorf("hints[%d]: unsupported YAML node kind %d (want scalar or mapping)", i, item.Kind)
		}
	}
	*hs = out
	return nil
}

// Journey is the narrative wrapper around a challenge for the /journey UI.
type Journey struct {
	ChallengeID string        `yaml:"challengeId" json:"challengeId"`
	Title       string        `yaml:"title" json:"title"` // "" when the key is left out (parseJourney)
	Tagline     string        `yaml:"tagline" json:"tagline"`
	Briefing    string        `yaml:"briefing" json:"briefing"`
	Steps       []JourneyStep `yaml:"steps" json:"steps"`
	Hints       JourneyHints  `yaml:"hints" json:"hints"`
	// Bridge is the narrative pull toward the next mission, surfaced when this
	// mission clears (#47). Optional and display-only — empty means "no teaser".
	// It is the story's overlay (narrative.yaml), never journey.yaml's: the yaml tag is "-" so
	// no decode or encode of a journey file carries it, and checkJourneyStrict refuses the key
	// by name (ADR-0057 addendum 19 (3), V22).
	Bridge  string `yaml:"-" json:"bridge"`
	DocsURL string `yaml:"docsUrl" json:"docsUrl"`
	// Questions holds the prompts of an investigate challenge (ADR-0056 D1); its
	// id set must equal the catalog's question ids (LoadJourneys). Empty for every
	// other type.
	Questions []JourneyQuestion `yaml:"questions" json:"questions,omitempty"`
}

// JourneyQuestion is the participant-facing text of one question. The answer is
// never here (ADR-0056 D1); the decode is strict so an `answer:` key written by
// mistake fails the load instead of sitting, ignored, in a public file.
type JourneyQuestion struct {
	ID     string `yaml:"id" json:"id"`
	Prompt string `yaml:"prompt" json:"prompt"`
}

// UnmarshalYAML decodes one questions[] entry with KnownFields(true).
func (q *JourneyQuestion) UnmarshalYAML(node *yaml.Node) error {
	type plain JourneyQuestion // no methods: decoding into it does not recurse here
	return decodeStrict(node, (*plain)(q))
}

// checkJourneyQuestions is ADR-0056 D1's "journey の questions[] の id の集合は
// catalog と完全に一致する": for an investigate challenge the set of journey ids
// equals the set of catalog question ids, every prompt is non-empty and no id
// repeats (order is free); for any other type there must be no questions[].
func checkJourneyQuestions(j Journey, ch Challenge) error {
	if ch.Type != TypeInvestigate {
		if len(j.Questions) != 0 {
			return fmt.Errorf("journey %q: questions[] belongs to type %q only, not %q", j.ChallengeID, TypeInvestigate, ch.Type)
		}
		return nil
	}
	if ch.Investigate == nil {
		return fmt.Errorf("journey %q: challenge is type %q but has no investigate block", j.ChallengeID, TypeInvestigate)
	}
	want := make(map[string]struct{}, len(ch.Investigate.Questions))
	for _, q := range ch.Investigate.Questions {
		want[q.ID] = struct{}{}
	}
	seen := make(map[string]struct{}, len(j.Questions))
	for i, q := range j.Questions {
		if _, ok := want[q.ID]; !ok {
			return fmt.Errorf("journey %q: questions[%d].id %q is not a question of the challenge", j.ChallengeID, i, q.ID)
		}
		if _, dup := seen[q.ID]; dup {
			return fmt.Errorf("journey %q: question id %q appears twice", j.ChallengeID, q.ID)
		}
		if strings.TrimSpace(q.Prompt) == "" {
			return fmt.Errorf("journey %q: question %q has an empty prompt", j.ChallengeID, q.ID)
		}
		seen[q.ID] = struct{}{}
	}
	if len(seen) != len(want) {
		return fmt.Errorf("journey %q: questions[] has %d of the challenge's %d questions (the id sets must be equal)", j.ChallengeID, len(seen), len(want))
	}
	return nil
}

// Journeys maps challengeId -> Journey. Missing entries mean "no journey
// content authored yet"; callers must handle absence gracefully.
type Journeys map[string]Journey

// LoadJourneys scans <dir>/<NN>-<slug>/journey.yaml for every subdirectory and
// returns the parsed journeys keyed by challengeId. Validation separates two
// distinct conditions that a single "is the id in cat?" check used to conflate:
//
//   - TYPO (loud error): a journey.yaml declares a non-empty challengeId that
//     does not equal its directory name. The directory IS the challenge; a
//     mismatching id is a content mistake that would silently drop the mission
//     from the /journey UI. This is an ERROR regardless of whether `cat` is the
//     full or a story-restricted catalog. An empty challengeId defaults to
//     the directory name (mirroring catalog.Load) and is not a typo.
//
//   - RESTRICT-OUT (silent skip): the directory name is not present in `cat`.
//     `cat` may be a story-restricted catalog, so a challenge outside the
//     active story is simply not part of this run and its journey is skipped.
//     Journeys "graceful degrade when absent"; they degrade equally gracefully
//     when the challenge is restricted out of the story.
//
// A missing journey.yaml is not an error (graceful degrade). A malformed one
// (parse error, a title key with an empty value, or a key outside the schema, `bridge` included:
// checkJourneyStrict) IS an error so a content typo is loud rather than silently
// dropping the mission's briefing. Every journey.yaml the scan parses is held to
// that, a restricted-out one too (the parse comes before the skip below).
//
// Note on the skip predicate: skip keys off the DIRECTORY name (e.Name()), not
// the declared challengeId. A declared id that disagrees with the directory is
// caught as a typo above; the directory name is the authoritative identity used
// to decide story membership. This is why a full catalog and a subset both
// surface typos as errors while only genuinely restricted-out challenges skip.
func LoadJourneys(dir string, cat Catalog) (Journeys, error) {
	out := make(Journeys)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// A missing journey dir is the graceful degrade for every type but one:
			// an investigate challenge cannot be asked without its prompts (ADR-0056 D1, #608).
			if err := requireInvestigateJourneys(cat, out); err != nil {
				return nil, err
			}
			return out, nil
		}
		return nil, fmt.Errorf("read journey dir %q: %w", dir, err)
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name(), "journey.yaml")
		info, statErr := os.Stat(path)
		if statErr != nil || info.IsDir() {
			continue // no journey.yaml -> graceful degrade
		}
		j, err := parseJourney(path, e.Name())
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		// TYPO: a declared id that disagrees with the directory name is a
		// content mistake. parseJourney already defaulted an empty id to the
		// directory name, so at this point j.ChallengeID != e.Name() means the
		// author wrote a non-empty id that does not match the directory.
		if j.ChallengeID != e.Name() {
			return nil, fmt.Errorf(
				"journey %s: challengeId %q does not match directory name %q (typo?)",
				path, j.ChallengeID, e.Name())
		}
		// RESTRICT-OUT: the directory (= this challenge) is not in the active,
		// possibly story-restricted catalog. Skip it, not part of this run.
		ch, ok := cat[e.Name()]
		if !ok {
			continue
		}
		// ADR-0056 D1: an investigate challenge's questions[] and the catalog's
		// question ids are the same set (any other type has none).
		if err := checkJourneyQuestions(j, ch); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[j.ChallengeID] = j
	}
	if err := requireInvestigateJourneys(cat, out); err != nil {
		return nil, err
	}
	return out, nil
}

// requireInvestigateJourneys: an investigate challenge with no journey.yaml has
// no prompts, so it asks nothing: not the graceful degrade of a missing briefing
// but a content hole. It is also called on the "journey dir does not exist"
// path, which returns before the directory loop (#608).
func requireInvestigateJourneys(cat Catalog, got Journeys) error {
	for _, id := range cat.IDs() {
		if _, has := got[id]; !has && cat[id].Type == TypeInvestigate {
			return fmt.Errorf("investigate challenge %q has no journey.yaml: its questions[] prompts are required", id)
		}
	}
	return nil
}

// errJourneyBridge is the reason a journey.yaml with a `bridge` key is refused (V22).
var errJourneyBridge = fmt.Errorf("bridge is not in the schema of journey.yaml: a bridge is the story's, in stories/<id>/%s "+
	"(ADR-0057 addendum 13 (1), addendum 19 (3))", NarrativeFile)

// checkJourneyStrict decodes the bytes of a journey.yaml of any type with
// KnownFields(true): an unknown top-level key is an error, and so is an unknown
// key inside a mapping element of hints[] (JourneyHints decodes its elements with
// a lenient decoder of its own, so they are checked here). A top-level `bridge`
// is refused first and by name, whatever its value (an empty string and a null
// too): the key an author is most likely to write by habit gets the reason, not
// "field not found" (ADR-0057 addendum 19 (3), V22). The keys are the ones the
// real journey files use (challengeId, title, tagline, briefing, steps, hints,
// docsUrl, questions; hint: kind, text, ruleRefs, cheatsheetRef):
// TestStrictSchemas_CoverEveryRealFile reads the real tree. steps[] elements are
// not made strict (ADR-0056 V25 and addendum 19 (3) name the top level and
// hints[]). A file that holds no document has no key to refuse.
func checkJourneyStrict(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	var top []*yaml.Node
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		top = doc.Content[0].Content
	}
	for i := 0; i+1 < len(top); i += 2 {
		if top[i].Value == "bridge" {
			return fmt.Errorf("line %d: %w", top[i].Line, errJourneyBridge)
		}
	}
	var j Journey
	if err := decodeStrictBytes(data, &j); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for i := 0; i+1 < len(top); i += 2 {
		if top[i].Value != "hints" || top[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for n, item := range top[i+1].Content {
			if item.Kind != yaml.MappingNode {
				continue // the legacy scalar form has no keys
			}
			var h JourneyHint
			if err := decodeStrict(item, &h); err != nil {
				return fmt.Errorf("hints[%d]: %w", n, err)
			}
		}
	}
	return nil
}

// errJourneyTitleEmpty is the reason a journey.yaml whose title key has an empty value (""
// or null) is refused. Leaving the key out is the way to show the card's title.
var errJourneyTitleEmpty = fmt.Errorf("title is written with an empty value: leave the key out "+
	"and the card's title (%s) is the name (ADR-0057 addendum 19 (5))", CardFile)

// parseJourney returns the parsed journey. Every type's top level is strict
// (ADR-0057 addendum 19 (3) widens V25): checkJourneyStrict runs before the decode,
// so a `bridge` key is refused with its reason whatever else the file holds.
//
// title is optional (ADR-0057 addendum 19 (8) PR-E1): a file without the key loads with an
// empty Title, and the API shows the card's title. A title key that is written is still
// held to a non-empty value, as before: only the absence of the key is newly accepted.
func parseJourney(path, dirName string) (Journey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Journey{}, err
	}
	if err := checkJourneyStrict(data); err != nil {
		return Journey{}, err
	}
	var j Journey
	if err := yaml.Unmarshal(data, &j); err != nil {
		return Journey{}, err
	}
	if j.ChallengeID == "" {
		j.ChallengeID = dirName
	}
	if j.Title == "" {
		written, err := journeyHasTopKey(data, "title")
		if err != nil {
			return Journey{}, err
		}
		if written {
			return Journey{}, fmt.Errorf("journey %q: %w", j.ChallengeID, errJourneyTitleEmpty)
		}
	}
	return j, nil
}

// journeyHasTopKey reports whether the top-level mapping of a journey.yaml has key, whatever
// its value. A file that holds no document, or whose root is not a mapping, has no key.
func journeyHasTopKey(data []byte, key string) (bool, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return false, nil
	}
	top := doc.Content[0].Content
	for i := 0; i+1 < len(top); i += 2 {
		if top[i].Value == key {
			return true, nil
		}
	}
	return false, nil
}

// ValidateHintRuleRefs checks that every JourneyHint.RuleRefs entry names a
// Falco rule that actually belongs to THAT mission — either its display-only
// rule.yaml excerpt (catalog.LoadRuleExcerpts) or its scoring metadata's
// ExpectedRules/ForbiddenRules (falco-rule.yaml, via cat). A ref outside both
// sets is very likely a content typo (a rule name copied from the wrong
// mission, or misspelled) that would silently render a dead/misleading link
// in the portal.
//
// Deliberately advisory (warn), not fail-closed (error): a bad ruleRef is a
// content-authoring mistake in participant-facing copy, not a scoring or
// security defect (hints never carry flag values, conventions I10), so it
// must not be able to take the whole scoreboard down at boot — unlike a
// missing/malformed journey.yaml (LoadJourneys' TYPO case), which IS loud
// because it silently drops an entire mission's briefing. Callers log the
// returned warnings; they are ordered by challengeId then hint index for
// determinism. A challenge with no rule.yaml and no catalog entry (should not
// happen — journeys is already restricted to `cat`'s membership) simply
// yields "ref not found" for every ruleRef, same as any other typo.
func ValidateHintRuleRefs(journeys Journeys, cat Catalog, rules FalcoRuleExcerpts) []string {
	var warnings []string
	ids := make([]string, 0, len(journeys))
	for id := range journeys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		j := journeys[id]
		known := make(map[string]struct{})
		for _, r := range rules[id].Rules {
			known[r.Name] = struct{}{}
		}
		if ch, ok := cat[id]; ok {
			for _, r := range ch.ExpectedRules {
				known[r] = struct{}{}
			}
			for _, r := range ch.ForbiddenRules {
				known[r] = struct{}{}
			}
		}
		for i, h := range j.Hints {
			for _, ref := range h.RuleRefs {
				if _, ok := known[ref]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"journey %s hint[%d]: ruleRef %q not found in this mission's rule.yaml or falco-rule.yaml expected/forbidden rules",
						id, i+1, ref))
				}
			}
		}
	}
	return warnings
}
