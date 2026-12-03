package catalog

// compose.go composes a story.yaml (ADR-0057 D3) into the Story its story.gen.yaml holds
// (ADR-0055 D5), and holds the composition to the checks of ADR-0057 D3 and D4 (A12). It
// is pure: its input is its arguments; it reads no file and no environment and logs
// nothing, so the generator (cmd/gen-stories) and a test run the same functions on the same
// values.

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Compose composes story d into the Story its story.gen.yaml holds (story.go). pool is the
// pool of stories by id, which the acts of d take from (holding more than d uses is fine,
// and d itself may be in it); cat is the pool of challenges (challenges/). It is
// fail-closed, and every error names the story and the act or challenge at fault:
//   - d passes the checks LoadStoryDef makes;
//   - an act with from takes the challenges of an act of another story of pool, one step
//     only: that act lists its own challenges (an act that is itself taken with from is an
//     error, so a cycle is too), the story is valid and in pool under its own id, and a
//     prologue takes from a prologue, any other kind from an act that is not one;
//   - C1: every challenge is a challenge of cat; a challenge two acts hold is shown once, at
//     its first place, and only when d lists it in shared; a shared id that no two acts hold
//     is an error too;
//   - D4: every unranked challenge is a challenge of cat and none is ranked;
//   - every weight names a ranked challenge;
//   - ADR-0056 V39 (checkPlacement) in each lane on its own: the ranked challenges in their
//     order, and the unranked ones in theirs.
//
// The requirements are DeriveRequirements of cat restricted to the seat, the ranked
// challenges and then the unranked ones (ADR-0055 D6, ADR-0057 D3 and D4).
//
// The checks that read a challenge's card are CheckCards' (C2 and the prologue's) and
// CheckRequiresOrder's (C3).
func Compose(d StoryDef, pool map[string]StoryDef, cat Catalog) (Story, error) {
	s, err := compose(d, pool, cat)
	if err != nil {
		return Story{}, fmt.Errorf("story %q: %w", d.ID, err)
	}
	return s, nil
}

func compose(d StoryDef, pool map[string]StoryDef, cat Catalog) (Story, error) {
	if err := d.validate(); err != nil {
		return Story{}, err
	}
	lists := make([][]string, len(d.Acts))
	for i, a := range d.Acts {
		list, err := actChallenges(a, pool)
		if err != nil {
			return Story{}, fmt.Errorf("act %q: %w", a.ID, err)
		}
		lists[i] = list
	}
	ranked, shown, err := flatten(d.Acts, lists, d.Shared, cat)
	if err != nil {
		return Story{}, err
	}
	unranked := []string{}
	if d.Unranked != nil {
		for _, id := range d.Unranked.Challenges {
			if _, ok := cat[id]; !ok {
				return Story{}, fmt.Errorf("unranked: %q is not a challenge of the pool", id)
			}
			if slices.Contains(ranked, id) {
				return Story{}, fmt.Errorf("unranked: %q is a ranked challenge of the story too: a challenge is in one lane (ADR-0057 D4)", id)
			}
		}
		unranked = slices.Clone(d.Unranked.Challenges)
	}
	for _, id := range slices.Sorted(maps.Keys(d.Weights)) {
		if !slices.Contains(ranked, id) {
			return Story{}, fmt.Errorf("weights: %q is not a ranked challenge of the story", id)
		}
	}
	if err := checkPlacement(cat, ranked); err != nil {
		return Story{}, fmt.Errorf("the ranked lane: %w", err)
	}
	if err := checkPlacement(cat, unranked); err != nil {
		return Story{}, fmt.Errorf("the unranked lane: %w", err)
	}
	seat := slices.Concat(ranked, unranked)
	req, err := requirementsOf(cat, seat)
	if err != nil {
		return Story{}, err
	}
	src := StorySource{Acts: make([]StoryAct, len(d.Acts))}
	for i, a := range d.Acts {
		src.Acts[i] = StoryAct{ID: a.ID, Kind: a.Kind, From: a.From, Challenges: shown[i]}
	}
	return Story{ID: d.ID, Title: d.Title, Challenges: ranked, Source: src, Requirements: req, Unranked: unranked, Seat: seat}, nil
}

// actChallenges is the challenges of act a: its own, or those of the act its from names in
// pool (one step).
func actChallenges(a Act, pool map[string]StoryDef) ([]string, error) {
	if a.From == "" {
		return a.Challenges, nil
	}
	storyID, actID, err := ParseActRef(a.From)
	if err != nil {
		return nil, err
	}
	t, ok := pool[storyID]
	if !ok {
		return nil, fmt.Errorf("from %q: the story %q is not in the story pool", a.From, storyID)
	}
	if t.ID != storyID {
		return nil, fmt.Errorf("from %q: the story pool holds the story %q under the key %q", a.From, t.ID, storyID)
	}
	if err := t.validate(); err != nil {
		return nil, fmt.Errorf("from %q: the story %q: %w", a.From, storyID, err)
	}
	i := slices.IndexFunc(t.Acts, func(x Act) bool { return x.ID == actID })
	if i < 0 {
		return nil, fmt.Errorf("from %q: the story %q has no act %q", a.From, storyID, actID)
	}
	target := t.Acts[i]
	if target.From != "" {
		return nil, fmt.Errorf("from %q: that act takes its challenges from %q itself, and from is one step (ADR-0057 D3)", a.From, target.From)
	}
	if (a.Kind == ActPrologue) != (target.Kind == ActPrologue) {
		return nil, fmt.Errorf("from %q: an act of kind %s takes from an act of kind %s: a prologue takes from a prologue only, "+
			"and only a prologue does (ADR-0057 addendum 1)", a.From, a.Kind, target.Kind)
	}
	return target.Challenges, nil
}

// flatten is the challenges of the acts in order, each once (C1), and per act the
// challenges it shows (the ones not shown by an earlier act; an empty list, never nil, when
// it shows none).
func flatten(acts []Act, lists [][]string, shared []string, cat Catalog) ([]string, [][]string, error) {
	// firstIn maps a challenge id to the act it first appears in.
	firstIn := make(map[string]string)
	// repeated holds the shared ids a second act holds.
	repeated := make(map[string]bool)
	var out []string
	shown := make([][]string, len(acts))
	for i, a := range acts {
		shown[i] = []string{}
		if err := noRepeat("challenge", lists[i]); err != nil {
			return nil, nil, fmt.Errorf("act %q: %w", a.ID, err)
		}
		for _, id := range lists[i] {
			if _, ok := cat[id]; !ok {
				return nil, nil, fmt.Errorf("act %q: challenge %q is not a challenge of the pool", a.ID, id)
			}
			prev, seen := firstIn[id]
			if !seen {
				firstIn[id] = a.ID
				out = append(out, id)
				shown[i] = append(shown[i], id)
				continue
			}
			if !slices.Contains(shared, id) {
				return nil, nil, fmt.Errorf("challenge %q is in act %q and in act %q: a story shows a challenge once; "+
					"list it in shared to keep it at its first place (ADR-0055 C1)", id, prev, a.ID)
			}
			repeated[id] = true
		}
	}
	for _, id := range shared {
		if !repeated[id] {
			return nil, nil, fmt.Errorf("shared lists %q, but no two acts of the story hold it (ADR-0055 C1)", id)
		}
	}
	return out, shown, nil
}

// CardFacts is what CheckCards and CheckRequiresOrder read from a challenge's card
// (challenges/<id>/card.yaml, ADR-0057 D2): whether it is a prologue card, its declared
// minutes, and the challenges it requires before it (requires.challenges). FactsOf makes it
// from the cards LoadCards read.
type CardFacts struct {
	Prologue bool
	Minutes  int
	Requires []string
}

// FactsOf is the facts the card checks read (CheckCards, CheckRequiresOrder), of every card
// of cards (LoadCards).
func FactsOf(cards Cards) map[string]CardFacts {
	out := make(map[string]CardFacts, len(cards))
	for id, c := range cards {
		f := CardFacts{Prologue: c.IsPrologue(), Minutes: c.Minutes}
		if c.Requires != nil {
			f.Requires = slices.Clone(c.Requires.Challenges)
		}
		out[id] = f
	}
	return out
}

// ErrNoCard wraps the refusal of CheckCards and CheckRequiresOrder of a challenge of the seat
// that has no card.
var ErrNoCard = errors.New("a challenge of the seat has no card")

// cardsCover is an error when s is not the composition of d, or when a challenge of the seat
// has no card (fail-closed: ErrNoCard).
func cardsCover(d StoryDef, s Story, cards map[string]CardFacts) error {
	if d.ID != s.ID {
		return fmt.Errorf("story %q: the composition is of the story %q", d.ID, s.ID)
	}
	for _, id := range s.Seat {
		if _, ok := cards[id]; !ok {
			return fmt.Errorf("story %q: %w: %q", d.ID, ErrNoCard, id)
		}
	}
	return nil
}

// CheckCards holds s, the composition of d (Compose), to the checks of ADR-0057 D3 that
// read the cards (A12), but C3 (CheckRequiresOrder). cards maps a challenge id to its card's
// facts (FactsOf); every challenge of the seat must have one. The checks:
//   - the prologue: every challenge a prologue act shows is a prologue card, and no other
//     act and no unranked challenge shows one (ADR-0057 D2 / D3, T4);
//   - C2: the declared minutes of the ranked challenges, each at least 1, plus introMinutes
//     and closingMinutes, are at most timebox.minutes (declared values, not measured ones;
//     the unranked lane is played after the story and is not counted).
//
// cmd/gen-stories calls it for every story.
func CheckCards(d StoryDef, s Story, cards map[string]CardFacts) error {
	if err := cardsCover(d, s, cards); err != nil {
		return err
	}
	for _, a := range s.Source.Acts {
		for _, id := range a.Challenges {
			if p := cards[id].Prologue; p != (a.Kind == ActPrologue) {
				return fmt.Errorf("story %q: act %q (kind %s) shows %q, %s (ADR-0057 D3: a prologue act shows the prologue cards only, "+
					"and no other act shows one)", d.ID, a.ID, a.Kind, id, prologueWord(p))
			}
		}
	}
	for _, id := range s.Unranked {
		if cards[id].Prologue {
			return fmt.Errorf("story %q: unranked lists %q, a prologue card (ADR-0057 D4)", d.ID, id)
		}
	}
	total := d.Timebox.IntroMinutes + d.Timebox.ClosingMinutes
	for _, id := range s.Challenges {
		m := cards[id].Minutes
		if m < 1 {
			return fmt.Errorf("story %q: the card of %q declares %d minutes, not at least 1", d.ID, id, m)
		}
		total += m
	}
	if total > d.Timebox.Minutes {
		return fmt.Errorf("story %q: the ranked challenges' minutes with introMinutes and closingMinutes are %d, more than timebox.minutes %d (ADR-0055 C2)",
			d.ID, total, d.Timebox.Minutes)
	}
	return nil
}

// CheckRequiresOrder is C3 of ADR-0057 D3 (A12) on s, the composition of d: every challenge
// a ranked challenge requires (its card's requires.challenges) is a ranked challenge before
// it, and every challenge an unranked one requires is ranked, or unranked before it (no
// challenge requires itself). Every challenge of the seat must have a card.
//
// cmd/gen-stories does not call it yet: the story tutorial-intro shows 03-stealth-read, whose
// card requires 02-credential-files, which the story does not hold. Whether the card or the
// story changes is content's decision (ADR-0057 addendum 3); the generator calls this check
// once the real tree passes it.
func CheckRequiresOrder(d StoryDef, s Story, cards map[string]CardFacts) error {
	if err := cardsCover(d, s, cards); err != nil {
		return err
	}
	for i, id := range s.Seat {
		lane, before := "ranked", s.Seat[:i]
		if i >= len(s.Challenges) {
			lane = "unranked"
		}
		for _, r := range cards[id].Requires {
			if !slices.Contains(before, r) {
				return fmt.Errorf("story %q: the %s challenge %q requires %q, which is not %s before it (ADR-0055 C3)",
					d.ID, lane, id, r, requiredPlace(lane))
			}
		}
	}
	return nil
}

func prologueWord(prologue bool) string {
	if prologue {
		return "a prologue card"
	}
	return "a card that is not a prologue card"
}

func requiredPlace(lane string) string {
	if lane == "ranked" {
		return "a ranked challenge"
	}
	return "ranked, or unranked"
}
