package catalog

// ADR-0057 D3 / D4 (stage S5a), V5 to V7 and A12: Compose composes a story over the story and
// challenge pools, and CheckCards holds the composition to the checks that read the cards.

import (
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// composeCatalog is the challenge pool of the compose fixtures.
func composeCatalog() Catalog {
	return Catalog{
		"00-p": {ID: "00-p", Type: TypeTrigger, ExpectedRules: []string{"p"}},
		"01-a": {ID: "01-a", Type: TypeTrigger, ExpectedRules: []string{"r"}},
		"02-b": {ID: "02-b", Type: TypeTrigger, ExpectedRules: []string{"r"}},
		"03-c": {ID: "03-c", Type: TypeEvade, ExpectedFlag: "FALCO{dev-c}"},
		"04-i": {ID: "04-i", Type: TypeInvestigate},
		"05-u": {ID: "05-u", Type: TypeTrigger, ExpectedRules: []string{"u"}},
		"06-e": {ID: "06-e", Type: TypeEvade, ExpectedFlag: "FALCO{dev-e}"},
	}
}

// fixtureDef is a valid story of the given acts, with nothing optional.
func fixtureDef(id string, acts ...Act) StoryDef {
	return StoryDef{
		ID:       id,
		Title:    "Title " + id,
		Summary:  "s",
		Outcomes: []string{"a", "b", "c"},
		Acts:     acts,
		Timebox:  Timebox{Minutes: 120, IntroMinutes: 5, ClosingMinutes: 5},
	}
}

// composeFixture is story-a over a pool that holds story-b: a prologue taken from story-b, a
// main act of its own that shares 02-b with an extra act taken from story-b, and two
// unranked challenges, the second an investigate one.
func composeFixture() (StoryDef, map[string]StoryDef, Catalog) {
	b := fixtureDef("story-b",
		Act{ID: "intro", Title: "Intro", Kind: ActPrologue, Challenges: []string{"00-p"}},
		Act{ID: "main", Title: "Main", Kind: ActMain, Challenges: []string{"01-a", "02-b"}},
	)
	a := fixtureDef("story-a",
		Act{ID: "intro", Title: "Intro", Kind: ActPrologue, From: "story-b/intro"},
		Act{ID: "chase", Title: "Chase", Kind: ActMain, Challenges: []string{"03-c", "02-b"}},
		Act{ID: "more", Title: "More", Kind: ActExtra, From: "story-b/main"},
	)
	a.Shared = []string{"02-b"}
	a.Weights = map[string]int{"03-c": 1}
	a.Unranked = &Unranked{Open: OpenAfterStory, Challenges: []string{"05-u", "04-i"}}
	return a, map[string]StoryDef{"story-a": a, "story-b": b}, composeCatalog()
}

func TestCompose_TheActsInOrderAndTheLanes(t *testing.T) {
	d, pool, cat := composeFixture()
	got, err := Compose(d, pool, cat)
	if err != nil {
		t.Fatal(err)
	}
	want := Story{
		ID:         "story-a",
		Title:      "Title story-a",
		Challenges: []string{"00-p", "03-c", "02-b", "01-a"},
		Source: StorySource{Acts: []StoryAct{
			{ID: "intro", Kind: ActPrologue, From: "story-b/intro", Challenges: []string{"00-p"}},
			{ID: "chase", Kind: ActMain, Challenges: []string{"03-c", "02-b"}},
			{ID: "more", Kind: ActExtra, From: "story-b/main", Challenges: []string{"01-a"}},
		}},
		Requirements: StoryRequirements{Answers: []string{"04-i"}, Rules: []string{"p", "r", "u"}},
		Unranked:     []string{"05-u", "04-i"},
		Seat:         []string{"00-p", "03-c", "02-b", "01-a", "05-u", "04-i"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Compose =\n%+v\nwant\n%+v", got, want)
	}
}

// A story with no unranked lane has an empty one (never nil: a decoded `unranked: []` is
// DeepEqual to it), and its seat is its ranked challenges: the seat, and so the requirements,
// of every story that has no unranked lane are what they were (ADR-0057 D3 / D6).
func TestCompose_NoUnrankedLane(t *testing.T) {
	d, pool, cat := composeFixture()
	d.Unranked = nil
	got, err := Compose(d, pool, cat)
	if err != nil {
		t.Fatal(err)
	}
	if got.Unranked == nil || len(got.Unranked) != 0 || !slices.Equal(got.Seat, got.Challenges) {
		t.Fatalf("unranked %#v, seat %v, challenges %v", got.Unranked, got.Seat, got.Challenges)
	}
	scope, err := cat.Restrict(got.Challenges)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Requirements, DeriveRequirements(scope)) {
		t.Fatalf("requirements %#v, want the ranked challenges' %#v", got.Requirements, DeriveRequirements(scope))
	}
}

// V5 / V6 / V7: one defect per case. The untouched fixture composes in every case first (the
// paired positive), so a red row is the defect's and not the fixture's.
func TestCompose_OneDefectOneCase(t *testing.T) {
	cases := []struct {
		name string
		bad  func(d *StoryDef, pool map[string]StoryDef)
		want string
	}{
		// from (V5)
		{"from two steps: the act taken is itself taken with from", func(_ *StoryDef, p map[string]StoryDef) {
			b := p["story-b"]
			b.Acts = slices.Clone(b.Acts)
			b.Acts[1] = Act{ID: "main", Title: "Main", Kind: ActMain, From: "story-c/main"}
			p["story-b"] = b
			p["story-c"] = fixtureDef("story-c", Act{ID: "main", Title: "Main", Kind: ActMain, Challenges: []string{"01-a", "02-b"}})
		}, `from "story-b/main": that act takes its challenges from "story-c/main" itself, and from is one step`},
		{"a cycle: story-a takes from story-b, which takes from story-a", func(_ *StoryDef, p map[string]StoryDef) {
			b := p["story-b"]
			b.Acts = slices.Clone(b.Acts)
			b.Acts[1] = Act{ID: "main", Title: "Main", Kind: ActMain, From: "story-a/chase"}
			p["story-b"] = b
		}, `that act takes its challenges from "story-a/chase" itself`},
		{"from a story that is not in the pool", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[2].From = "story-q/main"
		}, `from "story-q/main": the story "story-q" is not in the story pool`},
		{"from an act the story does not have", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[2].From = "story-b/nope"
		}, `the story "story-b" has no act "nope"`},
		{"the pool key is not the story id", func(_ *StoryDef, p map[string]StoryDef) {
			b := p["story-b"]
			b.ID = "story-z"
			p["story-b"] = b
		}, `the story pool holds the story "story-z" under the key "story-b"`},
		{"from a story LoadStoryDef would refuse", func(_ *StoryDef, p map[string]StoryDef) {
			b := p["story-b"]
			b.Summary = ""
			p["story-b"] = b
		}, `the story "story-b": summary is empty`},
		{"a prologue takes from an act that is not one", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[0].From = "story-b/main"
		}, "a prologue takes from a prologue only"},
		{"an extra act takes from a prologue", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[2].From = "story-b/intro"
		}, "a prologue takes from a prologue only"},
		{"from the story itself", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[2].From = "story-a/chase"
		}, "names the story itself"},
		{"a story LoadStoryDef would refuse", func(d *StoryDef, _ map[string]StoryDef) {
			d.Timebox.Minutes = 0
		}, "timebox: minutes"},
		// C1 (V6)
		{"a challenge twice in one act", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[1].Challenges = []string{"03-c", "02-b", "03-c"}
		}, `challenge "03-c" is listed more than once`},
		{"two acts hold a challenge shared does not list", func(d *StoryDef, _ map[string]StoryDef) {
			d.Shared = nil
		}, `challenge "02-b" is in act "chase" and in act "more"`},
		{"shared lists a challenge no two acts hold", func(d *StoryDef, _ map[string]StoryDef) {
			d.Shared = []string{"02-b", "03-c"}
		}, `shared lists "03-c"`},
		{"a challenge that is not in the pool", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[1].Challenges = []string{"03-c", "99-x", "02-b"}
		}, `act "chase": challenge "99-x" is not a challenge of the pool`},
		{"a challenge of an act taken with from that is not in the pool", func(_ *StoryDef, p map[string]StoryDef) {
			b := p["story-b"]
			b.Acts = slices.Clone(b.Acts)
			b.Acts[1] = Act{ID: "main", Title: "Main", Kind: ActMain, Challenges: []string{"01-a", "98-y"}}
			p["story-b"] = b
		}, `act "more": challenge "98-y" is not a challenge of the pool`},
		// the lanes (V7)
		{"a challenge in both lanes", func(d *StoryDef, _ map[string]StoryDef) {
			d.Unranked.Challenges = []string{"05-u", "01-a"}
		}, `unranked: "01-a" is a ranked challenge of the story too`},
		{"an unranked challenge that is not in the pool", func(d *StoryDef, _ map[string]StoryDef) {
			d.Unranked.Challenges = []string{"05-u", "98-y"}
		}, `unranked: "98-y" is not a challenge of the pool`},
		{"an unranked challenge twice", func(d *StoryDef, _ map[string]StoryDef) {
			d.Unranked.Challenges = []string{"05-u", "05-u"}
		}, `unranked.challenges "05-u" is listed more than once`},
		{"an unknown open", func(d *StoryDef, _ map[string]StoryDef) {
			d.Unranked.Open = "atStart"
		}, `unranked.open "atStart"`},
		{"a weight of a challenge that is not ranked", func(d *StoryDef, _ map[string]StoryDef) {
			d.Weights = map[string]int{"05-u": 1}
		}, `weights: "05-u" is not a ranked challenge of the story`},
		// ADR-0056 V39 in each lane (V6)
		{"an evade challenge after an investigate one in the ranked lane", func(d *StoryDef, _ map[string]StoryDef) {
			d.Acts[1].Challenges = []string{"04-i", "03-c", "02-b"}
			d.Unranked.Challenges = []string{"05-u"}
		}, "the ranked lane: an evade challenge is placed after an investigate challenge: 03-c"},
		{"an evade challenge after an investigate one in the unranked lane", func(d *StoryDef, _ map[string]StoryDef) {
			d.Unranked.Challenges = []string{"04-i", "06-e"}
		}, "the unranked lane: an evade challenge is placed after an investigate challenge: 06-e"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, pool, cat := composeFixture()
			if _, err := Compose(d, pool, cat); err != nil {
				t.Fatalf("the untouched fixture was rejected: %v", err)
			}
			d.Acts = slices.Clone(d.Acts)
			u := *d.Unranked
			u.Challenges = slices.Clone(u.Challenges)
			d.Unranked = &u
			tc.bad(&d, pool)
			_, err := Compose(d, pool, cat)
			if err == nil {
				t.Fatal("the defect was accepted")
			}
			for _, w := range []string{tc.want, `story "story-a"`} {
				if !strings.Contains(err.Error(), w) {
					t.Fatalf("error %q does not name %q", err, w)
				}
			}
		})
	}
}

// V39 in each lane on its own: an investigate challenge in the ranked lane and an evade
// challenge in the unranked one compose (the unranked lane opens after the ranked one is
// solved, so no investigate challenge is current while the evade one is ahead).
func TestCompose_PlacementIsPerLane(t *testing.T) {
	d, pool, cat := composeFixture()
	d.Acts[1].Challenges = []string{"03-c", "02-b", "04-i"}
	d.Unranked = &Unranked{Open: OpenAfterStory, Challenges: []string{"06-e"}}
	if _, err := Compose(d, pool, cat); err != nil {
		t.Fatalf("an investigate challenge ranked and an evade one unranked: %v", err)
	}
	d.Unranked.Challenges = []string{"04-i"}
	d.Acts[1].Challenges = []string{"03-c", "02-b", "06-e"}
	if _, err := Compose(d, pool, cat); err != nil {
		t.Fatalf("an evade challenge ranked and an investigate one unranked: %v", err)
	}
}

// cardsFixture are the cards of composeFixture's seat: 02-b requires 03-c, 01-a requires
// 02-b, 05-u requires 01-a (ranked) and 04-i requires 05-u (unranked, before it); 35 minutes
// ranked, with 10 of intro and closing.
func cardsFixture() map[string]CardFacts {
	return map[string]CardFacts{
		"00-p": {Prologue: true, Minutes: 5},
		"03-c": {Minutes: 10},
		"02-b": {Minutes: 10, Requires: []string{"03-c"}},
		"01-a": {Minutes: 10, Requires: []string{"02-b"}},
		"05-u": {Minutes: 99, Requires: []string{"01-a"}},
		"04-i": {Minutes: 99, Requires: []string{"05-u"}},
	}
}

// A12 (V6): the checks of the cards, one defect per case, on a composition and cards that
// pass first.
func TestCheckCards_OneDefectOneCase(t *testing.T) {
	d, pool, cat := composeFixture()
	s, err := Compose(d, pool, cat)
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func(StoryDef, Story, map[string]CardFacts) error{"CheckCards": CheckCards, "CheckRequiresOrder": CheckRequiresOrder} {
		if err := check(d, s, cardsFixture()); err != nil {
			t.Fatalf("%s: the untouched fixture was rejected: %v", name, err)
		}
	}
	d.Timebox.Minutes = 45 // 35 ranked + 10: the unranked minutes are not counted
	if err := CheckCards(d, s, cardsFixture()); err != nil {
		t.Fatalf("a timebox the ranked lane fills exactly: %v", err)
	}
	// A C3 case (its name starts with "C3:") is CheckRequiresOrder's; every other case is
	// CheckCards'. Each function also reports a missing card.
	cases := []struct {
		name string
		bad  func(d *StoryDef, cards map[string]CardFacts)
		want string
	}{
		{"a challenge of the seat with no card", func(_ *StoryDef, c map[string]CardFacts) { delete(c, "04-i") }, `a challenge of the seat has no card: "04-i"`},
		{"a prologue card in a main act", func(_ *StoryDef, c map[string]CardFacts) { c["03-c"] = CardFacts{Prologue: true, Minutes: 10} },
			`act "chase" (kind main) shows "03-c", a prologue card`},
		{"a card that is not a prologue card in the prologue", func(_ *StoryDef, c map[string]CardFacts) { c["00-p"] = CardFacts{Minutes: 5} },
			`act "intro" (kind prologue) shows "00-p", a card that is not a prologue card`},
		{"a prologue card in the unranked lane", func(_ *StoryDef, c map[string]CardFacts) {
			c["05-u"] = CardFacts{Prologue: true, Minutes: 1, Requires: []string{"01-a"}}
		}, `unranked lists "05-u", a prologue card`},
		{"C2: more minutes than the timebox", func(d *StoryDef, _ map[string]CardFacts) { d.Timebox.Minutes = 44 },
			"are 45, more than timebox.minutes 44"},
		{"C2: a card of 0 minutes", func(_ *StoryDef, c map[string]CardFacts) { c["02-b"] = CardFacts{Requires: []string{"03-c"}} },
			`the card of "02-b" declares 0 minutes`},
		{"C3: a ranked challenge requires a later one", func(_ *StoryDef, c map[string]CardFacts) {
			c["03-c"] = CardFacts{Minutes: 10, Requires: []string{"02-b"}}
		}, `the ranked challenge "03-c" requires "02-b"`},
		{"C3: a ranked challenge requires an unranked one", func(_ *StoryDef, c map[string]CardFacts) {
			c["01-a"] = CardFacts{Minutes: 10, Requires: []string{"05-u"}}
		}, `the ranked challenge "01-a" requires "05-u"`},
		{"C3: an unranked challenge requires a later one", func(_ *StoryDef, c map[string]CardFacts) {
			c["05-u"] = CardFacts{Minutes: 1, Requires: []string{"04-i"}}
		}, `the unranked challenge "05-u" requires "04-i"`},
		{"C3: a challenge requires itself", func(_ *StoryDef, c map[string]CardFacts) {
			c["02-b"] = CardFacts{Minutes: 10, Requires: []string{"02-b"}}
		}, `"02-b" requires "02-b"`},
		{"C3: a challenge requires one outside the story", func(_ *StoryDef, c map[string]CardFacts) {
			c["01-a"] = CardFacts{Minutes: 10, Requires: []string{"06-e"}}
		}, `"01-a" requires "06-e"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _, _ := composeFixture()
			cards := cardsFixture()
			tc.bad(&d, cards)
			check, other, name := CheckCards, CheckRequiresOrder, "CheckCards"
			if strings.HasPrefix(tc.name, "C3:") {
				check, other, name = CheckRequiresOrder, CheckCards, "CheckRequiresOrder"
			}
			err := check(d, s, cards)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `story "story-a"`) {
				t.Fatalf("%s = %v, want an error naming the story and containing %q", name, err, tc.want)
			}
			// The two functions check different things: the other one passes, except on a
			// missing card, which both refuse.
			if err := other(d, s, cards); (err == nil) == errors.Is(check(d, s, cards), ErrNoCard) {
				t.Fatalf("the other check on the same defect: %v", err)
			}
		})
	}
	for name, check := range map[string]func(StoryDef, Story, map[string]CardFacts) error{"CheckCards": CheckCards, "CheckRequiresOrder": CheckRequiresOrder} {
		if err := check(fixtureDef("story-q", d.Acts...), s, cardsFixture()); err == nil || !strings.Contains(err.Error(), `the composition is of the story "story-a"`) {
			t.Fatalf("%s: the composition of another story: %v", name, err)
		}
		cards := cardsFixture()
		delete(cards, "00-p")
		if err := check(d, s, cards); !errors.Is(err, ErrNoCard) {
			t.Fatalf("%s: a missing card does not wrap ErrNoCard: %v", name, err)
		}
	}
}

// FactsOf reads the prologue mark, the minutes and requires.challenges of each card.
func TestFactsOf(t *testing.T) {
	yes, no := true, false
	got := FactsOf(Cards{
		"00-p": {Minutes: 5, Prologue: &yes, Requires: &CardRequires{Challenges: []string{}}},
		"01-a": {Minutes: 8, Prologue: &no, Requires: &CardRequires{Challenges: []string{"00-p"}}},
		"02-b": {Minutes: 6},
	})
	want := map[string]CardFacts{
		"00-p": {Prologue: true, Minutes: 5, Requires: []string{}},
		"01-a": {Minutes: 8, Requires: []string{"00-p"}},
		"02-b": {Minutes: 6},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FactsOf = %#v, want %#v", got, want)
	}
}

// C8 for the overlay: it overrides ranked challenges of its story only. The ids are read by
// NarrativeOverrideIDs (which applies nothing: ADR-0056 V89).
func TestCheckNarrativeScope(t *testing.T) {
	d, pool, cat := composeFixture()
	s, err := Compose(d, pool, cat)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := putFile(t, dir, NarrativeFile, "overrides:\n  01-a:\n    briefing: b\n  00-p:\n    bridge: c\n")
	ids, err := NarrativeOverrideIDs(p)
	if err != nil || !slices.Equal(ids, []string{"00-p", "01-a"}) {
		t.Fatalf("NarrativeOverrideIDs = %v, %v; want [00-p 01-a]", ids, err)
	}
	if err := CheckNarrativeScope(ids, s); err != nil {
		t.Fatalf("an overlay of ranked challenges: %v", err)
	}
	if ids, err := NarrativeOverrideIDs(filepath.Join(dir, "none", NarrativeFile)); err != nil || len(ids) != 0 {
		t.Fatalf("no overlay: %v, %v", ids, err)
	}
	if err := CheckNarrativeScope(nil, s); err != nil {
		t.Fatalf("no overlay: %v", err)
	}
	if _, err := NarrativeOverrideIDs(putFile(t, dir, "bad.yaml", "overrides: [\n")); err == nil || !strings.Contains(err.Error(), "parse narrative") {
		t.Fatalf("an overlay that does not parse: %v", err)
	}
	for _, id := range []string{"05-u", "06-e", "99-x"} {
		if err := CheckNarrativeScope([]string{"01-a", id}, s); err == nil || !strings.Contains(err.Error(), `overrides "`+id+`"`) {
			t.Fatalf("an override of %s: %v", id, err)
		}
	}
}
