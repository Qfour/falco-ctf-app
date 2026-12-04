package scope

// CardHintLeaks on synthetic in-memory scopes (fix A-M1, ADR-0057 D4 boundary 2): a card's
// value must not carry an n-gram of a hint that the hint's challenge does not show for free
// without the cards. The real tree is held to it by content_test.go (every scope, V5).

import (
	"errors"
	"slices"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
)

// The one sentence of a synthetic hint (more than GramRunes runes without whitespace).
const cardLeakHint = "synthetic-hint-sentence-omega-7d2c"

// cardLeakWorld is a scope of two synthetic challenges, c-a (whose hint is cardLeakHint) and
// c-b (with a hint of its own), each with a journey, a rule excerpt and a card that carry
// nothing of the hints. Each case edits a copy.
type cardLeakWorld struct {
	journeys catalog.Journeys
	excerpts catalog.FalcoRuleExcerpts
	cards    catalog.Cards
}

func newCardLeakWorld() cardLeakWorld {
	return cardLeakWorld{
		journeys: catalog.Journeys{
			"c-a": {Briefing: "a briefing of c-a", Steps: []catalog.JourneyStep{{Label: "step of c-a", Detail: "detail of c-a"}},
				Hints: catalog.JourneyHints{{Kind: "solution", Text: "hint: " + cardLeakHint}}},
			"c-b": {Briefing: "a briefing of c-b", Steps: []catalog.JourneyStep{{Label: "step of c-b", Detail: "detail of c-b"}},
				Hints: catalog.JourneyHints{{Kind: "solution", Text: "another-hint-of-c-b-psi-4410"}}},
		},
		excerpts: catalog.FalcoRuleExcerpts{
			"c-a": {Rules: []catalog.FalcoRuleItem{{Name: "rule a", Desc: "desc a", Condition: "cond a", Output: "out a", Priority: "WARNING"}}},
			"c-b": {Rules: []catalog.FalcoRuleItem{{Name: "rule b", Desc: "desc b", Condition: "cond b", Output: "out b", Priority: "WARNING"}}},
		},
		cards: catalog.Cards{
			"c-a": {Title: "Card A", Summary: "a summary of c-a"},
			"c-b": {Title: "Card B", Summary: "a summary of c-b"},
		},
	}
}

func (w cardLeakWorld) setJourney(id string, fn func(j *catalog.Journey)) {
	j := w.journeys[id]
	fn(&j)
	w.journeys[id] = j
}

func (w cardLeakWorld) setCard(id string, fn func(c *catalog.Card)) {
	c := w.cards[id]
	fn(&c)
	w.cards[id] = c
}

func TestCardHintLeaks(t *testing.T) {
	for _, tc := range []struct {
		name          string
		ids, unranked []string
		edit          func(w cardLeakWorld)
		wantTargets   []string // the card items reported (nil: green)
	}{
		{"control: no card carries a hint", []string{"c-a", "c-b"}, nil, func(cardLeakWorld) {}, nil},
		{"a card's summary carries the hint", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) { w.setCard("c-a", func(c *catalog.Card) { c.Summary = "about " + cardLeakHint }) },
			[]string{"c-a card.yaml summary"}},
		{"a card's title carries the hint", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) { w.setCard("c-a", func(c *catalog.Card) { c.Title = cardLeakHint }) },
			[]string{"c-a card.yaml title"}},
		{"another challenge's card carries the hint", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) { w.setCard("c-b", func(c *catalog.Card) { c.Summary = cardLeakHint }) },
			[]string{"c-b card.yaml summary"}},
		{"a card's ATT&CK value carries the hint", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) {
				w.setCard("c-b", func(c *catalog.Card) {
					c.Attack = &catalog.CardAttack{Primary: &catalog.TechniqueRef{Tactic: cardLeakHint, TechniqueID: "T0000"}}
				})
			},
			[]string{"c-b card.yaml attack.primary.tactic"}},
		{"the hint is free only in ANOTHER challenge's briefing: still red", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) {
				w.setCard("c-a", func(c *catalog.Card) { c.Summary = cardLeakHint })
				w.setJourney("c-b", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			},
			[]string{"c-a card.yaml summary"}},
		{"the hint's challenge of the unranked lane", []string{"c-b"}, []string{"c-a"},
			func(w cardLeakWorld) { w.setCard("c-b", func(c *catalog.Card) { c.Summary = cardLeakHint }) },
			[]string{"c-b card.yaml summary"}},
		{"green: the hint's challenge shows the words in its briefing", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) {
				w.setCard("c-a", func(c *catalog.Card) { c.Summary = cardLeakHint })
				w.setJourney("c-a", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}, nil},
		{"green: the hint's challenge shows the words in a step", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) {
				w.setCard("c-a", func(c *catalog.Card) { c.Summary = cardLeakHint })
				w.setJourney("c-a", func(j *catalog.Journey) { j.Steps[0].Detail += " " + cardLeakHint })
			}, nil},
		{"green: the hint's challenge shows the words in its rule.yaml", []string{"c-a", "c-b"}, nil,
			func(w cardLeakWorld) {
				w.setCard("c-a", func(c *catalog.Card) { c.Summary = cardLeakHint })
				ex := w.excerpts["c-a"]
				ex.Rules[0].Desc = cardLeakHint
				w.excerpts["c-a"] = ex
			}, nil},
		{"green: the hint's challenge is not in the scope", []string{"c-b"}, nil,
			func(w cardLeakWorld) { w.setCard("c-b", func(c *catalog.Card) { c.Summary = cardLeakHint }) }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCardLeakWorld()
			tc.edit(w)
			vs, err := CardHintLeaks(tc.ids, tc.unranked, w.journeys, w.excerpts, w.cards)
			if err != nil {
				t.Fatalf("CardHintLeaks: %v", err)
			}
			var got []string
			for _, v := range vs {
				if !slices.Equal(v.HintSources, []string{"c-a hints[1]"}) {
					t.Errorf("%s: hint sources %v, want [c-a hints[1]]", v.Target, v.HintSources)
				}
				if !slices.Contains(got, v.Target) {
					got = append(got, v.Target)
				}
			}
			if !slices.Equal(got, tc.wantTargets) {
				t.Fatalf("card items reported = %v, want %v", got, tc.wantTargets)
			}
		})
	}
}

func TestCardHintLeaks_SameHintInTwoChallengesIsOneViolation(t *testing.T) {
	w := newCardLeakWorld()
	w.setJourney("c-b", func(j *catalog.Journey) {
		j.Hints = append(j.Hints, catalog.JourneyHint{Kind: "solution", Text: cardLeakHint})
	})
	w.setCard("c-a", func(c *catalog.Card) { c.Summary = cardLeakHint })
	vs, err := CardHintLeaks([]string{"c-a", "c-b"}, nil, w.journeys, w.excerpts, w.cards)
	if err != nil {
		t.Fatalf("CardHintLeaks: %v", err)
	}
	if len(vs) == 0 {
		t.Fatal("the card carrying the hint was not reported")
	}
	for i, v := range vs {
		if !slices.Equal(v.HintSources, []string{"c-a hints[1]", "c-b hints[2]"}) {
			t.Errorf("%s %q: hint sources %v, want both challenges", v.Target, v.Gram, v.HintSources)
		}
		if i > 0 && vs[i-1].Target == v.Target && vs[i-1].Gram == v.Gram {
			t.Errorf("%s %q is reported twice", v.Target, v.Gram)
		}
	}
}

func TestCardHintLeaks_Errors(t *testing.T) {
	w := newCardLeakWorld()
	if vs, err := CardHintLeaks([]string{"c-a"}, nil, w.journeys, w.excerpts, nil); err != nil || vs != nil {
		t.Errorf("no card: %v, %v; want nil, nil (a card that is not shown cannot leak)", vs, err)
	}
	w.setCard("c-b", func(c *catalog.Card) { c.Summary = "a summary with a hidden\u200Brune" })
	if _, err := CardHintLeaks([]string{"c-a"}, nil, w.journeys, w.excerpts, w.cards); !errors.Is(err, hintleak.ErrFormatChar) {
		t.Errorf("a hidden rune in a card value: err %v, want %v", err, hintleak.ErrFormatChar)
	}
}
