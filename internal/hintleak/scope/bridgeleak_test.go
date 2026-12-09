package scope

// JourneyRowHintLeaks on synthetic in-memory scopes (ADR-0057
// addendum 15 (2) and (8), addendum 16 (3) and (9), V20): every ranked challenge's journey row
// (title, tagline, bridge) is held to the hints of every challenge of the seat (ranked and
// unranked), each hint minus what the hint's challenge alone shows for free. The real tree,
// with the stories' overlays, is held to it by content_test.go (every scope, V5) and the
// replicas of bridge_test.go.
//
// The world: the ranked lane c-a, c-b, c-c (in this order; c-c has no hint) and the unranked
// lane c-u. Every challenge has a bridge; in TestJourneyRowHintLeaks_TitleTagline every
// challenge also has a title and a tagline. Each case edits a copy, and every case is also run
// with the ranked ids in other orders, which must not change the result.
//
// Which case kills which mutant (the mutants were applied by hand, one at a time, and the red
// output is in the PR body):
//
//	mutant                                                        killed by
//	M1 only the hint's own challenge's bridge is a target         "red: c-b's hint in c-a's bridge", "red: c-a's hint in c-b's bridge"
//	M2 the own bridge and the one right before the hint's          "red: c-a's hint in c-b's bridge" (and the reordered runs)
//	   challenge are the targets
//	M3 Free = the scope's Free (every ranked challenge's)           "red: only a third challenge (c-c) shows the words in a step"
//	M4 Free = the hint's and the bridge owner's Free                "red: only the bridge's own challenge shows the words"
//	M5 the hints are those of ids only (not unranked)               "red: the unranked c-u's hint in c-a's bridge"
//	M6 a bridge of a challenge without a hint is skipped            "red: c-a's hint in c-c's bridge (c-c has no hint)", checked of the control
//	M7 the unranked lane's bridges are targets too                 "not a target: c-a's hint in the unranked c-u's bridge", checked of the control
//	M8 a card is Free                                              "red: the words are free only in c-a's card"
//	B1 rowItems drops the tagline                                  "red: c-a's hint in c-b's tagline", the control's checked
//	B2 the unranked lane's rows are targets too                    the control's checked, "not a target: ... c-u's title and tagline"
//	B3 a row's title is Free for its own challenge's hints         "red: c-a's hint in c-a's own title"
//	B4 rowItems drops the bridge                                   the bridge cases of TestJourneyRowHintLeaks_Bridges

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
)

// The synthetic hint sentences of c-b and of the unranked c-u (c-a's is cardLeakHint; each
// is longer than GramRunes runes without whitespace).
const (
	bridgeLeakHintB = "another-hint-of-c-b-psi-4410"
	bridgeLeakHintU = "lane-u-clue-words-sigma-91fe"
)

var (
	bridgeLeakRanked   = []string{"c-a", "c-b", "c-c"}
	bridgeLeakUnranked = []string{"c-u"}
)

func newBridgeLeakWorld() cardLeakWorld {
	w := newCardLeakWorld()
	w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge = "a bridge of c-a" })
	w.setJourney("c-b", func(j *catalog.Journey) {
		j.Bridge = "a bridge of c-b"
		j.Hints = catalog.JourneyHints{{Kind: "solution", Text: bridgeLeakHintB}}
	})
	w.journeys["c-c"] = catalog.Journey{Briefing: "a briefing of c-c", Bridge: "a bridge of c-c",
		Steps: []catalog.JourneyStep{{Label: "step of c-c", Detail: "detail of c-c"}}}
	w.journeys["c-u"] = catalog.Journey{Briefing: "a briefing of c-u", Bridge: "a bridge of c-u",
		Steps: []catalog.JourneyStep{{Label: "step of c-u", Detail: "detail of c-u"}},
		Hints: catalog.JourneyHints{{Kind: "solution", Text: "hint: " + bridgeLeakHintU}}}
	return w
}

// newRowLeakWorld is newBridgeLeakWorld with a title and a tagline on every journey (each 10
// runes or more without whitespace, so a hint's words in it are an n-gram away from a red).
func newRowLeakWorld() cardLeakWorld {
	w := newBridgeLeakWorld()
	for _, id := range []string{"c-a", "c-b", "c-c", "c-u"} {
		w.setJourney(id, func(j *catalog.Journey) { j.Title, j.Tagline = "the title of "+id, "the tagline of "+id })
	}
	return w
}

// bridgeLeaks is the one call of JourneyRowHintLeaks in this file.
func bridgeLeaks(w cardLeakWorld, ids, unranked []string) ([]hintleak.Violation, int, error) {
	return JourneyRowHintLeaks(ids, unranked, w.journeys, w.excerpts)
}

// rowLeakCase is a case of runRowLeakCases.
type rowLeakCase struct {
	name          string
	ids, unranked []string // nil ids: bridgeLeakRanked and bridgeLeakUnranked
	edit          func(w cardLeakWorld)
	wantTargets   []string // the Target of each violation, sorted and compacted (nil: green)
	wantSources   []string // the HintSources of every violation
	wantChecked   int
}

// reorderings are ids reversed and rotated by one (nil when there is nothing to reorder).
func reorderings(ids []string) [][]string {
	if len(ids) < 2 {
		return nil
	}
	rev := slices.Clone(ids)
	slices.Reverse(rev)
	rot := append(slices.Clone(ids[1:]), ids[0])
	return [][]string{rev, rot}
}

// both runs the edits in order.
func both(fs ...func(w cardLeakWorld)) func(w cardLeakWorld) {
	return func(w cardLeakWorld) {
		for _, f := range fs {
			f(w)
		}
	}
}

func TestJourneyRowHintLeaks_Bridges(t *testing.T) {
	appendBridge := func(id, text string) func(w cardLeakWorld) {
		return func(w cardLeakWorld) { w.setJourney(id, func(j *catalog.Journey) { j.Bridge += " " + text }) }
	}
	runRowLeakCases(t, newBridgeLeakWorld, []rowLeakCase{
		{name: "green: no bridge carries a hint", edit: func(cardLeakWorld) {}, wantChecked: 3},
		{name: "red: c-a's hint in c-a's own bridge", edit: appendBridge("c-a", cardLeakHint),
			wantTargets: []string{"c-a bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "red: c-b's hint in c-a's bridge (the bridge shown right before c-b)", edit: appendBridge("c-a", bridgeLeakHintB),
			wantTargets: []string{"c-a bridge"}, wantSources: []string{"c-b hints[1]"}, wantChecked: 3},
		{name: "red: c-a's hint in c-b's bridge (not the bridge right before c-a)", edit: appendBridge("c-b", cardLeakHint),
			wantTargets: []string{"c-b bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "red: c-a's hint in two other bridges", edit: both(appendBridge("c-b", cardLeakHint), appendBridge("c-c", cardLeakHint)),
			wantTargets: []string{"c-b bridge", "c-c bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "green: the hint's challenge c-a shows the words in its own briefing",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}), wantChecked: 3},
		{name: "green: the hint's challenge c-a shows the words in a step",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Steps[0].Detail += " " + cardLeakHint })
			}), wantChecked: 3},
		{name: "green: the hint's challenge c-a shows the words in its rule.yaml",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				ex := w.excerpts["c-a"]
				ex.Rules[0].Desc = cardLeakHint
				w.excerpts["c-a"] = ex
			}), wantChecked: 3},
		{name: "red: only the bridge's own challenge shows the words (c-b's briefing)",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-b", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}), wantTargets: []string{"c-b bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "red: only a third challenge (c-c) shows the words in a step",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-c", func(j *catalog.Journey) { j.Steps[0].Detail += " " + cardLeakHint })
			}), wantTargets: []string{"c-b bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "red: only the unranked c-u shows the words in its briefing",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-u", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}), wantTargets: []string{"c-b bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "red: the words are free only in c-a's card (a card is not Free for a bridge)",
			edit: both(appendBridge("c-b", cardLeakHint), func(w cardLeakWorld) {
				w.setCard("c-a", func(c *catalog.Card) { c.Summary += " " + cardLeakHint })
			}), wantTargets: []string{"c-b bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "red: the unranked c-u's hint in c-a's bridge", edit: appendBridge("c-a", bridgeLeakHintU),
			wantTargets: []string{"c-a bridge"}, wantSources: []string{"c-u hints[1]"}, wantChecked: 3},
		{name: "green: the unranked c-u shows its own hint's words in its briefing",
			edit: both(appendBridge("c-a", bridgeLeakHintU), func(w cardLeakWorld) {
				w.setJourney("c-u", func(j *catalog.Journey) { j.Briefing += " " + bridgeLeakHintU })
			}), wantChecked: 3},
		{name: "not a target: c-a's hint in the unranked c-u's bridge", edit: appendBridge("c-u", cardLeakHint),
			wantChecked: 3},
		{name: "red: c-a's hint in c-c's bridge (c-c has no hint)", edit: appendBridge("c-c", cardLeakHint),
			wantTargets: []string{"c-c bridge"}, wantSources: []string{"c-a hints[1]"}, wantChecked: 3},
		{name: "not held: the hint's challenge c-a is in neither lane", ids: []string{"c-b", "c-c"}, unranked: []string{},
			edit: appendBridge("c-b", cardLeakHint), wantChecked: 2},
		{name: "not held: an empty bridge", edit: func(w cardLeakWorld) {
			w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge = "" })
		}, wantChecked: 2},
		{name: "no bridge in the ranked lane: nothing held", edit: func(w cardLeakWorld) {
			for _, id := range bridgeLeakRanked {
				w.setJourney(id, func(j *catalog.Journey) { j.Bridge = "" })
			}
		}, wantChecked: 0},
		{name: "no hint in the seat: nothing held", edit: func(w cardLeakWorld) {
			for _, id := range []string{"c-a", "c-b", "c-u"} {
				w.setJourney(id, func(j *catalog.Journey) { j.Hints = nil })
			}
		}, wantChecked: 0},
	})
}

// TestJourneyRowHintLeaks_TitleTagline is addendum 16 (9), V20 widened: the title and the
// tagline of a ranked row are held like its bridge; the unranked rows' are not.
func TestJourneyRowHintLeaks_TitleTagline(t *testing.T) {
	appendTo := func(id, field, text string) func(w cardLeakWorld) {
		return func(w cardLeakWorld) {
			w.setJourney(id, func(j *catalog.Journey) {
				*map[string]*string{"title": &j.Title, "tagline": &j.Tagline}[field] += " " + text
			})
		}
	}
	ca := []string{"c-a hints[1]"}
	runRowLeakCases(t, newRowLeakWorld, []rowLeakCase{
		{name: "green: no title or tagline carries a hint (3 ranked rows x 3 texts)", edit: func(cardLeakWorld) {}, wantChecked: 9},
		{name: "red: c-a's hint in c-b's title", edit: appendTo("c-b", "title", cardLeakHint),
			wantTargets: []string{"c-b title"}, wantSources: ca, wantChecked: 9},
		{name: "red: c-a's hint in c-b's tagline", edit: appendTo("c-b", "tagline", cardLeakHint),
			wantTargets: []string{"c-b tagline"}, wantSources: ca, wantChecked: 9},
		{name: "red: c-a's hint in c-a's own title (a row's text is not Free for its own challenge)", edit: appendTo("c-a", "title", cardLeakHint),
			wantTargets: []string{"c-a title"}, wantSources: ca, wantChecked: 9},
		{name: "red: c-a's hint in c-a's own tagline", edit: appendTo("c-a", "tagline", cardLeakHint),
			wantTargets: []string{"c-a tagline"}, wantSources: ca, wantChecked: 9},
		{name: "red: the unranked c-u's hint in c-c's title", edit: appendTo("c-c", "title", bridgeLeakHintU),
			wantTargets: []string{"c-c title"}, wantSources: []string{"c-u hints[1]"}, wantChecked: 9},
		{name: "green: the hint's challenge c-a shows the words in its own briefing",
			edit: both(appendTo("c-b", "title", cardLeakHint), appendTo("c-b", "tagline", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}), wantChecked: 9},
		{name: "red: only the row's own challenge c-b shows the words in its briefing",
			edit: both(appendTo("c-b", "title", cardLeakHint), func(w cardLeakWorld) {
				w.setJourney("c-b", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}), wantTargets: []string{"c-b title"}, wantSources: ca, wantChecked: 9},
		{name: "not a target: c-a's hint in the unranked c-u's title and tagline",
			edit: both(appendTo("c-u", "title", cardLeakHint), appendTo("c-u", "tagline", cardLeakHint)), wantChecked: 9},
		{name: "not held: c-a's empty title and tagline", edit: func(w cardLeakWorld) {
			w.setJourney("c-a", func(j *catalog.Journey) { j.Title, j.Tagline = "", "" })
		}, wantChecked: 7},
	})
}

// runRowLeakCases runs each case on a fresh world, with the ranked ids also reordered.
func runRowLeakCases(t *testing.T, newWorld func() cardLeakWorld, cases []rowLeakCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids, unranked := tc.ids, tc.unranked
			if ids == nil {
				ids, unranked = bridgeLeakRanked, bridgeLeakUnranked
			}
			w := newWorld()
			tc.edit(w)
			vs, checked, err := bridgeLeaks(w, ids, unranked)
			if err != nil {
				t.Fatalf("JourneyRowHintLeaks: %v", err)
			}
			var got []string
			for _, v := range vs {
				got = append(got, v.Target)
				if !slices.Equal(v.HintSources, tc.wantSources) {
					t.Errorf("violation %s %q: hint sources %v, want %v", v.Target, v.Gram, v.HintSources, tc.wantSources)
				}
			}
			got = slices.Compact(got)
			if !slices.Equal(got, tc.wantTargets) || checked != tc.wantChecked {
				t.Fatalf("targets %v checked %d, want %v and %d", got, checked, tc.wantTargets, tc.wantChecked)
			}
			// The order of the ranked lane does not change the result (addendum 15 (2)).
			for _, other := range reorderings(ids) {
				ovs, ochecked, oerr := bridgeLeaks(w, other, unranked)
				if oerr != nil || ochecked != checked || !reflect.DeepEqual(ovs, vs) {
					t.Errorf("ids %v: %v checked %d err %v, want the result of %v: %v checked %d", other, ovs, ochecked, oerr, ids, vs, checked)
				}
			}
		})
	}
}

func TestJourneyRowHintLeaks_Errors(t *testing.T) {
	for _, field := range []string{"title", "tagline", "bridge"} {
		w := newRowLeakWorld()
		w.setJourney("c-b", func(j *catalog.Journey) {
			*map[string]*string{"title": &j.Title, "tagline": &j.Tagline, "bridge": &j.Bridge}[field] += " \u200B"
		})
		if _, _, err := bridgeLeaks(w, bridgeLeakRanked, bridgeLeakUnranked); !errors.Is(err, hintleak.ErrFormatChar) {
			t.Errorf("a hidden rune in a %s: err = %v, want ErrFormatChar", field, err)
		}
	}
}
