package scope

// BridgeHintLeaks on synthetic in-memory scopes (ADR-0057 addendum 13 (5) V20): a ranked
// challenge's bridge must not carry an n-gram of its own hints that the challenge does not
// show for free. The real tree, with the stories' overlays, is held to it by content_test.go
// (every scope, V5) and the replicas of bridge_test.go.

import (
	"errors"
	"slices"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
)

func newBridgeLeakWorld() cardLeakWorld {
	w := newCardLeakWorld()
	w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge = "a bridge of c-a" })
	w.setJourney("c-b", func(j *catalog.Journey) { j.Bridge = "a bridge of c-b" })
	return w
}

func TestBridgeHintLeaks(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ids         []string
		edit        func(w cardLeakWorld)
		wantTargets []string // the Target of each violation, sorted
		wantChecked int
	}{
		{"green: the bridges carry nothing of the hints", []string{"c-a", "c-b"}, func(cardLeakWorld) {}, nil, 2},
		{"red: a hint of c-a in c-a's bridge", []string{"c-a", "c-b"},
			func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge += " " + cardLeakHint })
			}, []string{"c-a bridge"}, 2},
		{"green: c-a shows the words for free in its own briefing", []string{"c-a", "c-b"},
			func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge += " " + cardLeakHint; j.Briefing += " " + cardLeakHint })
			}, nil, 2},
		{"red: the words are free only in ANOTHER challenge's briefing", []string{"c-a", "c-b"},
			func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge += " " + cardLeakHint })
				w.setJourney("c-b", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })
			}, []string{"c-a bridge"}, 2},
		{"red: the words are only in c-a's card (a card does not make a bridge's words free)", []string{"c-a", "c-b"},
			func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge += " " + cardLeakHint })
				w.setCard("c-a", func(c *catalog.Card) { c.Summary += " " + cardLeakHint })
			}, []string{"c-a bridge"}, 2},
		{"not held: c-a is not in ids (not ranked)", []string{"c-b"},
			func(w cardLeakWorld) {
				w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge += " " + cardLeakHint })
			}, nil, 1},
		{"not held: an empty bridge", []string{"c-a", "c-b"},
			func(w cardLeakWorld) { w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge = "" }) }, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newBridgeLeakWorld()
			tc.edit(w)
			vs, checked, err := BridgeHintLeaks(tc.ids, w.journeys, w.excerpts)
			if err != nil {
				t.Fatalf("BridgeHintLeaks: %v", err)
			}
			var got []string
			for _, v := range vs {
				got = append(got, v.Target)
				if !slices.Equal(v.HintSources, []string{"c-a hints[1]"}) {
					t.Errorf("violation %s: hint sources %v, want [c-a hints[1]]", v.Target, v.HintSources)
				}
			}
			got = slices.Compact(got)
			if !slices.Equal(got, tc.wantTargets) || checked != tc.wantChecked {
				t.Fatalf("targets %v checked %d, want %v and %d", got, checked, tc.wantTargets, tc.wantChecked)
			}
		})
	}
}

func TestBridgeHintLeaks_Errors(t *testing.T) {
	w := newBridgeLeakWorld()
	w.setJourney("c-a", func(j *catalog.Journey) { j.Bridge += " \u200B" })
	if _, _, err := BridgeHintLeaks([]string{"c-a"}, w.journeys, w.excerpts); !errors.Is(err, hintleak.ErrFormatChar) {
		t.Fatalf("a hidden rune in a bridge: err = %v, want ErrFormatChar", err)
	}
}
