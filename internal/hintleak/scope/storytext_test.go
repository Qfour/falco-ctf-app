package scope

// StoryTextHintLeaks on synthetic in-memory scopes (ADR-0057 addendum 16 (2), (4), (5) and (9),
// V21): the story's text that GET /api/story returns whatever the progress (title, summary,
// every act's title, intro and bridge, the epilogue's title and text) is held to the hints of
// every challenge of the seat (ranked and unranked), each hint minus what the hint's challenge
// alone shows for free. The real tree is held to it by content_test.go (every story's scope, V5).
//
// The world is bridgeleak_test.go's (the ranked lane c-a, c-b, c-c, where c-c has no hint, and
// the unranked c-u) and c-x, a challenge outside the seat with a hint of its own. The story has
// a prologue (opening), a main act (middle) and an act taken with from: (taken), and an
// epilogue: 12 texts. Each case edits a copy, and every case is also run with the ranked ids in
// other orders and with the acts reversed, which must not change the result.
//
// Which case kills which mutant (the mutants were applied by hand, one at a time, and the red
// output is in the PR body):
//
//	mutant                                                   killed by
//	A1 StoryTextItems drops the acts' intro                  "red: c-a's hint in the main act's intro", the control's checked
//	A2 the act taken with from: / the prologue is skipped    "red: c-a's hint in the intro of the act taken with from:", "... the prologue's intro"
//	A3 the epilogue is dropped (nil handled the wrong way)   "red: c-a's hint in the epilogue's title", "... text"
//	A4 Free = the scope's Free (every challenge of the seat) "red: only another challenge (c-b) shows the words in its briefing"
//	A5 the story's text is Free                              "red: the same words in two texts of the story"
//	A6 the hints are those of ids only (not unranked)        "red: the unranked c-u's hint in the summary"
//	A7 a challenge outside the seat holds hints too          "green: the hint of c-x, a challenge outside the seat"
//	A8 the journey's bridges are V21 targets too             "not a V21 target: c-a's hint in c-b's journey bridge", the control's checked
//	A9 checked is always len(targets)                        "no hint in the seat: nothing held"

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
)

// The synthetic hint of c-x, outside the seat (longer than GramRunes runes without whitespace).
const storyTextHintX = "outside-seat-hint-chi-5b07"

func newStoryTextWorld() cardLeakWorld {
	w := newBridgeLeakWorld()
	w.journeys["c-x"] = catalog.Journey{Briefing: "a briefing of c-x",
		Hints: catalog.JourneyHints{{Kind: "solution", Text: storyTextHintX}}}
	return w
}

func newStoryTextDef() *catalog.StoryDef {
	return &catalog.StoryDef{
		ID: "story-one", Title: "a story title", Summary: "a story summary",
		Acts: []catalog.Act{
			{ID: "opening", Kind: catalog.ActPrologue, Title: "a prologue title", Intro: "a prologue intro", Challenges: []string{"c-a"}},
			{ID: "middle", Kind: catalog.ActMain, Title: "a main title", Intro: "a main intro", Bridge: "a main bridge", Challenges: []string{"c-b"}},
			{ID: "taken", Kind: catalog.ActMain, Title: "a taken title", Intro: "a taken intro", Bridge: "a taken bridge", From: "story-two/act-x"},
		},
		Epilogue: &catalog.Epilogue{Title: "an epilogue title", Text: "an epilogue text"},
	}
}

// reversedActs is a copy of d with its acts in the reverse order.
func reversedActs(d *catalog.StoryDef) *catalog.StoryDef {
	c := *d
	c.Acts = slices.Clone(d.Acts)
	slices.Reverse(c.Acts)
	return &c
}

func TestStoryTextItems(t *testing.T) {
	var got []string
	for _, it := range StoryTextItems(newStoryTextDef()) {
		got = append(got, it.Source)
	}
	// Only the story's text: no journey row ("<id> bridge") and no card ("<id> card.yaml ...").
	want := []string{"story title", "story summary",
		"act opening title", "act opening intro",
		"act middle title", "act middle intro", "act middle bridge",
		"act taken title", "act taken intro", "act taken bridge",
		"epilogue title", "epilogue text"}
	if !slices.Equal(got, want) {
		t.Fatalf("sources %v, want %v", got, want)
	}
	if items := StoryTextItems(nil); items != nil {
		t.Fatalf("no story: %v, want nil", items)
	}
}

func TestStoryTextHintLeaks(t *testing.T) {
	type edit = func(w cardLeakWorld, d *catalog.StoryDef)
	type field = func(d *catalog.StoryDef) *string
	in := func(f field, text string) edit {
		return func(_ cardLeakWorld, d *catalog.StoryDef) { p := f(d); *p += " " + text }
	}
	act := func(i int, f func(a *catalog.Act) *string) field {
		return func(d *catalog.StoryDef) *string { return f(&d.Acts[i]) }
	}
	title := func(a *catalog.Act) *string { return &a.Title }
	intro := func(a *catalog.Act) *string { return &a.Intro }
	bridge := func(a *catalog.Act) *string { return &a.Bridge }
	summary := func(d *catalog.StoryDef) *string { return &d.Summary }
	journey := func(id string, fn func(j *catalog.Journey)) edit {
		return func(w cardLeakWorld, _ *catalog.StoryDef) { w.setJourney(id, fn) }
	}
	both := func(es ...edit) edit {
		return func(w cardLeakWorld, d *catalog.StoryDef) {
			for _, e := range es {
				e(w, d)
			}
		}
	}
	inSummary := in(summary, cardLeakHint)
	ca := []string{"c-a hints[1]"}
	for _, tc := range []struct {
		name        string
		edit        edit
		wantTargets []string // the Target of each violation, sorted and compacted (nil: green)
		wantSources []string // the HintSources of every violation
		wantChecked int
	}{
		{"green: no text of the story carries a hint", func(cardLeakWorld, *catalog.StoryDef) {}, nil, nil, 12},
		{"red: c-a's hint in the story's title", in(func(d *catalog.StoryDef) *string { return &d.Title }, cardLeakHint),
			[]string{"story title"}, ca, 12},
		{"red: c-a's hint in the story's summary", inSummary, []string{"story summary"}, ca, 12},
		{"red: c-a's hint in the main act's title", in(act(1, title), cardLeakHint), []string{"act middle title"}, ca, 12},
		{"red: c-a's hint in the main act's intro", in(act(1, intro), cardLeakHint), []string{"act middle intro"}, ca, 12},
		{"red: c-a's hint in the main act's bridge", in(act(1, bridge), cardLeakHint), []string{"act middle bridge"}, ca, 12},
		{"red: c-a's hint in the intro of the act taken with from:", in(act(2, intro), cardLeakHint), []string{"act taken intro"}, ca, 12},
		{"red: c-a's hint in the prologue's intro", in(act(0, intro), cardLeakHint), []string{"act opening intro"}, ca, 12},
		{"red: c-a's hint in the epilogue's title", in(func(d *catalog.StoryDef) *string { return &d.Epilogue.Title }, cardLeakHint),
			[]string{"epilogue title"}, ca, 12},
		{"red: c-a's hint in the epilogue's text", in(func(d *catalog.StoryDef) *string { return &d.Epilogue.Text }, cardLeakHint),
			[]string{"epilogue text"}, ca, 12},
		{"red: the unranked c-u's hint in the summary", in(summary, bridgeLeakHintU), []string{"story summary"}, []string{"c-u hints[1]"}, 12},
		{"red: only another challenge (c-b) shows the words in its briefing",
			both(inSummary, journey("c-b", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })), []string{"story summary"}, ca, 12},
		{"red: the words are free only in c-a's card (a card is not Free for the story's text)",
			both(inSummary, func(w cardLeakWorld, _ *catalog.StoryDef) {
				w.setCard("c-a", func(c *catalog.Card) { c.Summary += " " + cardLeakHint })
			}), []string{"story summary"}, ca, 12},
		{"red: the same words in two texts of the story (a story's text is not Free for another)",
			both(inSummary, in(act(1, intro), cardLeakHint)), []string{"act middle intro", "story summary"}, ca, 12},
		{"green: the hint's challenge c-a shows the words in its own briefing",
			both(inSummary, journey("c-a", func(j *catalog.Journey) { j.Briefing += " " + cardLeakHint })), nil, nil, 12},
		{"green: the hint's challenge c-a shows the words in a step",
			both(inSummary, journey("c-a", func(j *catalog.Journey) { j.Steps[0].Label += " " + cardLeakHint })), nil, nil, 12},
		{"green: the hint's challenge c-a shows the words in a question's prompt",
			both(inSummary, journey("c-a", func(j *catalog.Journey) {
				j.Questions = []catalog.JourneyQuestion{{ID: "q1", Prompt: cardLeakHint}}
			})), nil, nil, 12},
		{"green: the hint's challenge c-a shows the words in its rule.yaml",
			both(inSummary, func(w cardLeakWorld, _ *catalog.StoryDef) {
				ex := w.excerpts["c-a"]
				ex.Rules[0].Output = cardLeakHint
				w.excerpts["c-a"] = ex
			}), nil, nil, 12},
		{"green: the hint of c-x, a challenge outside the seat", in(summary, storyTextHintX), nil, nil, 12},
		{"not a V21 target: c-a's hint in c-b's journey bridge (V20's)",
			journey("c-b", func(j *catalog.Journey) { j.Bridge += " " + cardLeakHint }), nil, nil, 12},
		{"not held: an empty intro", func(_ cardLeakWorld, d *catalog.StoryDef) { d.Acts[1].Intro = "" }, nil, nil, 11},
		{"no epilogue: its title and text are not held", func(_ cardLeakWorld, d *catalog.StoryDef) { d.Epilogue = nil }, nil, nil, 10},
		{"no hint in the seat: nothing held", func(w cardLeakWorld, d *catalog.StoryDef) {
			for _, id := range []string{"c-a", "c-b", "c-u"} {
				w.setJourney(id, func(j *catalog.Journey) { j.Hints = nil })
			}
			d.Summary += " " + storyTextHintX
		}, nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, d := newStoryTextWorld(), newStoryTextDef()
			tc.edit(w, d)
			vs, checked, err := StoryTextHintLeaks(bridgeLeakRanked, bridgeLeakUnranked, d, w.journeys, w.excerpts)
			if err != nil {
				t.Fatalf("StoryTextHintLeaks: %v", err)
			}
			var own []string
			for _, it := range StoryTextItems(d) {
				own = append(own, it.Source)
			}
			var got []string
			for _, v := range vs {
				got = append(got, v.Target)
				if !slices.Contains(own, v.Target) {
					t.Errorf("violation %s %q: not a text of the story %v (each shown text is held once)", v.Target, v.Gram, own)
				}
				if !slices.Equal(v.HintSources, tc.wantSources) {
					t.Errorf("violation %s %q: hint sources %v, want %v", v.Target, v.Gram, v.HintSources, tc.wantSources)
				}
			}
			got = slices.Compact(got)
			if !slices.Equal(got, tc.wantTargets) || checked != tc.wantChecked {
				t.Fatalf("targets %v checked %d, want %v and %d", got, checked, tc.wantTargets, tc.wantChecked)
			}
			// Neither the order of the ranked lane nor that of the acts changes the result
			// (addendum 16 (2)).
			for _, other := range reorderings(bridgeLeakRanked) {
				for _, od := range []*catalog.StoryDef{d, reversedActs(d)} {
					ovs, ochecked, oerr := StoryTextHintLeaks(other, bridgeLeakUnranked, od, w.journeys, w.excerpts)
					if oerr != nil || ochecked != checked || !reflect.DeepEqual(ovs, vs) {
						t.Errorf("ids %v: %v checked %d err %v, want %v checked %d", other, ovs, ochecked, oerr, vs, checked)
					}
				}
			}
		})
	}
}

func TestStoryTextHintLeaks_NoStory(t *testing.T) {
	w := newStoryTextWorld()
	for name, d := range map[string]*catalog.StoryDef{"no story (full)": nil, "a story with no text": {}} {
		if vs, checked, err := StoryTextHintLeaks(bridgeLeakRanked, bridgeLeakUnranked, d, w.journeys, w.excerpts); vs != nil || checked != 0 || err != nil {
			t.Errorf("%s: %v, %d, %v; want nil, 0, nil", name, vs, checked, err)
		}
	}
}

func TestStoryTextHintLeaks_Errors(t *testing.T) {
	w, d := newStoryTextWorld(), newStoryTextDef()
	d.Acts[1].Intro += " \u200B"
	if _, _, err := StoryTextHintLeaks(bridgeLeakRanked, bridgeLeakUnranked, d, w.journeys, w.excerpts); !errors.Is(err, hintleak.ErrFormatChar) {
		t.Fatalf("a hidden rune in an act's intro: err = %v, want ErrFormatChar", err)
	}
}
