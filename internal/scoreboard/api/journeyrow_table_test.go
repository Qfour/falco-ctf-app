package api

// ADR-0057 addendum 16 (3) and (9), V20 widened: the closed table of the string fields of the
// journey's rows (missionView; closedRow while the unranked lane is closed). Every string leaf
// is in one class: target (V20, scope.JourneyRowItems: tagline, bridge), v21 (the act's
// title, scope.StoryTextItems holds it), card (scope.CardHintLeaks holds it; the rows of
// storyStringTable's cards[].card, so the two tables class oapi.Card alike, and `title`, the
// card's title, ADR-0057 V24) or excluded (with why). The walker and the class type are
// storytext_table_test.go's.
//
// The class card is no way out of the checks (ADR-0057 addendum 21 (2)): a leaf that carries a
// card's mark must be classed card, and a card leaf that is not under `card.` must declare the
// `card.` leaf it copies (journeyRowCardCopies), whose value it has on every row that has it.
//
// The tests: the string leaves of missionView and closedRow = the keys of the table, and a
// closed row has no target; a handler over journeys with a unique mark in every string field
// builds the ranked rows (rankedJourney) and the closed lane's rows (laneRows), and the marks at
// target paths = the texts of scope.JourneyRowItems (a bijection), the marks at v21 paths are
// texts of scope.StoryTextItems, and no other path carries the journey's text but docsUrl. An
// open lane's row is a missionView too (its leaves are this table's), but its text is no V20
// target (addendum 15 (3)): only the ranked rows are compared to scope.JourneyRowItems.
//
// Mutants (by hand, one at a time) and their killers: docsUrl classed target like the tagline
// (TargetsAreJourneyRowItems), the row of act removed (IsTheLeavesOfTheRows), tagline classed
// excluded (TargetsAreJourneyRowItems), title classed excluded (the card's mark of
// TargetsAreJourneyRowItems), title classed target or rowItems giving a title back (the
// bijection of TargetsAreJourneyRowItems; the latter does not compile: catalog.Journey has no
// title), a card leaf with no copy declared (IsTheLeavesOfTheRows), a copy of another value
// (CardCopiesEqualTheCard).

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak/scope"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

const classV21 storyTextClass = "v21" // scope.StoryTextItems (V21)

const (
	whyRowText = "the journey.yaml's text, returned on every ranked row whatever the status (V20, scope.JourneyRowItems)"
	whyDocsURL = "a URL of the docs site, which renders no hint (docs-site/gen-pages.py 13-16)"
)

// journeyRowCardCopies are the card leaves of journeyRowTable that are not under `card.`: each
// with the `card.` leaf it copies (ADR-0057 addendum 21 (2); a second one is Signpost 43).
var journeyRowCardCopies = map[string]string{"title": "card.title"}

// journeyRowTable is addendum 16 (9)'s table of the journey's rows, one row per path. It is
// the source of truth.
var journeyRowTable = func() map[string]storyTextRow {
	t := map[string]storyTextRow{
		"title":         {classCard, "the copy of the card's `title`: the same value as card.title on every row (ADR-0057 V24); scope.CardHintLeaks holds it"},
		"tagline":       {classTarget, whyRowText},
		"bridge":        {classTarget, whyRowText + " (after the story's overlay)"},
		"chapter.title": {classV21, "the act's title (story.yaml acts[].title), a V21 target"},
		"docsUrl":       {classExcluded, whyDocsURL},
		"id":            {classExcluded, whyID},
		"act":           {classExcluded, whyID},
		"type":          {classExcluded, whyEnum},
		"status":        {classExcluded, whyEnum},
		"lane":          {classExcluded, whyEnum},
	}
	for p, r := range storyStringTable {
		if rest, ok := strings.CutPrefix(p, "cards[].card."); ok {
			t["card."+rest] = r
		}
	}
	return t
}()

func TestJourneyRowTable_IsTheLeavesOfTheRows(t *testing.T) {
	leaves := map[string]bool{}
	for _, typ := range []reflect.Type{reflect.TypeFor[missionView](), reflect.TypeFor[closedRow]()} {
		ps, err := jsonStringPaths(typ)
		if err != nil || len(ps) == 0 {
			t.Fatalf("walking %s: %v leaves, %v (a walk that finds nothing is not a pass)", typ, len(ps), err)
		}
		for _, p := range ps {
			leaves[p] = true
			if _, ok := journeyRowTable[p]; !ok {
				t.Errorf("%q is a string leaf of %s and is not in the table (class it: target, v21, card or excluded with why)", p, typ)
			} else if c := journeyRowTable[p].class; typ == reflect.TypeFor[closedRow]() && (c == classTarget || c == classV21) {
				t.Errorf("%q of a closed row is classed %s: a closed row shows the card and the lane only (D4 boundary 6)", p, c)
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(journeyRowTable)) {
		if !leaves[p] {
			t.Errorf("the table's row %q is no string leaf of missionView or closedRow", p)
		}
		if r := journeyRowTable[p]; !slices.Contains([]storyTextClass{classTarget, classV21, classCard, classExcluded}, r.class) || r.why == "" {
			t.Errorf("the table's row %q is %+v: a class of the four and a why are needed", p, r)
		}
		src, declared := journeyRowCardCopies[p]
		underCard := strings.HasPrefix(p, "card.")
		switch {
		case journeyRowTable[p].class == classCard && !underCard && !declared:
			t.Errorf("%q is classed card, is not under card. and declares no card leaf it copies (journeyRowCardCopies)", p)
		case declared && (underCard || journeyRowTable[p].class != classCard || !strings.HasPrefix(src, "card.") || journeyRowTable[src].class != classCard):
			t.Errorf("%q declares it copies %q: a copy is a card leaf outside card. of a card leaf under card.", p, src)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(journeyRowCardCopies)) {
		if _, ok := journeyRowTable[p]; !ok {
			t.Errorf("journeyRowCardCopies declares %q, which is no row of the table", p)
		}
	}
}

// TestJourneyRowTable_CardCopiesEqualTheCard: on every marked row that has a copy's leaf, its
// value is the value of the card leaf it copies (ADR-0057 addendum 21 (2)).
func TestJourneyRowTable_CardCopiesEqualTheCard(t *testing.T) {
	_, _, _, rows, _ := markedJourneyRows(t)
	compared := map[string]int{}
	for _, row := range rows {
		leaves, err := jsonStringLeaves(row)
		if err != nil {
			t.Fatalf("walking the row %+v: %v", row, err)
		}
		values := map[string]string{}
		for _, l := range leaves {
			values[l.path] = l.value
		}
		for p, src := range journeyRowCardCopies {
			v, ok := values[p]
			if !ok {
				continue
			}
			if w, has := values[src]; !has || v != w || cardMarkRE.FindString(v) != v {
				t.Errorf("the row of %v: %q is %q, %q is %q; want the card's value (a card mark) at both", values["id"], p, v, src, w)
			}
			compared[p]++
		}
	}
	for p := range journeyRowCardCopies {
		if compared[p] == 0 {
			t.Errorf("no marked row has %q: a comparison of nothing is not a pass", p)
		}
	}
}

var journeyMarkRE = regexp.MustCompile(`@j[0-9]{3}@`)

// markedJourneyRows are the rows of the journey for a seat over markedStory: the ranked c-a,
// c-b, c-c and the unranked c-u (its lane closed), each with a journey that has a unique mark
// ("@jNNN@") in every string field. ranked are the ids in order.
func markedJourneyRows(t *testing.T) (def *catalog.StoryDef, journeys catalog.Journeys, ranked []string, rows []any, docsMarks map[string]bool) {
	t.Helper()
	def, view := markedStory(t)
	n := 0
	journeys, docsMarks = catalog.Journeys{}, map[string]bool{}
	for _, id := range []string{"c-a", "c-b", "c-c", "c-u"} {
		var j catalog.Journey
		fillMarks(reflect.ValueOf(&j).Elem(), func() string { n++; return fmt.Sprintf("@j%03d@", n) })
		journeys[id], docsMarks[j.DocsURL] = j, true
	}
	ranked = []string{"c-a", "c-b", "c-c"}
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	us, err := scoring.OpenUnrankedStore(filepath.Join(dir, scoring.UnrankedDBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = us.Close() })
	cat := catalog.Catalog{}
	for _, id := range ranked {
		cat[id] = catalog.Challenge{ID: id, Type: "trigger"}
	}
	lane, err := scoring.NewUnranked(catalog.Catalog{"c-u": {ID: "c-u", Type: "trigger"}}, []string{"c-u"}, us)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }
	h := New(cat, scoring.New(cat, s, now), s, slog.New(slog.NewJSONHandler(io.Discard, nil)), now, nil, nil, nil,
		JourneyConfig{Journeys: catalog.Journeys{"c-a": journeys["c-a"], "c-b": journeys["c-b"], "c-c": journeys["c-c"]}, Order: ranked, DocsBaseURL: "https://docs.example"},
		DetectConfig{}, BoardConfig{}, IdentityConfig{ExpectedEmailDomain: "ctf.local"}).
		WithStory(view).WithUnranked(lane, catalog.Journeys{"c-u": journeys["c-u"]}, nil)
	_, missions, _, err := h.rankedJourney("alice", "")
	if err != nil {
		t.Fatalf("rankedJourney: %v", err)
	}
	closed, _, _, err := h.laneRows("alice", "")
	if err != nil || len(missions) != len(ranked) || len(closed) != 1 {
		t.Fatalf("rows: %d ranked, %d of the lane, %v; want %d and 1", len(missions), len(closed), err, len(ranked))
	}
	return def, journeys, ranked, append(missions, closed...), docsMarks
}

func TestJourneyRowTable_TargetsAreJourneyRowItems(t *testing.T) {
	def, journeys, ranked, rows, docsMarks := markedJourneyRows(t)
	storyTexts := map[string]bool{}
	for _, it := range scope.StoryTextItems(def) {
		storyTexts[it.Text] = true
	}
	var inRows, items []string
	marked := map[string]bool{}
	for _, row := range rows {
		_, closed := row.(closedRow)
		leaves, err := jsonStringLeaves(row)
		if err != nil {
			t.Fatalf("walking the row %+v: %v", row, err)
		}
		for _, l := range leaves {
			r := journeyRowTable[l.path]
			jm, dm := journeyMarkRE.FindString(l.value), defMarkRE.FindString(l.value)
			switch {
			case closed && (jm != "" || dm != ""):
				t.Errorf("a closed row carries %q at %q: a closed row shows nothing of the challenge's journey or the story", l.value, l.path)
			case r.class == classTarget:
				if l.value == "" || jm != l.value {
					t.Errorf("target %q is %q: a target carries the journey.yaml's text and nothing else", l.path, l.value)
				}
				inRows, marked[l.path] = append(inRows, l.value), true
			case r.class == classV21:
				if !storyTexts[l.value] {
					t.Errorf("v21 %q is %q, which is no text of scope.StoryTextItems", l.path, l.value)
				}
				marked[l.path] = true
			case jm != "" && !(r.why == whyDocsURL && docsMarks[jm]):
				t.Errorf("the journey.yaml's text %s is at %q, which the table classes %s: text a row shows is a target", jm, l.path, r.class)
			case dm != "":
				t.Errorf("the story.yaml's text %s is at %q, which the table classes %s", dm, l.path, r.class)
			case cardMarkRE.FindString(l.value) != "" && r.class != classCard:
				t.Errorf("a card's text %s is at %q, which the table classes %s: a card's text is classed card", cardMarkRE.FindString(l.value), l.path, r.class)
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(journeyRowTable)) {
		if c := journeyRowTable[p].class; (c == classTarget || c == classV21) && !marked[p] {
			t.Errorf("%s %q is in no ranked row of the marked journeys", c, p)
		}
	}
	for _, it := range scope.JourneyRowItems(ranked, journeys) {
		items = append(items, it.Text)
	}
	slices.Sort(inRows)
	slices.Sort(items)
	if len(inRows) == 0 {
		t.Fatal("no target in the rows of the marked journeys: a comparison of nothing is not a pass")
	}
	if !slices.Equal(inRows, items) {
		t.Errorf("the targets of the journey's rows and scope.JourneyRowItems differ (V20 must hold exactly what the ranked rows show):\n rows:  %v\n items: %v", inRows, items)
	}
}
