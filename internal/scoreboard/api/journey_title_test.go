package api

// ADR-0057 addendum 19 (5) and (8) PR-E1: a journey.yaml's title is optional, and the title of
// a journey row and of a detail (ranked, and of the open unranked lane) is the journey's title
// when it has one, else the card's title, else the id (a handler without a story view only:
// cmd/scoreboard refuses to start without a card). The real tree's 16 journeys all have a
// title today, so the story-api goldens pin that the value a participant sees does not move.
//
// This is not ADR-0057 V24 (the title always the card's, and the key refused): that is PR-E3.
//
// Mutant (by hand): rowTitle without the card's case (a journey without a title showing the
// id again) is killed by TestJourneyTitle_A57E1_JourneyElseCardElseID.

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

const e1JourneyTitle = "the journey's own title of c-a"

// e1Handler is a handler over markedStory's challenges: the ranked c-a (a journey with a
// title), c-b (a journey without one) and c-c (no journey), and the unranked c-u (a journey
// without a title). With view false it has no story view (no card). user has solved the
// ranked lane, so the unranked lane is open for user.
func e1Handler(t *testing.T, view bool, user string) *Handler {
	t.Helper()
	_, v := markedStory(t)
	if !view {
		v = nil
	}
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
	ranked := []string{"c-a", "c-b", "c-c"}
	cat := catalog.Catalog{}
	for _, id := range ranked {
		cat[id] = catalog.Challenge{ID: id, Type: "trigger"}
		if _, err := s.MarkSolved(user, id, "2026-12-09T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	lane, err := scoring.NewUnranked(catalog.Catalog{"c-u": {ID: "c-u", Type: "trigger"}}, []string{"c-u"}, us)
	if err != nil {
		t.Fatal(err)
	}
	journeys := catalog.Journeys{
		"c-a": {ChallengeID: "c-a", Title: e1JourneyTitle, Tagline: "tagline of c-a"},
		"c-b": {ChallengeID: "c-b", Tagline: "tagline of c-b"},
	}
	now := func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }
	grader := scoring.New(cat, s, now).WithOrder(ranked)
	if err := lane.Attach(grader); err != nil {
		t.Fatal(err)
	}
	h := New(cat, grader, s, slog.New(slog.NewJSONHandler(io.Discard, nil)), now, nil, nil, nil,
		JourneyConfig{Journeys: journeys, Order: ranked},
		DetectConfig{}, BoardConfig{}, IdentityConfig{ExpectedEmailDomain: "ctf.local"}).
		WithStory(v).WithUnranked(lane, catalog.Journeys{"c-u": {ChallengeID: "c-u", Tagline: "tagline of c-u"}}, nil)
	if !h.unranked.IsOpen(user) {
		t.Fatal("the unranked lane is not open after the ranked lane is solved")
	}
	return h
}

// e1Titles are the title of every row (by id) and of the detail of every challenge (by id)
// of user's journey on h.
func e1Titles(t *testing.T, h *Handler, user string) (rows, details map[string]string) {
	t.Helper()
	rows, details = map[string]string{}, map[string]string{}
	for _, id := range []string{"c-a", "c-b", "c-c"} {
		body, missions, _, err := h.rankedJourney(user, id)
		if err != nil {
			t.Fatalf("rankedJourney ?mission=%s: %v", id, err)
		}
		for _, m := range missions {
			mv := m.(missionView)
			rows[mv.ID] = mv.Title
		}
		d, _ := body["detail"].(map[string]any)
		if d == nil || d["id"] != id {
			t.Fatalf("?mission=%s: detail %v, want the challenge's", id, d)
		}
		details[id], _ = d["title"].(string)
	}
	laneRows, d, _, err := h.laneRows(user, "c-u")
	if err != nil || d == nil || len(laneRows) != 1 {
		t.Fatalf("laneRows ?mission=c-u: %d rows, detail %v, %v; want the open lane's 1 row and its detail", len(laneRows), d, err)
	}
	mv, ok := laneRows[0].(missionView)
	if !ok {
		t.Fatalf("the lane's row is %T, want an open row (missionView)", laneRows[0])
	}
	rows[mv.ID] = mv.Title
	details["c-u"], _ = d["title"].(string)
	return rows, details
}

func TestJourneyTitle_A57E1_JourneyElseCardElseID(t *testing.T) {
	const user = "user1"
	_, v := markedStory(t)
	card := func(id string) string {
		c := v.rowOf(id).card
		if c == nil || c.Title == "" {
			t.Fatalf("markedStory has no card title for %s", id)
		}
		return c.Title
	}
	for _, tc := range []struct {
		name string
		view bool
		want map[string]string
	}{
		{
			name: "with the story view: the journey's title, else the card's",
			view: true,
			want: map[string]string{"c-a": e1JourneyTitle, "c-b": card("c-b"), "c-c": card("c-c"), "c-u": card("c-u")},
		},
		{
			name: "without a story view (no card): the journey's title, else the id",
			view: false,
			want: map[string]string{"c-a": e1JourneyTitle, "c-b": "c-b", "c-c": "c-c", "c-u": "c-u"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, details := e1Titles(t, e1Handler(t, tc.view, user), user)
			if len(rows) != len(tc.want) || len(details) != len(tc.want) {
				t.Fatalf("%d rows and %d details, want %d of each (a comparison of fewer is not a pass)", len(rows), len(details), len(tc.want))
			}
			for id, want := range tc.want {
				if rows[id] != want {
					t.Errorf("the row of %s: title %q, want %q", id, rows[id], want)
				}
				if details[id] != want {
					t.Errorf("the detail of %s: title %q, want %q", id, details[id], want)
				}
			}
		})
	}
}
