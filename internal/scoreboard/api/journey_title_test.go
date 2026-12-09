package api

// ADR-0057 V24-b (addendum 21 (2), (3), (10)): the title of a journey row and of a detail
// (ranked, and of the open unranked lane) is the challenge's card's title, and nothing else
// names a challenge (a journey.yaml has no title: the reader refuses the key, V24-a). The one
// method that decides it is rowName. Without a story view (a test's fixture only:
// cmd/scoreboard refuses to start without one) the title is the id. With a view and no card
// for a row's challenge (a wiring fault), the journey is refused with errMsgJourneyFailed and
// an Error line of its own (errRowHasNoCard), never answered with the id, "" or a journey's
// text. On the real tree (no story: the full scope) every row's and every detail's title is
// its card's title, for as many rows as there are challenges/*/card.yaml (16 or more).
//
// Mutants (by hand, one at a time) and their killers: a view with no card falling back to the
// id (TestJourneyTitle_A57V24_NoCardWithAViewIsA500); no view giving "" (the "without a story
// view" case of TestJourneyTitle_A57V24_CardElseID); a detail naming its challenge by another
// path (the details of TestJourneyTitle_A57V24_CardElseID and of the real tree). Reading a
// journey's title does not compile (catalog.Journey has no field for it).

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// v24Handler is a handler over markedStory's challenges: the ranked c-a and c-b (each with a
// journey), c-c (no journey), and the unranked c-u (a journey). With view false it has no
// story view; drop (when not "") is a challenge whose card the view does not have. user has
// solved the ranked lane, so the unranked lane is open for user. log receives the Error lines.
func v24Handler(t *testing.T, view bool, drop, user string, log io.Writer) *Handler {
	t.Helper()
	_, v := markedStory(t)
	if !view {
		v = nil
	} else if drop != "" {
		delete(v.rows, drop)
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
		"c-a": {ChallengeID: "c-a", Tagline: "tagline of c-a"},
		"c-b": {ChallengeID: "c-b", Tagline: "tagline of c-b"},
	}
	now := func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }
	grader := scoring.New(cat, s, now).WithOrder(ranked)
	if err := lane.Attach(grader); err != nil {
		t.Fatal(err)
	}
	h := New(cat, grader, s, slog.New(slog.NewJSONHandler(log, nil)), now, nil, nil, nil,
		JourneyConfig{Journeys: journeys, Order: ranked},
		DetectConfig{}, BoardConfig{}, IdentityConfig{ExpectedEmailDomain: "ctf.local"}).
		WithStory(v).WithUnranked(lane, catalog.Journeys{"c-u": {ChallengeID: "c-u", Tagline: "tagline of c-u"}}, nil)
	if !h.unranked.IsOpen(user) {
		t.Fatal("the unranked lane is not open after the ranked lane is solved")
	}
	return h
}

// v24Titles are the title of every row (by id) and of the detail of every challenge (by id)
// of user's journey on h: the ranked rows and details (rankedJourney) and the open lane's
// (laneRows).
func v24Titles(t *testing.T, h *Handler, user string) (rows, details map[string]string) {
	t.Helper()
	rows, details = map[string]string{}, map[string]string{}
	for _, id := range h.order {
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
	if h.unranked == nil {
		return rows, details
	}
	for _, id := range h.unranked.IDs() {
		laneRows, d, _, err := h.laneRows(user, id)
		if err != nil || d == nil {
			t.Fatalf("laneRows ?mission=%s: detail %v, %v; want the open lane's detail", id, d, err)
		}
		for _, r := range laneRows {
			mv, ok := r.(missionView)
			if !ok {
				t.Fatalf("a row of the lane is %T, want an open row (missionView)", r)
			}
			rows[mv.ID] = mv.Title
		}
		details[id], _ = d["title"].(string)
	}
	return rows, details
}

func TestJourneyTitle_A57V24_CardElseID(t *testing.T) {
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
			name: "with the story view: the card's title, with a journey or without",
			view: true,
			want: map[string]string{"c-a": card("c-a"), "c-b": card("c-b"), "c-c": card("c-c"), "c-u": card("c-u")},
		},
		{
			name: "without a story view (no card): the id",
			view: false,
			want: map[string]string{"c-a": "c-a", "c-b": "c-b", "c-c": "c-c", "c-u": "c-u"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, details := v24Titles(t, v24Handler(t, tc.view, "", user, io.Discard), user)
			if len(rows) != 4 || len(details) != 4 {
				t.Fatalf("%d rows and %d details, want 4 of each (a comparison of fewer is not a pass)", len(rows), len(details))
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

// TestJourneyTitle_A57V24_NoCardWithAViewIsA500: a view with no card for a ranked row's or
// the open lane's challenge refuses the journey (addendum 21 (3)).
func TestJourneyTitle_A57V24_NoCardWithAViewIsA500(t *testing.T) {
	const user = "user1"
	for _, drop := range []string{"c-b", "c-u"} {
		t.Run("no card for "+drop, func(t *testing.T) {
			h := v24Handler(t, true, drop, user, io.Discard)
			_, _, failed, err := h.rankedJourney(user, "")
			if err == nil {
				_, _, failed, err = h.laneRows(user, "")
			}
			if !errors.Is(err, errRowHasNoCard) || failed != drop {
				t.Fatalf("the journey's rows: failed %q, err %v; want %q and errRowHasNoCard", failed, err, drop)
			}

			var log bytes.Buffer
			h = v24Handler(t, true, drop, user, &log)
			r := httptest.NewRequest(http.MethodGet, "/api/users/"+user+"/journey", nil)
			r.SetPathValue("user", user)
			r.Header.Set("X-Auth-Request-Email", user+"@ctf.local")
			w := httptest.NewRecorder()
			h.journey(w, r)
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), errMsgJourneyFailed) {
				t.Fatalf("GET journey: %d %s; want 500 with %q", w.Code, w.Body.String(), errMsgJourneyFailed)
			}
			if strings.Contains(w.Body.String(), drop) {
				t.Errorf("the body %s names the challenge: the body is fixed text", w.Body.String())
			}
			out := log.String()
			if !strings.Contains(out, "the story view has no card for the challenge") || !strings.Contains(out, `"cid":"`+drop+`"`) ||
				strings.Contains(out, "could not read the mission's questions") {
				t.Errorf("the Error line %q: want the no-card message with cid %s, not the questions' message", out, drop)
			}
		})
	}
}

// TestJourneyTitle_A57V24_RealTree: the real tree with no story (the full scope), assembled
// as cmd/scoreboard does: every row's and every detail's title is the card's title of its
// challenge (the row's card, and catalog.LoadCards' value), for as many rows as there are
// challenges/*/card.yaml, counted by a glob that shares no code with the readers.
func TestJourneyTitle_A57V24_RealTree(t *testing.T) {
	const user = "user1"
	root := filepath.Join("..", "..", "..")
	dir := filepath.Join(root, "challenges")
	files, err := filepath.Glob(filepath.Join(dir, "*", "card.yaml"))
	if err != nil || len(files) < 16 {
		t.Fatalf("challenges/*/card.yaml: %d files, %v; want 16 or more", len(files), err)
	}
	scored, err := catalog.LoadScored(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	shown, err := catalog.LoadHintInputs(dir, "", scored.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	cards, matrix, err := scored.Table(tbl)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewStoryView(StoryConfig{Table: tbl, Cards: cards, Matrix: matrix}, scored.Catalog, scored.Order)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := func() time.Time { return time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC) }
	h := New(scored.Catalog, scoring.New(scored.Catalog, s, now).WithOrder(scored.Order), s,
		slog.New(slog.NewJSONHandler(io.Discard, nil)), now, nil, nil, nil,
		JourneyConfig{Journeys: shown.Journeys, Order: scored.Order},
		DetectConfig{}, BoardConfig{}, IdentityConfig{ExpectedEmailDomain: "ctf.local"}).WithStory(v)

	_, missions, _, err := h.rankedJourney(user, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range missions {
		mv := m.(missionView)
		if mv.Card == nil || mv.Title != mv.Card.Title || mv.Title != cards[mv.ID].Title || mv.Title == "" {
			t.Errorf("the row of %s: title %q, card %+v, catalog card title %q; want the card's title", mv.ID, mv.Title, mv.Card, cards[mv.ID].Title)
		}
	}
	rows, details := v24Titles(t, h, user)
	if len(missions) != len(files) || len(rows) != len(files) || len(details) != len(files) {
		t.Fatalf("%d rows (%d by id) and %d details, want %d of each (challenges/*/card.yaml)", len(missions), len(rows), len(details), len(files))
	}
	for id, title := range details {
		if title != cards[id].Title || title != rows[id] {
			t.Errorf("the detail of %s: title %q, want the card's title %q (= its row's %q)", id, title, cards[id].Title, rows[id])
		}
	}
}
