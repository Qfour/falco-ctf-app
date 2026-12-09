package scoreboard_test

// ADR-0057 D7 (S7b): GET /api/story and the journey rows' new keys, on the real challenges
// tree (cards, ATT&CK table, stories) through the real handler.
//
//   - Golden: the body of GET /api/story and the journey's rows for the 9/3 story
//     (nimbusbreach-full) and for a synthetic story with an unranked lane (the 9/3 ranked
//     lane + 11, 12, 13), in the 9/3 golden's discipline (g93CompareFile: the test never
//     writes the file; missing or different = the actual value is logged as GOLDEN-JSON and
//     the test fails).
//   - V15: the bodies' key sets are the spec's; the closed row's keys are exactly
//     MissionSummary's `required`, the open row's every property.
//   - V-C9-4 (the API side): while the lane is closed a row of it is its card and lane only;
//     ?mission= does not select it; it opens per participant; its status is the lane's.
//   - The matrix: 15 columns, 6 excluded with a reasonKey, the states as the cards say.
//   - The ranked rows only GAIN keys: the eight keys they had are the same bytes, first.
//   - The gate: no identity 403, every proven identity the same bytes; no view 503.
//   - NewStoryView refuses what does not fit (fail-closed).

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/apispec/specparity"
	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/api"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

const (
	svStory93       = "nimbusbreach-full"
	svStoryTutorial = "nimbusbreach-with-tutorial"
	svUser          = "user1"
	svOther         = "user2"
)

func svStoryFile(id string) string {
	return filepath.Join(g93RepoRoot, "stories", id, catalog.StoryFile)
}

// svView builds the story view of scored the way cmd/scoreboard's loadStoryView does.
func svView(t *testing.T, scored catalog.Scored) *api.StoryView {
	t.Helper()
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	cards, matrix, err := scored.Table(tbl)
	if err != nil {
		t.Fatalf("Table: %v", err)
	}
	v, err := api.NewStoryView(api.StoryConfig{Story: scored.Story, Def: scored.StoryDef, Table: tbl, Cards: cards, Matrix: matrix}, scored.Catalog, scored.Order)
	if err != nil {
		t.Fatalf("NewStoryView: %v", err)
	}
	return v
}

type svFixture struct {
	t       *testing.T
	scored  catalog.Scored
	st      *store.Store
	srv     *scoreboard.Handler
	laneCat catalog.Catalog
	laneIDs []string
	clock   time.Time
}

// newSVFixture assembles the handler the way cmd/scoreboard does for storyFile ("" = no
// story) over the real challenges tree: the scored catalog, journeys, rule excerpts, order,
// the unranked lane when the story has one, and the story view when withView.
func newSVFixture(t *testing.T, storyFile string, withView bool) *svFixture {
	t.Helper()
	dir := filepath.Join(g93RepoRoot, "challenges")
	scored, err := catalog.LoadScored(dir, storyFile, "")
	if err != nil {
		t.Fatalf("LoadScored(%q): %v", storyFile, err)
	}
	shown, err := catalog.LoadHintInputs(dir, storyFile, scored.Catalog)
	if err != nil {
		t.Fatalf("LoadHintInputs: %v", err)
	}
	dbDir := t.TempDir()
	st, err := store.Open(filepath.Join(dbDir, "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &svFixture{t: t, scored: scored, st: st, clock: time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)}
	opts := []scoreboard.Option{
		scoreboard.WithNow(func() time.Time { return f.clock }),
		scoreboard.WithExpectedEmailDomain(g93EmailDomain),
		scoreboard.WithAdminEmails([]string{g93Admin}),
		scoreboard.WithAllowedOrigins([]string{g93Origin}),
		scoreboard.WithJourneys(shown.Journeys),
		scoreboard.WithFalcoRules(shown.Excerpts),
		scoreboard.WithOrder(scored.Order),
	}
	if f.laneCat, f.laneIDs, err = scored.UnrankedLane(); err != nil {
		t.Fatal(err)
	}
	if len(f.laneIDs) > 0 {
		laneShown, err := catalog.LoadHintInputs(dir, "", f.laneCat)
		if err != nil {
			t.Fatalf("LoadHintInputs of the lane: %v", err)
		}
		us, err := scoring.OpenUnrankedStore(filepath.Join(dbDir, scoring.UnrankedDBFile))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { us.Close() })
		lane, err := scoring.NewUnranked(f.laneCat, f.laneIDs, us)
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, scoreboard.WithUnranked(lane, laneShown.Journeys, laneShown.Excerpts))
	}
	if withView {
		opts = append(opts, scoreboard.WithStoryView(svView(t, scored)))
	}
	f.srv = scoreboard.NewHandler(scored.Catalog, st, slog.New(slog.NewJSONHandler(io.Discard, nil)), opts...)
	return f
}

func (f *svFixture) get(target, email string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	if email != "" {
		r.Header.Set("X-Auth-Request-Email", email)
	}
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	return w
}

func (f *svFixture) okJSON(target, email string) map[string]any {
	f.t.Helper()
	w := f.get(target, email)
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET %s as %q: status %d body=%s", target, email, w.Code, w.Body)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		f.t.Fatalf("GET %s: %v", target, err)
	}
	return m
}

func (f *svFixture) story() map[string]any {
	return f.okJSON("/api/story", svUser+"@"+g93EmailDomain)
}

func (f *svFixture) journey(user, query string) map[string]any {
	return f.okJSON("/api/users/"+user+"/journey"+query, user+"@"+g93EmailDomain)
}

// rows is the journey's missions[] of user, each row an object.
func (f *svFixture) rows(user string) []map[string]any {
	f.t.Helper()
	raw, _ := f.journey(user, "")["missions"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		m, ok := r.(map[string]any)
		if !ok {
			f.t.Fatalf("a row is not an object: %v", r)
		}
		out = append(out, m)
	}
	return out
}

// solveRanked records a solve of every ranked challenge for user (the lane opens).
func (f *svFixture) solveRanked(user string) {
	f.t.Helper()
	for _, id := range f.scored.Order {
		if _, err := f.st.MarkSolved(user, id, "2026-12-04T00:00:00Z"); err != nil {
			f.t.Fatal(err)
		}
	}
}

// fire posts one Falco event of rule attributed to user.
func (f *svFixture) fire(user, rule string) {
	f.t.Helper()
	f.clock = f.clock.Add(time.Second)
	b, err := json.Marshal(map[string]any{
		"rule":     rule,
		"priority": "Warning",
		"output_fields": map[string]any{
			"k8s.ns.name":                "ctf-" + user,
			"k8s.pod.name":               "workspace",
			"container.image.repository": "ghcr.io/example/falco-ctf/challenge",
		},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/falco/events", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = g93SenderAddr
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		f.t.Fatalf("falco event %q for %s: status %d body=%s", rule, user, w.Code, w.Body)
	}
}

// laneTrigger is the first trigger challenge of the lane's order and its rule.
func (f *svFixture) laneTrigger() (cid, rule string) {
	f.t.Helper()
	for _, id := range f.laneIDs {
		if ch := f.laneCat[id]; ch.Type == catalog.TypeTrigger && len(ch.ExpectedRules) > 0 {
			return id, ch.ExpectedRules[0]
		}
	}
	f.t.Fatalf("the lane %v has no trigger challenge", f.laneIDs)
	return "", ""
}

func keysOf(m map[string]any) []string {
	return slices.Sorted(maps.Keys(m))
}

// --- golden ----------------------------------------------------------------------------

func TestStoryAPI_Golden(t *testing.T) {
	t.Run(svStory93, func(t *testing.T) {
		f := newSVFixture(t, svStoryFile(svStory93), true)
		got := map[string]any{"story": f.story(), "missions": f.rows(svUser)}
		g93CompareFile(t, "story-api/"+svStory93, filepath.Join("testdata", "story-api", svStory93+".golden.json"), got)
	})
	t.Run("synthetic-unranked", func(t *testing.T) {
		f := newSVFixture(t, g93SyntheticStory(t, svStory93), true)
		got := map[string]any{"story": f.story(), "missions": f.rows(svUser)}
		f.solveRanked(svUser)
		got["missionsLaneOpen"] = f.rows(svUser)
		_, rule := f.laneTrigger()
		f.fire(svUser, rule)
		got["missionsLaneSolved"] = f.rows(svUser)
		g93CompareFile(t, "story-api/synthetic-unranked", filepath.Join("testdata", "story-api", "synthetic-unranked.golden.json"), got)
	})
}

// --- V15: the spec's key sets ------------------------------------------------------------

func TestStoryAPI_V15_FieldsMatchSpec(t *testing.T) {
	spec := loadScoreboardSpec(t)
	f := newSVFixture(t, g93SyntheticStory(t, svStory93), true)

	body := f.story()
	schema := spec.SchemaByName("Story")
	if schema == nil {
		t.Fatal("spec has no components.schemas.Story")
	}
	for _, m := range specparity.CompareResponse(spec, schema, body, "Story") {
		t.Errorf("%s: extra=%v missing=%v %s", m.Path, m.Extra, m.Missing, m.Note)
	}
	// non-vacuous: every array the comparison recurses into has an element
	for _, k := range []string{"acts", "unranked", "cards"} {
		if a, _ := body[k].([]any); len(a) == 0 {
			t.Fatalf("Story.%s is empty: the comparison did not reach its items", k)
		}
	}
	cols, _ := body["matrix"].(map[string]any)["columns"].([]any)
	if len(cols) == 0 {
		t.Fatal("Story.matrix.columns is empty")
	}
	first, _ := body["cards"].([]any)[0].(map[string]any)
	if card, _ := first["card"].(map[string]any); card == nil || card["attack"] == nil {
		t.Fatalf("cards[0] has no attack, so CardAttack was not compared: %v", first)
	}

	// the closed sets the spec states are the code's
	enumOf := func(schema, prop string) []string {
		raw, _ := spec.PropertySchema(spec.SchemaByName(schema), prop)["enum"].([]any)
		out := make([]string, 0, len(raw))
		for _, v := range raw {
			s, _ := v.(string)
			out = append(out, s)
		}
		sort.Strings(out)
		return out
	}
	for _, c := range []struct {
		schema, prop string
		want         []string
	}{
		{"StoryAct", "kind", []string{catalog.ActExtra, catalog.ActMain, catalog.ActPrologue}},
		{"MatrixColumn", "state", []string{string(catalog.ColumnCovered), string(catalog.ColumnExcluded), string(catalog.ColumnNone)}},
		{"StoryCard", "lane", []string{"outside", "ranked", "unranked"}},
		{"MissionSummary", "lane", []string{"ranked", "unranked"}},
	} {
		want := slices.Sorted(slices.Values(c.want))
		if got := enumOf(c.schema, c.prop); !slices.Equal(got, want) {
			t.Errorf("%s.%s enum is %v, want %v", c.schema, c.prop, got, want)
		}
	}

	journey := f.journey(svUser, "")
	for _, m := range specparity.CompareResponse(spec, spec.SchemaByName("Journey"), journey, "Journey") {
		t.Errorf("%s: extra=%v missing=%v %s", m.Path, m.Extra, m.Missing, m.Note)
	}
	ms := spec.SchemaByName("MissionSummary")
	required := map[string]bool{}
	for _, k := range ms["required"].([]any) {
		required[k.(string)] = true
	}
	all := spec.PropertyNames(ms)
	rows := f.rows(svUser)
	total := len(f.scored.Order)
	if len(rows) != total+len(f.laneIDs) {
		t.Fatalf("%d rows, want %d ranked + %d of the lane", len(rows), total, len(f.laneIDs))
	}
	for i, r := range rows {
		want := all
		if i >= total {
			want = required // closed lane: exactly the keys both shapes carry
		}
		if got := keysOf(r); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
			t.Errorf("row %d (%v) keys %v, want %v", i, r["id"], got, slices.Sorted(maps.Keys(want)))
		}
	}
	f.solveRanked(svUser)
	for i, r := range f.rows(svUser) {
		if got := keysOf(r); !slices.Equal(got, slices.Sorted(maps.Keys(all))) {
			t.Errorf("open: row %d (%v) keys %v, want every MissionSummary property", i, r["id"], got)
		}
	}
}

// --- V-C9-4: the lane's rows ------------------------------------------------------------

func TestStoryAPI_V_C9_4_LaneRows(t *testing.T) {
	f := newSVFixture(t, g93SyntheticStory(t, svStory93), true)
	total := len(f.scored.Order)
	closedKeys := []string{"card", "id", "lane", "locked", "ranked"}

	cardTitle := map[string]string{}
	for _, c := range f.story()["cards"].([]any) {
		m := c.(map[string]any)
		cardTitle[m["id"].(string)] = m["card"].(map[string]any)["title"].(string)
	}

	checkClosed := func(user string) {
		t.Helper()
		rows := f.rows(user)
		if len(rows) != total+len(f.laneIDs) {
			t.Fatalf("%s: %d rows, want %d + %d", user, len(rows), total, len(f.laneIDs))
		}
		for i, id := range f.laneIDs {
			r := rows[total+i]
			if got := keysOf(r); !slices.Equal(got, closedKeys) {
				t.Errorf("%s: closed row %s has keys %v, want exactly %v (ADR-0057 D4 boundary 6)", user, id, got, closedKeys)
			}
			if r["id"] != id || r["lane"] != "unranked" || r["ranked"] != false || r["locked"] != true {
				t.Errorf("%s: closed row %v", user, r)
			}
			card, _ := r["card"].(map[string]any)
			if card == nil || card["title"] != cardTitle[id] || cardTitle[id] == "" {
				t.Errorf("%s: closed row %s card %v, want the card of /api/story (title %q)", user, id, card, cardTitle[id])
			}
		}
		// ?mission= does not select a row of the lane: the detail stays the ranked current
		j := f.journey(user, "?mission="+f.laneIDs[0])
		if d, _ := j["detail"].(map[string]any); d == nil || d["id"] == f.laneIDs[0] {
			t.Errorf("%s: ?mission=%s selected %v", user, f.laneIDs[0], d)
		}
	}
	checkClosed(svUser)
	checkClosed(svOther)

	// user1 finishes the ranked lane: their lane opens, user2's does not.
	f.solveRanked(svUser)
	checkClosed(svOther)
	rows := f.rows(svUser)
	for i, id := range f.laneIDs {
		r := rows[total+i]
		want := "locked"
		if i == 0 {
			want = "current"
		}
		if r["locked"] != false || r["status"] != want || r["act"] != "" || r["chapter"] != nil || r["ranked"] != false {
			t.Errorf("open row %s: %v, want locked false, status %s, act \"\", chapter null", id, r, want)
		}
	}
	// the ranked rows are all solved and the ranked journey says so
	if j := f.journey(svUser, ""); j["current"] != nil || int(j["solved_count"].(float64)) != total || int(j["total"].(float64)) != total {
		t.Errorf("ranked journey after solving: current %v solved %v total %v", j["current"], j["solved_count"], j["total"])
	}

	// a solve on the lane is the lane's status (its Store), and moves nothing ranked
	before := f.journey(svUser, "")
	cid, rule := f.laneTrigger()
	f.fire(svUser, rule)
	after := f.journey(svUser, "")
	for _, k := range []string{"solved_count", "total", "current", "score"} {
		if before[k] != after[k] {
			t.Errorf("%s moved on a lane solve: %v -> %v", k, before[k], after[k])
		}
	}
	for i, id := range f.laneIDs {
		r := f.rows(svUser)[total+i]
		if id == cid && r["status"] != "solved" {
			t.Errorf("lane row %s after its solve: status %v, want solved", id, r["status"])
		}
	}
	// an admin reading user1's journey sees user1's lane
	j := f.okJSON("/api/users/"+svUser+"/journey", g93Admin)
	if r := j["missions"].([]any)[total].(map[string]any); r["locked"] != false {
		t.Errorf("admin's read of %s: lane row %v, want open", svUser, r)
	}
}

// --- the matrix --------------------------------------------------------------------------

type svStoryBody struct {
	ID      string `json:"id"`
	Landing string `json:"landing"`
	Acts    []struct {
		ID         string   `json:"id"`
		Number     int      `json:"number"`
		Kind       string   `json:"kind"`
		Challenges []string `json:"challenges"`
	} `json:"acts"`
	Unranked []string `json:"unranked"`
	Matrix   struct {
		Version string `json:"version"`
		Columns []struct {
			TacticID   string   `json:"tacticId"`
			Order      int      `json:"order"`
			State      string   `json:"state"`
			ReasonKey  string   `json:"reasonKey"`
			Challenges []string `json:"challenges"`
		} `json:"columns"`
	} `json:"matrix"`
	Cards []svCardBody `json:"cards"`
}

type svCardBody struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Lane   string `json:"lane"`
	Ranked bool   `json:"ranked"`
	Card   struct {
		Prologue bool `json:"prologue"`
		Attack   *struct {
			Primary struct {
				TacticID string `json:"tacticId"`
			} `json:"primary"`
		} `json:"attack"`
	} `json:"card"`
}

func (f *svFixture) storyBody() svStoryBody {
	f.t.Helper()
	w := f.get("/api/story", svUser+"@"+g93EmailDomain)
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET /api/story: %d %s", w.Code, w.Body)
	}
	var b svStoryBody
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		f.t.Fatal(err)
	}
	return b
}

// TestStoryAPI_Matrix holds the table to the cards: 15 columns (ATT&CK v19, ADR-0057 追補 4),
// 6 excluded with a reasonKey, covered = a card of the seat has its primary tactic there,
// none otherwise, and every card in the column of its primary tactic (prologue cards in
// none). The states are recomputed here from the cards, not from catalog.BuildMatrix.
func TestStoryAPI_Matrix(t *testing.T) {
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, file string
		landing    string
	}{
		{svStory93, svStoryFile(svStory93), "story"},
		{svStoryTutorial, svStoryFile(svStoryTutorial), "story"},
		{"synthetic-unranked", "", "story"},
		{"no story", "", "matrix"},
	}
	bodies := map[string]svStoryBody{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file := c.file
			if c.name == "synthetic-unranked" {
				file = g93SyntheticStory(t, svStory93)
			}
			f := newSVFixture(t, file, true)
			b := f.storyBody()
			bodies[c.name] = b
			if b.Landing != c.landing {
				t.Errorf("landing %q, want %q", b.Landing, c.landing)
			}
			if b.Matrix.Version != tbl.Version() || len(b.Matrix.Columns) != 15 {
				t.Fatalf("matrix version %q with %d columns, want %q and 15", b.Matrix.Version, len(b.Matrix.Columns), tbl.Version())
			}
			seat := map[string]bool{}
			for _, cd := range b.Cards {
				if cd.Lane != "outside" {
					seat[cd.ID] = true
				}
				if cd.Ranked != (cd.Lane == "ranked") {
					t.Errorf("card %s: ranked %v with lane %s", cd.ID, cd.Ranked, cd.Lane)
				}
				if cd.Card.Prologue != (cd.Card.Attack == nil) {
					t.Errorf("card %s: prologue %v with attack %v", cd.ID, cd.Card.Prologue, cd.Card.Attack)
				}
			}
			excluded, none := 0, 0
			placed := map[string]string{}
			for i, col := range b.Matrix.Columns {
				if col.Order != i+1 {
					t.Errorf("column %d has order %d", i, col.Order)
				}
				want := "none"
				if key, ok := tbl.Excluded(col.TacticID); ok {
					want = "excluded"
					excluded++
					if col.ReasonKey != key || key == "" {
						t.Errorf("excluded column %s: reasonKey %q, want %q", col.TacticID, col.ReasonKey, key)
					}
				} else if col.ReasonKey != "" {
					t.Errorf("column %s (%s) has reasonKey %q", col.TacticID, col.State, col.ReasonKey)
				}
				for _, cd := range b.Cards {
					if want != "excluded" && seat[cd.ID] && cd.Card.Attack != nil && cd.Card.Attack.Primary.TacticID == col.TacticID {
						want = "covered"
					}
				}
				if want == "none" {
					none++
				}
				if col.State != want {
					t.Errorf("column %s: state %q, want %q from the cards", col.TacticID, col.State, want)
				}
				for _, id := range col.Challenges {
					if placed[id] != "" {
						t.Errorf("%s is in two columns", id)
					}
					placed[id] = col.TacticID
				}
			}
			if excluded != 6 {
				t.Errorf("%d excluded columns, want 6 (internal/attack/excluded.tsv)", excluded)
			}
			for _, cd := range b.Cards {
				switch {
				case cd.Card.Attack == nil && placed[cd.ID] != "":
					t.Errorf("prologue card %s is in column %s", cd.ID, placed[cd.ID])
				case cd.Card.Attack != nil && placed[cd.ID] != cd.Card.Attack.Primary.TacticID:
					t.Errorf("card %s is in column %q, its primary tactic is %s", cd.ID, placed[cd.ID], cd.Card.Attack.Primary.TacticID)
				}
			}
			if c.name == svStory93 && none == 0 {
				t.Error("no column is none for the 9/3 story")
			}
		})
	}

	col := func(b svStoryBody, tactic string) (state string, ids []string) {
		for _, c := range b.Matrix.Columns {
			if c.TacticID == tactic {
				return c.State, c.Challenges
			}
		}
		t.Fatalf("no column %s", tactic)
		return "", nil
	}
	// Persistence (TA0003): no card has it (07 is Execution on its card), so it is none.
	if s, ids := col(bodies[svStory93], "TA0003"); s != "none" || len(ids) != 0 {
		t.Errorf("9/3 Persistence: %s %v, want none and empty (the card data)", s, ids)
	}
	// Defense Impairment (TA0112) holds 12-cover-tracks, outside the 9/3 story: none there,
	// covered when 12 is in the story's unranked lane (the seat covers a column).
	if s, ids := col(bodies[svStory93], "TA0112"); s != "none" || !slices.Contains(ids, "12-cover-tracks") {
		t.Errorf("9/3 Defense Impairment: %s %v, want none with 12-cover-tracks on it", s, ids)
	}
	if s, _ := col(bodies["synthetic-unranked"], "TA0112"); s != "covered" {
		t.Errorf("synthetic Defense Impairment: %s, want covered (12-cover-tracks is in its unranked lane)", s)
	}

	// The prologue: not on the 9/3 story's cards; on the tutorial story's, as its prologue act.
	has := func(b svStoryBody, id string) bool {
		return slices.ContainsFunc(b.Cards, func(c svCardBody) bool { return c.ID == id })
	}
	if has(bodies[svStory93], "00-tutorial") {
		t.Error("the 9/3 story's body has the prologue card 00-tutorial, which is neither in it nor on the table")
	}
	tut := bodies[svStoryTutorial]
	if !has(tut, "00-tutorial") || len(tut.Acts) == 0 || tut.Acts[0].Kind != "prologue" || tut.Acts[0].Number != 0 {
		t.Errorf("the tutorial story: 00-tutorial card %v, first act %+v, want the prologue act numbered 0", has(tut, "00-tutorial"), tut.Acts)
	}
	for i, a := range bodies[svStory93].Acts {
		if a.Number != i+1 {
			t.Errorf("9/3 act %s numbered %d, want %d", a.ID, a.Number, i+1)
		}
	}
	// No story: every card ranked, no act, no lane.
	ns := bodies["no story"]
	if ns.ID != "" || len(ns.Acts) != 0 || len(ns.Unranked) != 0 {
		t.Errorf("no story: id %q, %d acts, unranked %v", ns.ID, len(ns.Acts), ns.Unranked)
	}
	for _, c := range ns.Cards {
		if c.Lane != "ranked" {
			t.Errorf("no story: card %s lane %s, want ranked", c.ID, c.Lane)
		}
	}
	// The acts list the ranked lane, in order.
	for _, name := range []string{svStory93, svStoryTutorial} {
		var shown []string
		for _, a := range bodies[name].Acts {
			shown = append(shown, a.Challenges...)
		}
		f := newSVFixture(t, svStoryFile(name), false)
		if !slices.Equal(shown, f.scored.Order) {
			t.Errorf("%s: the acts show %v, the ranked order is %v", name, shown, f.scored.Order)
		}
	}
}

// --- the ranked rows only gain keys -------------------------------------------------------

// svOldRow is MissionSummary as it was before ADR-0057 (S7b): the eight keys, in order.
type svOldRow struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Tagline    string `json:"tagline"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	HasJourney bool   `json:"hasJourney"`
	Bridge     string `json:"bridge"`
	DocsURL    string `json:"docsUrl"`
}

// TestJourney_RankedRowsOnlyGainKeys: every ranked row begins with the bytes of the row as
// it was (the eight keys, re-encoded the way the handler encodes them), followed by the new
// keys; the top-level keys are the eleven they were; and wiring the view changes the new
// keys only.
func TestJourney_RankedRowsOnlyGainKeys(t *testing.T) {
	newKeys := []string{"act", "card", "chapter", "lane", "locked", "ranked"}
	for _, name := range []string{svStory93, svStoryTutorial} {
		t.Run(name, func(t *testing.T) {
			with := newSVFixture(t, svStoryFile(name), true)
			without := newSVFixture(t, svStoryFile(name), false)
			w := with.get("/api/users/"+svUser+"/journey", svUser+"@"+g93EmailDomain)
			var top map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &top); err != nil {
				t.Fatal(err)
			}
			wantTop := []string{"avatar", "current", "detail", "display_name", "hint_penalty", "missions", "now", "score", "solved_count", "total", "user"}
			if got := slices.Sorted(maps.Keys(top)); !slices.Equal(got, wantTop) {
				t.Errorf("top-level keys %v, want the eleven %v", got, wantTop)
			}
			var rows []json.RawMessage
			if err := json.Unmarshal(top["missions"], &rows); err != nil || len(rows) == 0 {
				t.Fatalf("missions: %v (%d rows)", err, len(rows))
			}
			for _, raw := range rows {
				var old svOldRow
				if err := json.Unmarshal(raw, &old); err != nil {
					t.Fatal(err)
				}
				ob, err := json.Marshal(old)
				if err != nil {
					t.Fatal(err)
				}
				prefix := append(append([]byte{}, ob[:len(ob)-1]...), []byte(`,"card":`)...)
				if !bytes.HasPrefix(raw, prefix) {
					t.Errorf("row %s does not begin with the row as it was:\n got  %s\n want %s...", old.ID, raw, prefix)
				}
				var m map[string]any
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatal(err)
				}
				for _, k := range newKeys {
					delete(m, k)
				}
				if len(m) != 8 {
					t.Errorf("row %s has %d keys besides the new ones, want 8: %v", old.ID, len(m), keysOf(m))
				}
			}
			// the view changes the new keys only
			a, b := with.rows(svUser), without.rows(svUser)
			if len(a) != len(b) {
				t.Fatalf("%d rows with the view, %d without", len(a), len(b))
			}
			for i := range a {
				if a[i]["card"] == nil || b[i]["card"] != nil {
					t.Errorf("row %v: card %v with the view, %v without", a[i]["id"], a[i]["card"], b[i]["card"])
				}
				// A row whose journey has no title is named by the card (ADR-0057 addendum 19 (5),
				// PR-E1): the card's title with the view, the id without (no card to name it). That
				// is the one way the title may differ; any other difference stays red below.
				if a[i]["title"] != b[i]["title"] {
					card, _ := a[i]["card"].(map[string]any)
					if card == nil || a[i]["title"] != card["title"] || b[i]["title"] != b[i]["id"] {
						t.Errorf("row %v: title %v with the view, %v without; want the card's title (%v) with the view and the id without",
							a[i]["id"], a[i]["title"], b[i]["title"], card["title"])
					}
					delete(a[i], "title")
					delete(b[i], "title")
				}
				for _, k := range []string{"card", "act", "chapter"} {
					delete(a[i], k)
					delete(b[i], k)
				}
				if ja, jb := mustJSON(t, a[i]), mustJSON(t, b[i]); ja != jb {
					t.Errorf("row %d differs beyond card / act / chapter:\n %s\n %s", i, ja, jb)
				}
			}
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --- the gate ----------------------------------------------------------------------------

func TestStoryAPI_GateAndOneBody(t *testing.T) {
	f := newSVFixture(t, svStoryFile(svStory93), true)
	for _, hdr := range []string{"", "   "} {
		r := httptest.NewRequest("GET", "/api/story", nil)
		if hdr != "" {
			r.Header.Set("X-Auth-Request-Email", hdr)
		}
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("header %q: status %d, want 403", hdr, w.Code)
		}
	}
	var first []byte
	for _, email := range []string{svUser + "@" + g93EmailDomain, svOther + "@" + g93EmailDomain, g93Admin} {
		w := f.get("/api/story", email)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d body=%s", email, w.Code, w.Body)
		}
		if first == nil {
			first = w.Body.Bytes()
		} else if !bytes.Equal(first, w.Body.Bytes()) {
			t.Errorf("%s got another body: the story is the same for every caller", email)
		}
	}
	// the lane's state is not in it: a participant who finished the ranked lane gets the same bytes
	lf := newSVFixture(t, g93SyntheticStory(t, svStory93), true)
	before := lf.get("/api/story", svUser+"@"+g93EmailDomain).Body.String()
	lf.solveRanked(svUser)
	if after := lf.get("/api/story", svUser+"@"+g93EmailDomain).Body.String(); after != before {
		t.Error("GET /api/story changed when the caller's lane opened: it must carry no seat's state")
	}

	nf := newSVFixture(t, svStoryFile(svStory93), false)
	w := nf.get("/api/story", svUser+"@"+g93EmailDomain)
	var e map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusServiceUnavailable || e["error"] != "the story is not loaded" || len(e) != 1 {
		t.Errorf("without a view: status %d body %s, want 503 and the fixed error", w.Code, w.Body)
	}
}

// --- NewStoryView refuses ----------------------------------------------------------------

func TestNewStoryView_Refuses(t *testing.T) {
	dir := filepath.Join(g93RepoRoot, "challenges")
	scored, err := catalog.LoadScored(dir, g93SyntheticStory(t, svStory93), "")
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
	good := api.StoryConfig{Story: scored.Story, Def: scored.StoryDef, Table: tbl, Cards: cards, Matrix: matrix}
	if v, err := api.NewStoryView(good, scored.Catalog, scored.Order); err != nil || v == nil {
		t.Fatalf("the good config: %v", err)
	}
	reversed := slices.Clone(scored.Order)
	slices.Reverse(reversed)
	withoutCard := func(id string) catalog.Cards {
		c := maps.Clone(cards)
		delete(c, id)
		return c
	}
	otherAct := *scored.StoryDef
	otherAct.Acts = slices.Clone(otherAct.Acts)
	otherAct.Acts[0].ID = "other"
	lanes := slices.Clone(scored.Story.Unranked)
	sort.Strings(lanes)
	cases := []struct {
		name  string
		cfg   api.StoryConfig
		order []string
	}{
		{"no ATT&CK table", api.StoryConfig{Story: good.Story, Def: good.Def, Cards: cards, Matrix: matrix}, scored.Order},
		{"a story without its story.yaml", api.StoryConfig{Story: good.Story, Table: tbl, Cards: cards, Matrix: matrix}, scored.Order},
		{"a story.yaml without its story", api.StoryConfig{Def: good.Def, Table: tbl, Cards: cards, Matrix: matrix}, scored.Order},
		{"the scored order is not the story's", good, reversed},
		{"a ranked challenge without a card", api.StoryConfig{Story: good.Story, Def: good.Def, Table: tbl, Cards: withoutCard(scored.Order[0]), Matrix: matrix}, scored.Order},
		{"an unranked challenge without a card", api.StoryConfig{Story: good.Story, Def: good.Def, Table: tbl, Cards: withoutCard(lanes[0]), Matrix: matrix}, scored.Order},
		{"acts that are not the story.yaml's", api.StoryConfig{Story: good.Story, Def: &otherAct, Table: tbl, Cards: cards, Matrix: matrix}, scored.Order},
	}
	for _, c := range cases {
		if v, err := api.NewStoryView(c.cfg, scored.Catalog, c.order); err == nil || v != nil {
			t.Errorf("%s: NewStoryView = %v, %v; want a refusal", c.name, v, err)
		}
	}
}
