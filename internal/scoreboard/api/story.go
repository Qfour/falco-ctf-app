package api

// story.go is GET /api/story and what the journey's rows take from the story (ADR-0057 D7,
// stage S7b): the card, the act and the chapter of each challenge.
//
// Everything here is built ONCE, at start-up (NewStoryView, from what cmd/scoreboard loads:
// the pinned story's two files, the card of every challenge and the vendored ATT&CK table),
// and is the same for every caller. A request reads it and nothing else: GET /api/story
// carries no seat's state, and the per-seat parts of the screen (solved / current, whether
// the unranked lane is open) are the journey's (self-or-admin). Nothing here scores.
//
// The response is the generated type oapi.Story (docs/openapi-scoreboard.yaml), so a rename
// in the spec is a compile error here.

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/httpx"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/oapi"
)

// The lanes of a row (MissionSummary.lane) and of a card (StoryCard.lane).
const (
	laneRanked   = "ranked"
	laneUnranked = "unranked"
	laneOutside  = "outside"
)

// The screens GET /api/story names as the first one (Story.landing, ADR-0057 T10).
const (
	landingStory  = "story"
	landingMatrix = "matrix"
)

// errMsgStoryNotLoaded is GET /api/story's 503 body: a handler assembled without its story
// view (a test's fixture; cmd/scoreboard refuses to start without one).
const errMsgStoryNotLoaded = "the story is not loaded"

// StoryConfig is what cmd/scoreboard hands NewStoryView: the pinned story's story.gen.yaml
// and story.yaml as catalog.LoadScored read them (both nil when no story is pinned), the
// ATT&CK table, the card of every challenge of the tree and the matrix built from them
// (catalog.Scored.Table).
type StoryConfig struct {
	Story  *catalog.Story
	Def    *catalog.StoryDef
	Table  *attack.Table
	Cards  catalog.Cards
	Matrix catalog.Matrix
}

// StoryView is GET /api/story's body and the journey rows' card, act and chapter. It is
// read-only after NewStoryView (handlers share it).
type StoryView struct {
	body oapi.Story
	rows map[string]storyRow
}

// storyRow is what a journey row takes from the story for one challenge.
type storyRow struct {
	card    *oapi.Card    // nil only without a view (rowOf of a nil *StoryView)
	act     string        // "" in no act (the unranked lane, or no story)
	chapter *oapi.Chapter // nil when act is ""
}

// rowOf is challenge id's storyRow: the zero value when v is nil (a handler assembled without
// a view), so a row then has card null, act "" and chapter null.
func (v *StoryView) rowOf(id string) storyRow {
	if v == nil {
		return storyRow{}
	}
	return v.rows[id]
}

// NewStoryView builds the view of sc for a scoreboard that scores cat in order (the ranked
// lane: catalog.Scored.Catalog and Order). It is fail-closed: it refuses a story without its
// story.yaml (or the other way round), a story whose ranked lane is not order, acts that are
// not the story.yaml's, a challenge of the ranked or unranked lane without a card, a card of
// the table without a challenge type, and a technique the table does not have. cmd/scoreboard
// refuses to start on the error.
func NewStoryView(sc StoryConfig, cat catalog.Catalog, order []string) (*StoryView, error) {
	switch {
	case sc.Table == nil:
		return nil, errors.New("story view: no ATT&CK table")
	case (sc.Story == nil) != (sc.Def == nil):
		return nil, errors.New("story view: a story needs both its story.gen.yaml and its story.yaml")
	}
	var unranked []string
	if sc.Story != nil {
		if sc.Story.ID != sc.Def.ID {
			return nil, fmt.Errorf("story view: story.gen.yaml is %q, story.yaml is %q", sc.Story.ID, sc.Def.ID)
		}
		if !slices.Equal(sc.Story.Challenges, order) {
			return nil, fmt.Errorf("story view: the scored order %v is not the story's ranked lane %v", order, sc.Story.Challenges)
		}
		unranked = sc.Story.Unranked
	}
	v := &StoryView{rows: map[string]storyRow{}}

	// The card of every challenge the view names: both lanes and the table.
	cards := map[string]*oapi.Card{}
	cardOf := func(id string) (*oapi.Card, error) {
		if c, ok := cards[id]; ok {
			return c, nil
		}
		raw, ok := sc.Cards[id]
		if !ok {
			return nil, fmt.Errorf("story view: challenge %q has no card", id)
		}
		c, err := toCard(sc.Table, raw)
		if err != nil {
			return nil, fmt.Errorf("story view: the card of %q: %w", id, err)
		}
		cards[id] = c
		return c, nil
	}
	lane := map[string]string{}
	for _, id := range order {
		lane[id] = laneRanked
	}
	for _, id := range unranked {
		lane[id] = laneUnranked
	}
	for _, id := range slices.Concat(order, unranked) {
		c, err := cardOf(id)
		if err != nil {
			return nil, err
		}
		v.rows[id] = storyRow{card: c}
	}

	// The acts: the generated file says which act shows which ranked challenge, the
	// story.yaml has the text (LoadStory checked that the two list the same acts in order).
	acts := []oapi.StoryAct{}
	if sc.Story != nil {
		src := sc.Story.Source.Acts
		if len(src) != len(sc.Def.Acts) {
			return nil, fmt.Errorf("story view: %d generated acts, %d in story.yaml", len(src), len(sc.Def.Acts))
		}
		number := 0
		for i, a := range src {
			d := sc.Def.Acts[i]
			if a.ID != d.ID || a.Kind != d.Kind {
				return nil, fmt.Errorf("story view: act %d is %q (%s) in story.gen.yaml and %q (%s) in story.yaml", i, a.ID, a.Kind, d.ID, d.Kind)
			}
			n := 0
			if a.Kind != catalog.ActPrologue {
				number++
				n = number
			}
			ch := &oapi.Chapter{Number: n, Title: d.Title}
			for _, id := range a.Challenges {
				if lane[id] != laneRanked {
					return nil, fmt.Errorf("story view: act %q shows %q, which is not a ranked challenge", a.ID, id)
				}
				r := v.rows[id]
				r.act, r.chapter = a.ID, ch
				v.rows[id] = r
			}
			acts = append(acts, oapi.StoryAct{
				Id:         a.ID,
				Number:     n,
				Title:      d.Title,
				Kind:       oapi.StoryActKind(a.Kind),
				Intro:      d.Intro,
				Bridge:     d.Bridge,
				Challenges: append([]string{}, a.Challenges...),
			})
		}
	}

	// The table: every tactic is a column; every card of the tree but the prologue ones is
	// in the column of its primary tactic (catalog.BuildMatrix).
	columns := make([]oapi.MatrixColumn, 0, len(sc.Matrix.Columns))
	colOf := map[string]int{}
	for i, c := range sc.Matrix.Columns {
		colOf[c.TacticID] = i
		columns = append(columns, oapi.MatrixColumn{
			TacticId:   c.TacticID,
			Name:       c.Name,
			Order:      c.Order,
			State:      oapi.MatrixColumnState(c.State),
			ReasonKey:  c.ReasonKey,
			Challenges: []string{},
		})
	}
	types := map[string]string{}
	for _, mc := range sc.Matrix.Cards {
		i, ok := colOf[mc.TacticID]
		if !ok {
			return nil, fmt.Errorf("story view: the card of %q is in tactic %q, which is no column", mc.ChallengeID, mc.TacticID)
		}
		columns[i].Challenges = append(columns[i].Challenges, mc.ChallengeID)
		types[mc.ChallengeID] = mc.Type
	}
	// A prologue challenge of the story is not on the table; its card is in the body too.
	for _, id := range order {
		if _, onTable := types[id]; onTable {
			continue
		}
		if c, err := cardOf(id); err != nil {
			return nil, err
		} else if !c.Prologue {
			return nil, fmt.Errorf("story view: %q is not on the table and is not a prologue card", id)
		}
		types[id] = cat[id].Type
	}
	ids := make([]string, 0, len(types))
	for id := range types {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	storyCards := make([]oapi.StoryCard, 0, len(ids))
	for _, id := range ids {
		if types[id] == "" {
			return nil, fmt.Errorf("story view: challenge %q has no type", id)
		}
		c, err := cardOf(id)
		if err != nil {
			return nil, err
		}
		l := lane[id]
		if l == "" {
			l = laneOutside
		}
		storyCards = append(storyCards, oapi.StoryCard{
			Id:     id,
			Type:   oapi.StoryCardType(types[id]),
			Lane:   oapi.StoryCardLane(l),
			Ranked: l == laneRanked,
			Card:   *c,
		})
	}

	// With no story: the table is the landing, and the story's own fields are empty.
	v.body = oapi.Story{
		Landing:  oapi.StoryLanding(landingMatrix),
		Acts:     acts,
		Unranked: append([]string{}, unranked...),
		Matrix:   oapi.StoryMatrix{Version: sc.Matrix.Version, Columns: columns},
		Cards:    storyCards,
	}
	if sc.Story != nil {
		d := sc.Def
		v.body.Id, v.body.Title, v.body.Summary = d.ID, d.Title, d.Summary
		v.body.Landing = oapi.StoryLanding(landingStory)
		v.body.Timebox = oapi.StoryTimebox{Minutes: d.Timebox.Minutes, IntroMinutes: d.Timebox.IntroMinutes, ClosingMinutes: d.Timebox.ClosingMinutes}
		if d.Epilogue != nil {
			v.body.Epilogue = oapi.StoryEpilogue{Title: d.Epilogue.Title, Text: d.Epilogue.Text}
		}
	}
	return v, nil
}

// toCard is the API's form of a card: the technique names and the tactic ids come from tbl.
func toCard(tbl *attack.Table, c catalog.Card) (*oapi.Card, error) {
	out := &oapi.Card{Title: c.Title, Summary: c.Summary, Minutes: c.Minutes, Level: c.Level, Prologue: c.IsPrologue()}
	if c.Attack == nil || c.Attack.Primary == nil {
		if !out.Prologue {
			return nil, errors.New("no attack.primary on a card that is not a prologue card")
		}
		return out, nil
	}
	primary, err := toTechnique(tbl, *c.Attack.Primary)
	if err != nil {
		return nil, err
	}
	also := make([]oapi.CardTechnique, 0, len(c.Attack.Also))
	for _, ref := range c.Attack.Also {
		t, err := toTechnique(tbl, ref)
		if err != nil {
			return nil, err
		}
		also = append(also, t)
	}
	out.Attack = &oapi.CardAttack{Primary: primary, Also: also}
	return out, nil
}

// toTechnique names ref's tactic and technique from tbl (LoadCards checked that both are in
// it and that the technique belongs to the tactic).
func toTechnique(tbl *attack.Table, ref catalog.TechniqueRef) (oapi.CardTechnique, error) {
	tc, ok := tbl.TacticByName(ref.Tactic)
	if !ok {
		return oapi.CardTechnique{}, fmt.Errorf("tactic %q is not in the ATT&CK table", ref.Tactic)
	}
	name, ok := tbl.DisplayName(ref.TechniqueID)
	if !ok {
		return oapi.CardTechnique{}, fmt.Errorf("technique %q is not in the ATT&CK table", ref.TechniqueID)
	}
	return oapi.CardTechnique{TacticId: tc.ID, TacticName: tc.Name, TechniqueId: ref.TechniqueID, TechniqueName: name}, nil
}

// WithStory hands the handler its story view (cmd/scoreboard builds it at start-up). nil (a
// test's fixture) = GET /api/story answers 503 and the rows' card is null.
func (h *Handler) WithStory(v *StoryView) *Handler {
	h.story = v
	return h
}

// getStory is GET /api/story (ADR-0057 D7): the same body for every caller with a proven
// identity (authenticated: no header -> 403, recorded by requireAuthenticated). There is no
// {user}: nothing in the body is a seat's.
func (h *Handler) getStory(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAuthenticated(w, r); !ok {
		return
	}
	if h.story == nil {
		httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]any{"error": errMsgStoryNotLoaded})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, h.story.body)
}
