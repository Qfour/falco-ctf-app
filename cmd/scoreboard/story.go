package main

import (
	"fmt"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/api"
)

// loadStoryView builds GET /api/story's body and the journey rows' card, act and chapter
// (ADR-0057 D7, S7b) from scored: the pinned story's story.gen.yaml and story.yaml (which
// catalog.LoadScored read and checked against each other; none with no STORY_FILE), and the
// card of every challenge of the tree with the vendored ATT&CK table (catalog.Scored.Table).
// It is fail-closed: a broken table, a missing or refused card, or a view that does not fit
// the scored order refuses the start (main logs it and exits), so a started scoreboard
// never serves a row without its card.
func loadStoryView(scored catalog.Scored) (*api.StoryView, error) {
	tbl, err := attack.Enterprise()
	if err != nil {
		return nil, fmt.Errorf("story view: the ATT&CK table: %w", err)
	}
	cards, matrix, err := scored.Table(tbl)
	if err != nil {
		return nil, fmt.Errorf("story view: %w", err)
	}
	return api.NewStoryView(api.StoryConfig{
		Story:  scored.Story,
		Def:    scored.StoryDef,
		Table:  tbl,
		Cards:  cards,
		Matrix: matrix,
	}, scored.Catalog, scored.Order)
}
