package main

import (
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

// unrankedLane is what main hands the handler for the story's unranked lane (ADR-0057 D4,
// S7a): the lane, its challenges' journeys and rule excerpts (S7c: the detail of an open
// lane's challenge shows both), and the Store to close at exit. The zero value (no lane) is
// what a story without an unranked challenge gets: no Store is opened and no file is
// created.
type unrankedLane struct {
	lane     *scoring.Unranked
	journeys catalog.Journeys
	rules    catalog.FalcoRuleExcerpts
	store    *scoring.UnrankedStore
}

// close closes the lane's Store (nothing without a lane).
func (u unrankedLane) close() {
	if u.store != nil {
		_ = u.store.Close() // at exit; nothing is written after the server stopped
	}
}

// openUnranked builds the unranked lane of scored: its catalog and order
// (catalog.Scored.UnrankedLane), its challenges' journeys and rule excerpts
// (catalog.LoadHintInputs with no story: a story's narrative overlay names ranked
// challenges only, ADR-0057 追補 2 / C8),
// and its Store, scoring.UnrankedDBFile in the directory of dbPath (the scoreboard's PVC).
// With no unranked challenge it opens nothing. Either way it writes one boot record,
// `unranked lane` (an app-internal record, not a cross-repo contract: platform does not
// read it). An error refuses the start (main logs it and exits).
func openUnranked(logger *slog.Logger, scored catalog.Scored, challengesDir, dbPath string) (unrankedLane, error) {
	cat, ids, err := scored.UnrankedLane()
	if err != nil {
		return unrankedLane{}, err
	}
	if len(ids) == 0 {
		logger.Info("unranked lane", "challenges", ids, "store_opened", false)
		return unrankedLane{}, nil
	}
	shown, err := catalog.LoadHintInputs(challengesDir, "", cat)
	if err != nil {
		return unrankedLane{}, fmt.Errorf("unranked lane: %w", err)
	}
	path := filepath.Join(filepath.Dir(dbPath), scoring.UnrankedDBFile)
	us, err := scoring.OpenUnrankedStore(path)
	if err != nil {
		return unrankedLane{}, err
	}
	lane, err := scoring.NewUnranked(cat, ids, us)
	if err != nil {
		_ = us.Close() // refusing to start; the error below is the one reported
		return unrankedLane{}, err
	}
	logger.Info("unranked lane", "challenges", ids, "store_opened", true, "path", path, "solved_loaded", us.SolvedCount())
	return unrankedLane{lane: lane, journeys: shown.Journeys, rules: shown.Excerpts, store: us}, nil
}
