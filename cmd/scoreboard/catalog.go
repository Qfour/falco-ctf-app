package main

import "github.com/Qfour/falco-ctf-app/internal/catalog"

// catalogEnv is the catalog-related configuration read from the environment.
type catalogEnv struct {
	// challengesDir is CHALLENGES_DIR.
	challengesDir string
	// storyFile is STORY_FILE: restricts scoring + /api/state to one
	// event composition (e.g. the 2-hour killchain subset). Empty = all
	// challenges.
	storyFile string
	// flagsFile is FLAGS_FILE: real per-event flags over the FALCO{dev-...}
	// placeholders baked into the public image. Empty = use placeholders.
	flagsFile string
	// answersFile is ANSWERS_FILE (ADR-0056 D8): the event edition's answers table
	// of the investigate challenges. Empty = none. It is read here with the other
	// catalog inputs and judged in one place, edition.Load (startEdition, edition.go):
	// "the event mode" is flagsFile != "", so the two are decided together.
	answersFile string
}

// scoredFromEnv reads the catalog configuration through getenv (key,
// fallback — serverutil.Env in production) and returns the catalog this
// instance scores. It is the single place the scoreboard's catalog is
// built: main() calls it once and uses the result as-is, so the story
// restriction and the FLAGS_FILE override cannot be dropped or applied to a
// different catalog value by the wiring in main().
//
// The story's two lanes (ADR-0057 D4, S5c): what this instance SCORES (Scored.Catalog,
// Order) is the ranked lane, `challenges:`; the flags file is held complete for the SEAT
// (the ranked lane and then the unranked one, Scored.Seat / SeatCatalog), and the answers
// table that startEdition loads is the seat's (edition.Load reads Scored.SeatView()). The
// unranked lane's Grader is S7a's.
//
// The returned catalogEnv is valid even when err is non-nil (for logging).
func scoredFromEnv(getenv func(key, fallback string) string) (catalogEnv, catalog.Scored, error) {
	cfg := catalogEnv{
		challengesDir: getenv("CHALLENGES_DIR", "/app/challenges"),
		storyFile:     getenv("STORY_FILE", ""),
		flagsFile:     getenv("FLAGS_FILE", ""),
		answersFile:   getenv("ANSWERS_FILE", ""),
	}
	scored, err := catalog.LoadScored(cfg.challengesDir, cfg.storyFile, cfg.flagsFile)
	return cfg, scored, err
}
