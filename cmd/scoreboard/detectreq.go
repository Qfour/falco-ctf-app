package main

import (
	"fmt"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// detectRunnerRequirementError refuses a story that needs a detect runner when none is
// configured (ADR-0055 C7, V7). Without it, a story whose scope holds a detect challenge
// starts with the feature off: every POST /api/challenges/{cid}/submit-detect answers 503
// and nothing at boot says so (the shape of ADR-0055 C3).
//
// The input is catalog.DeriveRequirements(scored.SeatCatalog).Detect: the seat is what a
// Pod holds and what the story's requirements are derived from (ADR-0057 D3). With a story
// pinned, LoadScored's checkRequirements already held the story's `requirements.detect`
// equal to this value, so it is the same fact; with no story (STORY_FILE unset) SeatCatalog
// is every challenge, so C7's "the scope holds a detect challenge" holds there too and the
// check does not narrow it. DETECT_RUNNER is an environment variable, which is why the check
// lives here and not in package catalog.
//
// The accepted values are exactly the two that main's `switch` builds a runner for ("k8s" and
// "local"); anything else, a typo included, counts as off (fail-closed). A source test
// (detectreq_test.go) holds the two together. A scope with no detect challenge needs no runner
// and is accepted, as before.
func detectRunnerRequirementError(scored catalog.Scored, getenv func(key, fallback string) string) error {
	if !catalog.DeriveRequirements(scored.SeatCatalog).Detect {
		return nil
	}
	switch v := getenv("DETECT_RUNNER", "off"); v {
	case "k8s", "local":
		return nil
	default:
		story := "<none> (all challenges)"
		if scored.Story != nil {
			story = fmt.Sprintf("%q", scored.Story.ID)
		}
		return fmt.Errorf("ADR-0055 C7: story %s requires a detect runner (the scope holds a detect challenge) but DETECT_RUNNER is %q; set k8s (event) or local (dev)", story, v)
	}
}
