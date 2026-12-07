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
// scored.Story.Requirements.Detect is what catalog.LoadScored already checked against
// DeriveRequirements (checkRequirements), so this reads the same fact the catalog holds.
// DETECT_RUNNER is an environment variable, which is why the check lives here and not in
// package catalog.
//
// The accepted values are exactly the two that main's `switch` builds a runner for ("k8s" and
// "local"); anything else, a typo included, counts as off (fail-closed). A source test
// (detectreq_test.go) holds the two together. A story with no Story (STORY_FILE unset)
// or with Detect=false needs no runner and is accepted, as before.
func detectRunnerRequirementError(scored catalog.Scored, getenv func(key, fallback string) string) error {
	if scored.Story == nil || !scored.Story.Requirements.Detect {
		return nil
	}
	switch v := getenv("DETECT_RUNNER", "off"); v {
	case "k8s", "local":
		return nil
	default:
		return fmt.Errorf("ADR-0055 C7: story %q requires a detect runner (requirements.detect is true) but DETECT_RUNNER is %q; set k8s (event) or local (dev)", scored.Story.ID, v)
	}
}
