package main

import "errors"

// retiredStoryFileEnv is the old name of STORY_FILE (ADR-0057 D1). It is the one place the
// scoreboard names it: cmd/rename-story's map holds this literal as a keep row, and its
// check fails on any other spelling of the old word under cmd/.
const retiredStoryFileEnv = "SCENARIO_FILE"

// retiredEnvError refuses to start when an environment variable is set under its old name,
// even to the empty string (ADR-0057 D1). The scoreboard no longer reads the old name, so
// without this an old manifest would start it with STORY_FILE unset, that is with every
// challenge in scope, and nothing would say so (the shape of ADR-0055 C3). lookup is
// os.LookupEnv in production: getenv(key, fallback) cannot tell "unset" from "empty".
func retiredEnvError(lookup func(string) (string, bool)) error {
	if _, set := lookup(retiredStoryFileEnv); set {
		return errors.New(retiredStoryFileEnv + " is set (an empty value counts): it was renamed to STORY_FILE (ADR-0057 D1); set STORY_FILE to the story's story.gen.yaml, or leave it unset for every challenge, and remove the old name")
	}
	return nil
}
