package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// retiredScopeFlag is the old name of the edition CLI's --story (ADR-0057 D1). The one literal
// of it in this package (cmd/rename-story's map keeps it).
const retiredScopeFlag = "--scenario"

// ADR-0057 V1: the old environment variable refuses to start, also when it is empty, and the
// new one alone does not.
func TestRetiredEnvError(t *testing.T) {
	cases := []struct {
		name   string
		env    map[string]string
		refuse bool
	}{
		{"nothing set", map[string]string{}, false},
		{"the new name only", map[string]string{"STORY_FILE": "/app/stories/a/story.gen.yaml"}, false},
		{"the new name empty", map[string]string{"STORY_FILE": ""}, false},
		{"the old name with a value", map[string]string{retiredStoryFileEnv: "/app/a.yaml"}, true},
		{"the old name empty", map[string]string{retiredStoryFileEnv: ""}, true},
		{"both names", map[string]string{retiredStoryFileEnv: "/app/a.yaml", "STORY_FILE": "/app/stories/a/story.gen.yaml"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lookup := func(k string) (string, bool) {
				v, ok := c.env[k]
				return v, ok
			}
			err := retiredEnvError(lookup)
			if (err != nil) != c.refuse {
				t.Fatalf("retiredEnvError = %v, want refuse=%v", err, c.refuse)
			}
			if err != nil && (!strings.Contains(err.Error(), retiredStoryFileEnv) || !strings.Contains(err.Error(), "STORY_FILE") || !strings.Contains(err.Error(), "ADR-0057 D1")) {
				t.Fatalf("the refusal does not name both names and the ADR: %v", err)
			}
		})
	}
}

// main must refuse the old name before it reads anything else of the environment, and exit
// non-zero right after the refusal: the order of the source is pinned here (the refusal is
// a function so that its decision is tested above without starting a process).
func TestMainRefusesRetiredEnvFirst(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	call := "if err := retiredEnvError(os.LookupEnv); err != nil {"
	if strings.Count(src, call) != 1 {
		t.Fatalf("main.go must call %q exactly once", call)
	}
	at := strings.Index(src, call)
	for _, later := range []string{"serverutil.Env(", "identityFromEnv(", "scoredFromEnv("} {
		if i := strings.Index(src, later); i < 0 || i < at {
			t.Fatalf("main.go reads the environment (%s) before it refuses the retired names, or not at all", later)
		}
	}
	after := src[at+len(call):]
	end := strings.Index(after, "}")
	if end < 0 || !strings.Contains(after[:end], "os.Exit(1)") {
		t.Fatalf("the refusal of the retired names does not end in os.Exit(1) right away: %q", after)
	}
	if modes := strings.Index(src, "switch modeOf(os.Args[1:], os.Stderr) {"); modes < 0 || modes > at {
		t.Fatal("the modes (the edition subcommand among them) are no longer dispatched before the server's checks (main.go's order changed)")
	}
}

// ADR-0057 V1: the edition CLI refuses the old scope flag as an unknown argument (exit 2), in
// both of its forms, for both subcommands that take a scope.
func TestEditionCLIRefusesRetiredScopeFlag(t *testing.T) {
	for _, sub := range []string{subcommandCheck, subcommandRender} {
		for _, args := range [][]string{
			{retiredScopeFlag, "/app/stories/a/story.gen.yaml"},
			{retiredScopeFlag + "=/app/stories/a/story.gen.yaml"},
		} {
			var out, errb bytes.Buffer
			code := runEdition(append([]string{sub}, args...), &out, &errb)
			if code != exitUsage || !strings.Contains(errb.String(), "an unknown argument") || !strings.Contains(errb.String(), retiredScopeFlag) {
				t.Errorf("edition %s %q: exit %d, stderr %q (want %d and an unknown argument naming %s)", sub, args, code, errb.String(), exitUsage, retiredScopeFlag)
			}
			if out.Len() != 0 {
				t.Errorf("edition %s %q wrote to stdout: %q", sub, args, out.String())
			}
		}
	}
	// The control: the new flag is known (the refusal above is not "every flag is unknown").
	var errb bytes.Buffer
	runEdition([]string{subcommandCheck, "--story", "/app/stories/a/story.gen.yaml"}, &bytes.Buffer{}, &errb)
	if strings.Contains(errb.String(), "an unknown argument") {
		t.Fatalf("edition check does not know --story: %q", errb.String())
	}
}
