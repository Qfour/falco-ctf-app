package catalog_test

// app#494: a story name (stories/<name>/, `story:<name>` in
// charts/ctf-user/deploy-user.sh) is checked in Go only by catalog.ValidStoryName
// (ADR-0055 S2a, ADR-0057 D3: the id of a story; storydef_test.go runs this table through
// it). deploy-user.sh is the only code that takes one from an operator, and it checks it
// with STORY_PATTERN
// before any kubectl / helm call. This test holds that shell literal equal to the
// header of the shared case table (internal/catalog/testdata/story-name-cases.tsv),
// runs every row through it, and requires every real stories/<name>/ to be
// accepted, so a grammar tightened past a shipped story is red here and not at a
// stand-up. scripts/check-deploy-user-ids.sh runs the same rows through the script.

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/casetable"
)

const minStoryCases = 40

func TestStoryNameGrammar_SharedCaseTable(t *testing.T) {
	table := filepath.Join("testdata", "story-name-cases.tsv")
	raw, err := os.ReadFile(table)
	if err != nil {
		t.Fatal(err)
	}
	header, ok := casetable.Header(string(raw))
	if !ok {
		t.Fatalf("story-name-cases.tsv line 1 must be %q followed by the regex", casetable.HeaderPrefix)
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "charts", "ctf-user", "deploy-user.sh"))
	if err != nil {
		t.Fatal(err)
	}
	shell, ok := casetable.ShellAssign(string(script), "STORY_PATTERN")
	if !ok {
		t.Fatal("deploy-user.sh must define STORY_PATTERN='...' exactly once on its own line")
	}
	if shell != header {
		t.Fatalf("deploy-user.sh STORY_PATTERN = %q, want the table's header pattern %q", shell, header)
	}
	re := regexp.MustCompile(shell)

	rows, err := casetable.Parse("story-name-cases.tsv", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < minStoryCases {
		t.Fatalf("story-name-cases.tsv has %d rows, want at least %d: the table was truncated or misread", len(rows), minStoryCases)
	}
	accepted, rejected := 0, 0
	for _, r := range rows {
		if r.Accept {
			accepted++
		} else {
			rejected++
		}
		if got := re.MatchString(r.Input); got != r.Accept {
			t.Errorf("story-name-cases.tsv:%d: %q matches STORY_PATTERN = %v, want %v", r.Line, r.Input, got, r.Accept)
		}
	}
	if accepted < 10 || rejected < 25 {
		t.Fatalf("story-name-cases.tsv has %d accept / %d reject rows: too few of one kind to hold the grammar", accepted, rejected)
	}
}

func TestStoryNameGrammar_EveryShippedStoryIsAccepted(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "charts", "ctf-user", "deploy-user.sh"))
	if err != nil {
		t.Fatal(err)
	}
	shell, ok := casetable.ShellAssign(string(script), "STORY_PATTERN")
	if !ok {
		t.Fatal("deploy-user.sh must define STORY_PATTERN='...' exactly once on its own line")
	}
	re := regexp.MustCompile(shell)
	dirs, err := filepath.Glob(filepath.Join("..", "..", "stories", "*", "story.gen.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) < 3 {
		t.Fatalf("found %d stories/*/story.gen.yaml, want at least 3: the glob is wrong or the tree moved", len(dirs))
	}
	for _, f := range dirs {
		name := filepath.Base(filepath.Dir(f))
		if !re.MatchString(name) {
			t.Errorf("stories/%s does not match STORY_PATTERN %q: deploy-user.sh would refuse it", name, shell)
		}
	}
}
