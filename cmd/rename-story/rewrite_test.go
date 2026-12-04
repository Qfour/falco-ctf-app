package main

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// realMap is rename-map.tsv itself: the tests below hold the map that S4 runs, not a copy.
func realMap(t *testing.T) *renameMap {
	t.Helper()
	m, err := loadMap("rename-map.tsv")
	if err != nil {
		t.Fatalf("load rename-map.tsv: %v", err)
	}
	return m
}

func rewriteString(t *testing.T, m *renameMap, src string, keeps ...string) string {
	t.Helper()
	out, _ := rewrite([]byte(src), m.words, keeps)
	return string(out)
}

func TestRewrite_RealMap(t *testing.T) {
	m := realMap(t)
	cases := []struct {
		name, in, want string
	}{
		// longest first: the plural is one word, not `scenario` + `s`
		{"plural before singular", "scenarios and a scenario", "stories and a story"},
		{"capitalised plural", "Scenarios / Scenario", "Stories / Story"},
		{"capitals", "SCENARIOS SCENARIO", "STORIES STORY"},
		{"possessive", "the scenario's order, the scenarios' ids", "the story's order, the stories' ids"},
		// case-sensitive: only the three spellings of the map move
		{"mixed case is not a row", "ScEnArIo", "ScEnArIo"},
		// word boundaries
		{"camelCase after", "scenarioFile scenarioID", "storyFile storyID"},
		{"camelCase before", "loadScenario LoadScenarios hasScenario", "loadStory LoadStories hasStory"},
		{"inside a lowercase word", "xscenario", "xscenario"},
		{"a lowercase letter after", "scenariox", "scenariox"},
		{"snake and shell names", "SCENARIOS_DIR SCENARIO_FILE DEFAULT_SCENARIOS_DIR scenario_dirs", "STORIES_DIR STORY_FILE DEFAULT_STORIES_DIR story_dirs"},
		{"capitals inside capitals", "XSCENARIO SCENARIOX", "XSCENARIO SCENARIOX"},
		{"a digit before", "88-scenario 8scenario", "88-story 8scenario"},
		{"next to Japanese", "このscenarioは", "このstoryは"},
		// the contract words of ADR-0057 D5
		{"generated file", "scenarios/a/scenario.yaml", "stories/a/story.gen.yaml"},
		{"generated file in a join", `filepath.Join(root, "scenarios", id, "scenario.yaml")`, `filepath.Join(root, "stories", id, "story.gen.yaml")`},
		{"flags", "--scenarios-dir <d> --scenario <f> --scenario-file", "--stories-dir <d> --story <f> --story-file"},
		{"mode", "deploy-user.sh u scenario:nimbusbreach-full", "deploy-user.sh u story:nimbusbreach-full"},
		{"values file", "challenges/values-scenario-a.yaml", "challenges/values-story-a.yaml"},
		{"make target", "make gen-scenarios check-gen-scenarios Dockerfile.gen-scenarios", "make gen-stories check-gen-stories Dockerfile.gen-stories"},
		{"helmfile key and chart value", "scoreboardScenario env.scenarioFile", "scoreboardStory env.storyFile"},
		{"hintleak scope", `"scenario/"+name`, `"story/"+name`},
		{"name grammar", "SCENARIO_PATTERN scenario-name-cases.tsv", "STORY_PATTERN story-name-cases.tsv"},
		{"yaml key", "scenario:\n  missions: []\n", "story:\n  missions: []\n"},
		// module.yaml and course.yaml keep their names in S4
		{"sources stay", "module.yaml course.yaml", "module.yaml course.yaml"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rewriteString(t, m, c.in); got != c.want {
				t.Fatalf("rewrite(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// TestRewrite_DisplayPath is ADR-0057 追補 5 on the rewrite: in a display path the display
// word of a sentence stays, every other form is rewritten as anywhere else; outside a display
// path the display word is rewritten too.
func TestRewrite_DisplayPath(t *testing.T) {
	m := realMap(t)
	cases := []struct {
		name, in, display, other string
	}{
		{"a word of a sentence", "この Scenario を選ぶ", "この Scenario を選ぶ", "この Story を選ぶ"},
		{"the plural between tags", "<h2>Scenarios</h2>", "<h2>Scenarios</h2>", "<h2>Stories</h2>"},
		{"two words", "Scenario Scenarios", "Scenario Scenarios", "Story Stories"},
		{"next to Japanese", "このScenarioを", "このScenarioを", "このStoryを"},
		{"the whole file", "Scenario", "Scenario", "Story"},
		{"quotes and punctuation", `"Scenario" (Scenarios, x)`, `"Scenario" (Scenarios, x)`, `"Story" (Stories, x)`},
		{"lowercase", "a scenario", "a story", "a story"},
		{"capitals", "SCENARIO SCENARIOS", "STORY STORIES", "STORY STORIES"},
		{"a template field", "{{.Scenario}}", "{{.Story}}", "{{.Story}}"},
		{"an attribute", "data-scenario data-Scenario", "data-story data-Story", "data-story data-Story"},
		{"camelCase", "scenarioFile StoryScenario ScenarioFile", "storyFile StoryStory StoryFile", "storyFile StoryStory StoryFile"},
		{"a key", "Scenario: x", "Story: x", "Story: x"},
		{"a path", "Scenarios/a", "Stories/a", "Stories/a"},
		{"a flag", "--scenario", "--story", "--story"},
		{"an underscore", "Scenario_x", "Story_x", "Story_x"},
		{"a dollar", "$Scenario", "$Story", "$Story"},
		{"a digit after", "Scenarios2", "Stories2", "Stories2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// None of these holds a backslash, so a Go display file reads them as a text one.
			for _, k := range []displayKind{displayText, displayGo} {
				if got, _ := rewriteIn([]byte(c.in), m.words, nil, k); string(got) != c.display {
					t.Errorf("display path (kind %d): rewrite(%q) = %q, want %q", k, c.in, got, c.display)
				}
			}
			if got, _ := rewriteIn([]byte(c.in), m.words, nil, notDisplay); string(got) != c.other {
				t.Errorf("other path: rewrite(%q) = %q, want %q", c.in, got, c.other)
			}
		})
	}
	if r := residueIn([]byte("ok\nこの Scenario を\n<h2>Scenarios</h2>\n"), nil, displayText); len(r) != 0 {
		t.Fatalf("the display words counted as residue in a display path, on lines %v", r)
	}
	if r := residueIn([]byte("ok\nこの Scenario を\na scenario {{.Scenario}}\n"), nil, displayText); !reflect.DeepEqual(r, []int{3, 3}) {
		t.Fatalf("residue in a display path = %v, want [3 3]", r)
	}
	if r := residueIn([]byte("ok\nこの Scenario を\n"), nil, notDisplay); !reflect.DeepEqual(r, []int{2}) {
		t.Fatalf("residue outside a display path = %v, want [2]", r)
	}
}

// TestRewrite_GoEscapeBeforeTheDisplayWord: in a display path that is a Go file, the word
// right after an unescaped `\n` / `\t` / `\r` of a string literal is a word of a sentence;
// in a text display path those are two literal bytes and the word is part of a name. The
// inputs are Go source bytes (raw strings: a backslash here is one backslash byte).
func TestRewrite_GoEscapeBeforeTheDisplayWord(t *testing.T) {
	m := realMap(t)
	cases := []struct {
		name, in, goFile, text string
	}{
		{"a line break", `"のような\nScenario 03 / 05"`, `"のような\nScenario 03 / 05"`, `"のような\nStory 03 / 05"`},
		{"a tab before the plural", `"\tScenarios"`, `"\tScenarios"`, `"\tStories"`},
		{"a carriage return", `"\rScenario, x"`, `"\rScenario, x"`, `"\rStory, x"`},
		{"an escaped quote", `"\"Scenario\""`, `"\"Scenario\""`, `"\"Scenario\""`},
		{"three backslashes: an escaped backslash, then a line break", `"\\\nScenario"`, `"\\\nScenario"`, `"\\\nStory"`},
		{"an escaped backslash, then a literal n", `"\\nScenario"`, `"\\nStory"`, `"\\nStory"`},
		{"an n with no backslash", `"nScenario"`, `"nStory"`, `"nStory"`},
		{"a name", `mainScenario`, `mainStory`, `mainStory`},
		{"an escape, then a name", `"\nScenarioFile"`, `"\nStoryFile"`, `"\nStoryFile"`},
		{"an escape that is not a line break or a tab", `"\aScenario"`, `"\aStory"`, `"\aStory"`},
		{"an escape, then the lowercase word", `"\nscenario"`, `"\nscenario"`, `"\nscenario"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, _ := rewriteIn([]byte(c.in), m.words, nil, displayGo); string(got) != c.goFile {
				t.Errorf("Go display file: rewrite(%s) = %s, want %s", c.in, got, c.goFile)
			}
			if got, _ := rewriteIn([]byte(c.in), m.words, nil, displayText); string(got) != c.text {
				t.Errorf("text display file: rewrite(%s) = %s, want %s", c.in, got, c.text)
			}
		})
	}
	src := []byte("const s = \"x\\nScenario 03\\tScenarios\\\\nScenario\"\n")
	if r := residueIn(src, nil, displayGo); !reflect.DeepEqual(r, []int{1}) {
		t.Fatalf("residue in a Go display file = %v, want [1] (the word after the escaped backslash only)", r)
	}
	if r := residueIn(src, nil, displayText); !reflect.DeepEqual(r, []int{1, 1, 1}) {
		t.Fatalf("residue in a text display file = %v, want [1 1 1]", r)
	}
}

func TestRewrite_LineNumbersAndCounts(t *testing.T) {
	m := realMap(t)
	src := "a\nscenario scenarios\n\nSCENARIO_FILE\n"
	out, changes := rewrite([]byte(src), m.words, nil)
	if string(out) != "a\nstory stories\n\nSTORY_FILE\n" {
		t.Fatalf("out = %q", out)
	}
	var lines []int
	var olds []string
	for _, c := range changes {
		lines = append(lines, c.line)
		olds = append(olds, m.words[c.rule].old)
	}
	if !reflect.DeepEqual(lines, []int{2, 2, 4}) || !reflect.DeepEqual(olds, []string{"scenario", "scenarios", "SCENARIO_FILE"}) {
		t.Fatalf("changes = lines %v rows %v", lines, olds)
	}
	if strings.Count(string(out), "\n") != strings.Count(src, "\n") {
		t.Fatal("a replacement changed the number of lines")
	}
}

func TestRewrite_KeepLiteralsStay(t *testing.T) {
	m := realMap(t)
	src := `const old = "SCENARIO_FILE" // SCENARIO_FILE was renamed; scenarioFile too` + "\n"
	got := rewriteString(t, m, src, `"SCENARIO_FILE"`)
	want := `const old = "SCENARIO_FILE" // STORY_FILE was renamed; storyFile too` + "\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if r := residue([]byte(got), []string{`"SCENARIO_FILE"`}); len(r) != 0 {
		t.Fatalf("the kept literal counted as residue on lines %v", r)
	}
	if r := residue([]byte(got), nil); !reflect.DeepEqual(r, []int{1}) {
		t.Fatalf("without the keep row the literal is residue: got %v, want [1]", r)
	}
}

func TestResidue_CaseFolded(t *testing.T) {
	src := []byte("ok\nScEnArIo\nİ scenario\nxscenario\n")
	if got := residue(src, nil); !reflect.DeepEqual(got, []int{2, 3, 4}) {
		t.Fatalf("residue = %v, want [2 3 4]", got)
	}
}

func TestParseMap_Refuses(t *testing.T) {
	base := "word\tscenario\tstory\n"
	cases := [][2]string{
		{"unknown kind", base + "rename\ta\tb\n"},
		{"two columns", base + "word\ta\n"},
		{"five columns", base + "word\ta\tb\tc\td\n"},
		{"empty column", base + "word\t\tb\n"},
		{"space at an edge", base + "word\ta \tb\n"},
		{"CR", base + "word\ta\tb\r\n"},
		{"word to itself", base + "word\ta\ta\n"},
		{"word twice", base + "word\tscenario\tcase\n"},
		{"no word row", "exclude\tdocs/**\t-\n"},
		{"dir without a slash", base + "path-dir\ta\tb/\n"},
		{"dir with a star", base + "path-dir\ta*/\tb/\n"},
		{"file row ends with /", base + "path-file\ta/\tb\n"},
		{"stars differ", base + "path-file\ta/*.go\tb.go\n"},
		{"absolute path", base + "path-file\t/a\tb\n"},
		{"dotdot path", base + "path-file\t../a\tb\n"},
		{"file row after its dir", base + "path-dir\tscenarios/\tstories/\npath-file\tscenarios/*/scenario.yaml\tstories/*/story.gen.yaml\n"},
		{"exclude without -", base + "exclude\tdocs/**\tx\n"},
		{"bad glob", base + "exclude\tdocs/[\t-\n"},
		{"half a double star", base + "exclude\tdocs/a**\t-\n"},
		{"generated policy", base + "generated\ta/*.yaml\tregen\n"},
		{"scope with a trailing /", base + "scope\tcmd/\t-\n"},
		{"display without -", base + "display\tstories/**\tx\n"},
		{"display of Go sources by a pattern", base + "display\tinternal/scoreboard/view/*.go\t-\n"},
		{"display of Go tests by a pattern", base + "display\tinternal/**/*_test.go\t-\n"},
		{"display of generated Go by a pattern", base + "display\tinternal/scoreboard/view/*_gen.go\t-\n"},
		{"display of a directory by one star", base + "display\tinternal/scoreboard/view/*\t-\n"},
	}
	for _, c := range cases {
		t.Run(c[0], func(t *testing.T) {
			if _, err := parseMap([]byte(c[1])); err == nil {
				t.Fatalf("parseMap accepted:\n%s", c[1])
			}
		})
	}
	if _, err := parseMap([]byte(base + "path-file\tscenarios/*/scenario.yaml\tstories/*/story.gen.yaml\npath-dir\tscenarios/\tstories/\n")); err != nil {
		t.Fatalf("the file row before its dir row is the right order: %v", err)
	}
	if _, err := parseMap([]byte(base + "display\tinternal/scoreboard/view/homefragments_gen.go\t-\ndisplay\tinternal/scoreboard/view/templates/**\t-\n")); err != nil {
		t.Fatalf("a Go file named literally and a ** row are display rows: %v", err)
	}
}

func TestRealMap_Paths(t *testing.T) {
	m := realMap(t)
	cases := [][2]string{
		{"scenarios/nimbusbreach-full/scenario.yaml", "stories/nimbusbreach-full/story.gen.yaml"},
		{"scenarios/nimbusbreach-full/module.yaml", "stories/nimbusbreach-full/module.yaml"},
		{"scenarios/nimbusbreach-with-tutorial/course.yaml", "stories/nimbusbreach-with-tutorial/course.yaml"},
		{"scenarios/README.md", "stories/README.md"},
		{"cmd/gen-scenarios/main.go", "cmd/gen-stories/main.go"},
		{"Dockerfile.gen-scenarios", "Dockerfile.gen-stories"},
		{"challenges/values-scenario-onboarding.yaml", "challenges/values-story-onboarding.yaml"},
		{"internal/catalog/scenario.go", "internal/catalog/story.go"},
		{"internal/catalog/scenario_guard_test.go", "internal/catalog/story_guard_test.go"},
		{"internal/catalog/testdata/scenario-name-cases.tsv", "internal/catalog/testdata/story-name-cases.tsv"},
		{"scripts/test-gen-values-scenarios.sh", "scripts/test-gen-values-stories.sh"},
		// not moved
		{"challenges/values-all.yaml", "challenges/values-all.yaml"},
		{"internal/catalog/catalog.go", "internal/catalog/catalog.go"},
		{"docs/adr/0055-scenario-x.md", "docs/adr/0055-scenario-x.md"},
		{"stories/a/story.gen.yaml", "stories/a/story.gen.yaml"},
		{"internal/catalog/module.go", "internal/catalog/module.go"},
		{"internal/catalog/xscenario.go", "internal/catalog/xscenario.go"},
	}
	for _, c := range cases {
		if got, _ := m.renamePath(c[0]); got != c[1] {
			t.Errorf("renamePath(%q) = %q, want %q", c[0], got, c[1])
		}
	}
	for _, p := range []string{"docs/adr/0057-a.md", "CHANGELOG.md", "challenges/03-x/journey.yaml", "challenges/03-x/README.md",
		"challenges/03-x/fixtures/a/b.txt", "cmd/rename-story/rename-map.tsv", "internal/scoreboard/testdata/compat-0903/nimbusbreach-full.golden.json",
		".github/CODEOWNERS"} {
		if m.excluded(p) == nil {
			t.Errorf("%s is not excluded", p)
		}
	}
	for _, p := range []string{"challenges/03-x/falco-rule.yaml", "challenges/gen-values.sh", ".github/workflows/ci.yaml", "internal/hintleak/content_test.go"} {
		if m.excluded(p) != nil {
			t.Errorf("%s is excluded", p)
		}
	}
	for _, p := range []string{"cmd/scoreboard/main.go", "Makefile", "Dockerfile.e2e", "challenges/gen-values.sh", "challenges/01-a/plant.sh", "stories/README.md", ".github/CODEOWNERS"} {
		if !m.inScope(p) {
			t.Errorf("%s is not in the check's scope", p)
		}
	}
	for _, p := range []string{"cmd/rename-story/rename-map.tsv", "docs/adr/0057-a.md", "challenges/01-a/journey.yaml", "docs-site/gen-pages.py", "CHANGELOG.md"} {
		if m.inScope(p) {
			t.Errorf("%s is in the check's scope", p)
		}
	}
	// The display paths (ADR-0057 追補 5): the text the participant reads, and no other file.
	for _, p := range []string{"internal/scoreboard/view/templates/portal/pane-story.tmpl", "internal/scoreboard/view/templates/index.html",
		"internal/scoreboard/view/homefragments_gen.go", "internal/scoreboard/view/tutorialfragments_gen.go",
		"stories/a/narrative.yaml", "stories/a/story.yaml", "stories/a/story.gen.yaml", "stories/a/debrief.md", "stories/a/playbook-2h.md", "stories/README.md"} {
		if !m.isDisplay(p) {
			t.Errorf("%s is not a display path", p)
		}
	}
	// A literal Go row is a display path of kind displayGo (escapes read), a template is text.
	for _, c := range []struct {
		p    string
		want displayKind
	}{
		{"internal/scoreboard/view/tutorialfragments_gen.go", displayGo},
		{"cmd/gen-stories/realtree_test.go", displayGo},
		{"internal/scoreboard/view/templates/portal/pane-story.tmpl", displayText},
		{"internal/scoreboard/view/portal.go", notDisplay},
	} {
		if got := m.displayKindOf(c.p); got != c.want {
			t.Errorf("displayKindOf(%s) = %d, want %d", c.p, got, c.want)
		}
	}
	for _, p := range []string{"internal/scoreboard/view/portal.go", "internal/scoreboard/view/portal_story_test.go", "internal/scoreboard/view/home_test.go",
		"internal/scoreboard/view/view.go", "internal/catalog/story.go", "cmd/scoreboard/main.go", "cmd/gen-stories/main.go", "stories/a/b/c.md",
		"challenges/01-a/journey.yaml", "charts/scoreboard/values.yaml", "scripts/check-retired-names.sh", "Makefile"} {
		if m.isDisplay(p) {
			t.Errorf("%s is a display path", p)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		glob, p string
		want    bool
	}{
		{"docs/adr/**", "docs/adr/0001.md", true},
		{"docs/adr/**", "docs/adr/x/y.md", true},
		{"docs/adr/**", "docs/adrx/y.md", false},
		{"challenges/*/README.md", "challenges/01-a/README.md", true},
		{"challenges/*/README.md", "challenges/01-a/b/README.md", false},
		{"challenges/**/*.sh", "challenges/gen-values.sh", true},
		{"challenges/**/*.sh", "challenges/01-a/plant.sh", true},
		{"Dockerfile*", "Dockerfile.e2e", true},
		{"Dockerfile*", "scoreboard/Dockerfile", false},
	}
	for _, c := range cases {
		if got := matchGlob(c.glob, c.p); got != c.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", c.glob, c.p, got, c.want)
		}
	}
}

func TestIsBinary(t *testing.T) {
	if !isBinary([]byte("a\x00scenario")) || isBinary([]byte("scenario\n")) {
		t.Fatal("isBinary is not the NUL heuristic")
	}
	if _, err := os.Stat("rename-map.tsv"); err != nil {
		t.Fatalf("the map is not beside the tool: %v", err)
	}
}
