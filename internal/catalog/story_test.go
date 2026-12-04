package catalog

// ADR-0055 S2c (V4) and ADR-0057 D3 / D4 (S5a, V7): the story.gen.yaml loader is strict and
// takes a generated file only. Every fixture is under t.TempDir(), built by catalogtest (the
// one fixture helper) and, for a defect, by one edit of its text.

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog/catalogtest"
)

func sampleCatalog() Catalog {
	return Catalog{
		"01-a": {ID: "01-a", Type: "trigger", ExpectedRules: []string{"r"}},
		"02-b": {ID: "02-b", Type: "trigger", ExpectedRules: []string{"r"}},
		"03-c": {ID: "03-c", Type: "evade", ExpectedFlag: "FALCO{x}"},
	}
}

// putFile writes body at <dir>/<name> (and dir) and returns the path.
func putFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// edit is s with the first old replaced by repl; the test fails when old is not in s (the
// fixture changed and the case would test nothing).
func edit(t *testing.T, s, old, repl string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("the fixture has no %q: update the case", old)
	}
	return strings.Replace(s, old, repl, 1)
}

func TestLoadStory_TheGeneratedFormLoads(t *testing.T) {
	p := catalogtest.WriteStory(t, t.TempDir(), "demo", "02-b", "01-a")
	s, err := LoadStory(p)
	if err != nil {
		t.Fatal(err)
	}
	want := Story{
		ID:           "demo",
		Title:        "Title demo",
		Challenges:   []string{"02-b", "01-a"},
		Source:       StorySource{Acts: []StoryAct{{ID: "main", Kind: ActMain, Challenges: []string{"02-b", "01-a"}}}},
		Requirements: StoryRequirements{Answers: []string{}, Rules: []string{}},
		Unranked:     []string{},
		Seat:         []string{"02-b", "01-a"},
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("LoadStory = %+v, want %+v", s, want)
	}
}

// storyLanes is a generated story of three acts (a prologue, a main act taken with from, an
// extra act that shows nothing of its own) and an unranked lane.
const storyLanes = `id: demo
title: Demo
challenges:
  - 00-p
  - 01-a
  - 02-b
source:
  acts:
    - id: intro
      kind: prologue
      challenges:
        - 00-p
    - id: main
      kind: main
      from: other/main
      challenges:
        - 01-a
        - 02-b
    - id: more
      kind: extra
      challenges: []
requirements:
  answers:
    - 05-i
  detect: false
  exfil: false
  rules: []
unranked:
  - 04-u
  - 05-i
seat:
  - 00-p
  - 01-a
  - 02-b
  - 04-u
  - 05-i
`

// One defect per case, each on the generator's form (accepted first).
func TestDecodeStory_OneDefectOneCase(t *testing.T) {
	good := catalogtest.Story("demo", "01-a", "02-b")
	for _, ok := range []string{good, storyLanes} {
		if _, err := DecodeStory([]byte(ok)); err != nil {
			t.Fatalf("the control was refused (the cases below would prove nothing): %v\n%s", err, ok)
		}
	}
	lanes, err := DecodeStory([]byte(storyLanes))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(lanes.Unranked, []string{"04-u", "05-i"}) || !slices.Equal(lanes.Seat, []string{"00-p", "01-a", "02-b", "04-u", "05-i"}) ||
		lanes.Source.Acts[1].From != "other/main" || lanes.Source.Acts[2].Challenges == nil {
		t.Fatalf("DecodeStory(storyLanes) = %+v", lanes)
	}
	const act = "    - id: main\n      kind: main\n"
	cases := []struct{ name, body, want string }{
		// strict decode
		{"the key tactics (D6)", good + "tactics:\n  - Discovery\n", "field tactics not found"},
		{"the key flags (C6)", good + "flags:\n  01-a: FALCO{dev-x}\n", "field flags not found"},
		{"the key requirements twice (S3a; its own cases: requirements_test.go)", good + "requirements: {detect: false}\n", `"requirements" already defined`},
		{"the key hints", good + "hints: [x]\n", "field hints not found"},
		{"the key weights (not generated)", good + "weights: {01-a: 1}\n", "field weights not found"},
		{"an unknown key in source", edit(t, good, "source:\n", "source:\n  by: x\n"), "field by not found"},
		{"the old key of source", edit(t, good, "source:\n", "source:\n  kind: module\n"), "field kind not found"},
		{"an unknown key in a source act", edit(t, good, act, act+"      title: x\n"), "field title not found"},
		{"a repeated key", good + "id: demo\n", `"id" already defined`},
		{"an anchor", edit(t, good, "challenges:\n", "challenges: &c\n"), "is not allowed"},
		{"a merge key", edit(t, good, "  acts:\n", "  <<: {}\n  acts:\n"), "is not allowed"},
		{"a second document", good + "---\nid: demo\n", "more than one document"},
		{"no document", "", "no document"},
		// id, title, challenges
		{"an id that is not a story name", edit(t, good, "id: demo\n", "id: Demo\n"), "is not a story name"},
		{"an empty title", edit(t, good, "title: Title demo\n", "title: \"\"\n"), "title is empty"},
		{"no challenges", edit(t, good, "challenges:\n  - 01-a\n  - 02-b\n", "challenges: []\n"), "no challenges listed"},
		{"a challenge twice", edit(t, good, "challenges:\n  - 01-a\n  - 02-b\n", "challenges:\n  - 01-a\n  - 01-a\n"), `challenge "01-a" is listed more than once`},
		{"a challenge that is not a challenge id", edit(t, good, "challenges:\n  - 01-a\n  - 02-b\n", "challenges:\n  - 01-a\n  - b\n"), `challenge "b" is not a challenge id`},
		// the lanes (V7)
		{"no unranked", edit(t, good, "unranked: []\n", ""), "unranked is missing or null"},
		{"unranked null", edit(t, good, "unranked: []\n", "unranked:\n"), "unranked is missing or null"},
		{"unranked a scalar", edit(t, good, "unranked: []\n", "unranked: 04-u\n"), "unranked is not a list"},
		{"unranked a mapping", edit(t, good, "unranked: []\n", "unranked: {open: afterStory}\n"), "unranked is not a list"},
		{"an unranked entry that is a number", edit(t, storyLanes, "unranked:\n  - 04-u\n", "unranked:\n  - 12\n"), "unranked[0] is not a string"},
		{"no seat", edit(t, good, "seat:\n  - 01-a\n  - 02-b\n", ""), "seat is missing or null"},
		{"seat null", edit(t, good, "seat:\n  - 01-a\n  - 02-b\n", "seat: ~\n"), "seat is missing or null"},
		{"seat a scalar", edit(t, good, "seat:\n  - 01-a\n  - 02-b\n", "seat: 01-a\n"), "seat is not a list"},
		{"a seat entry that is a list", edit(t, good, "seat:\n  - 01-a\n", "seat:\n  - [01-a]\n"), "seat[0] is not a string"},
		{"seat without the unranked lane", edit(t, storyLanes, "  - 02-b\n  - 04-u\n  - 05-i\n", "  - 02-b\n"), "seat is not challenges and then unranked"},
		{"seat with the unranked lane in another order", edit(t, storyLanes, "  - 02-b\n  - 04-u\n  - 05-i\n", "  - 02-b\n  - 05-i\n  - 04-u\n"), "seat is not challenges and then unranked"},
		{"seat with the unranked lane first", edit(t, storyLanes, "seat:\n  - 00-p\n", "seat:\n  - 04-u\n  - 05-i\n  - 00-p\n"), "seat is not challenges and then unranked"},
		{"seat in another order than challenges", edit(t, good, "seat:\n  - 01-a\n  - 02-b\n", "seat:\n  - 02-b\n  - 01-a\n"), "seat is not challenges and then unranked"},
		{"an unranked challenge that is ranked too", edit(t, storyLanes, "unranked:\n  - 04-u\n", "unranked:\n  - 01-a\n"), `unranked challenge "01-a" is a ranked challenge too`},
		{"an unranked challenge twice", edit(t, storyLanes, "unranked:\n  - 04-u\n  - 05-i\n", "unranked:\n  - 04-u\n  - 04-u\n"), `unranked challenge "04-u" is listed more than once`},
		{"an unranked entry that is not a challenge id", edit(t, storyLanes, "unranked:\n  - 04-u\n", "unranked:\n  - u\n"), `unranked challenge "u" is not a challenge id`},
		{"an answer of the unranked lane missing from the seat", edit(t, storyLanes, "unranked:\n  - 04-u\n  - 05-i\n", "unranked:\n  - 04-u\n"), "seat is not challenges and then unranked"},
		// source.acts
		{"no source", edit(t, good, "source:\n  acts:\n"+act+"      challenges:\n        - 01-a\n        - 02-b\n", ""), "source.acts is empty"},
		{"no source act", edit(t, good, "  acts:\n"+act+"      challenges:\n        - 01-a\n        - 02-b\n", "  acts: []\n"), "source.acts is empty"},
		{"a source act that is not a story name", edit(t, good, "    - id: main\n", "    - id: Main\n"), "source.acts id"},
		{"a source act of an unknown kind", edit(t, good, "      kind: main\n", "      kind: bonus\n"), `kind "bonus" is not one of`},
		{"a prologue that is not the first act", edit(t, storyLanes, "      kind: main\n", "      kind: prologue\n"), "a prologue is the first act only"},
		{"a source act twice", edit(t, storyLanes, "    - id: more\n", "    - id: main\n"), `source.acts id "main" is listed more than once`},
		{"a from that is not <story>/<act>", edit(t, storyLanes, "from: other/main\n", "from: other\n"), `from "other" is not <story>/<act>`},
		{"the acts show a challenge that is not shown", edit(t, good, "        - 02-b\n", ""), "the challenges of source.acts, in order, are not challenges"},
		{"the acts show the challenges in another order", edit(t, storyLanes, "        - 01-a\n        - 02-b\n", "        - 02-b\n        - 01-a\n"),
			"the challenges of source.acts, in order, are not challenges"},
		{"an act shows a challenge twice", edit(t, storyLanes, "      challenges: []\n", "      challenges:\n        - 02-b\n"),
			"the challenges of source.acts, in order, are not challenges"},
		{"an act's challenges a scalar", edit(t, storyLanes, "      challenges: []\n", "      challenges: 01-a\n"), "cannot unmarshal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeStory([]byte(c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("DecodeStory = %v, want an error containing %q\n%s", err, c.want, c.body)
			}
		})
	}
}

// What LoadStory holds a file to beyond DecodeStory, on the path the scoreboard starts
// from (LoadScored): the file name, a regular file, id = directory name, and a story.yaml
// beside it whose acts are the file's source.acts. A file without the generator's header
// loads: the source file is what makes a story generated, not a comment.
func TestLoadStory_OnlyAGeneratedFileOfItsDirectory(t *testing.T) {
	// setup gets dir = <root>/alpha and returns the path to load; want "" is: it loads.
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) string
		want  string
	}{
		{"the generated file of a story (control)", func(t *testing.T, dir string) string {
			return catalogtest.WriteStory(t, filepath.Dir(dir), "alpha", "01-a")
		}, ""},
		{"no header (it is not looked at)", func(t *testing.T, dir string) string {
			catalogtest.WriteStory(t, filepath.Dir(dir), "alpha", "01-a")
			_, body, _ := strings.Cut(catalogtest.Story("alpha", "01-a"), "\nid: ")
			return putFile(t, dir, StoryFile, "id: "+body)
		}, ""},
		{"a hand-written file: no story.yaml in its directory", func(t *testing.T, dir string) string {
			return putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
		}, "holds no story.yaml"},
		{"a story.yaml that is a directory", func(t *testing.T, dir string) string {
			if err := os.MkdirAll(filepath.Join(dir, StoryDefFile), 0o755); err != nil {
				t.Fatal(err)
			}
			return putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
		}, "is not a regular file"},
		{"a story.yaml the strict parser refuses", func(t *testing.T, dir string) string {
			p := catalogtest.WriteStory(t, filepath.Dir(dir), "alpha", "01-a")
			putFile(t, dir, StoryDefFile, catalogtest.Def("alpha", "01-a")+"tactics: [x]\n")
			return p
		}, "field tactics not found"},
		{"the old source files only (module.yaml)", func(t *testing.T, dir string) string {
			putFile(t, dir, "module.yaml", "id: alpha\n")
			return putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
		}, "holds no story.yaml"},
		{"source.acts is not the acts of story.yaml (another act id)", func(t *testing.T, dir string) string {
			putFile(t, dir, StoryDefFile, edit(t, catalogtest.Def("alpha", "01-a"), "  - id: main\n", "  - id: first\n"))
			return putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
		}, "source.acts is not the acts of its directory's story.yaml"},
		{"source.acts is not the acts of story.yaml (another kind)", func(t *testing.T, dir string) string {
			putFile(t, dir, StoryDefFile, edit(t, catalogtest.Def("alpha", "01-a"), "    kind: main\n", "    kind: prologue\n"))
			return putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
		}, "source.acts is not the acts of its directory's story.yaml"},
		{"source.acts is not the acts of story.yaml (one act more)", func(t *testing.T, dir string) string {
			putFile(t, dir, StoryDefFile, catalogtest.Def("alpha", "01-a")+"  - id: more\n    title: More\n    kind: main\n    challenges: [02-b]\n")
			return putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
		}, "source.acts is not the acts of its directory's story.yaml"},
		{"an id that is another name", func(t *testing.T, dir string) string {
			putFile(t, dir, StoryDefFile, catalogtest.Def("alpha", "01-a"))
			return putFile(t, dir, StoryFile, catalogtest.Story("beta", "01-a"))
		}, `id "beta" is not the name of its directory "alpha"`},
		{"an id that differs only in case", func(t *testing.T, dir string) string {
			putFile(t, dir, StoryDefFile, catalogtest.Def("alpha", "01-a"))
			return putFile(t, dir, StoryFile, edit(t, catalogtest.Story("alpha", "01-a"), "id: alpha\n", "id: Alpha\n"))
		}, `id "Alpha" is not a story name`},
		{"a file of another name", func(t *testing.T, dir string) string {
			putFile(t, dir, StoryDefFile, catalogtest.Def("alpha", "01-a"))
			return putFile(t, dir, "other.yaml", catalogtest.Story("alpha", "01-a"))
		}, `named "other.yaml", not story.gen.yaml`},
		{"the source file named as the generated one", func(t *testing.T, dir string) string {
			return putFile(t, dir, StoryDefFile, catalogtest.Def("alpha", "01-a"))
		}, `named "story.yaml", not story.gen.yaml`},
		{"a symlink", func(t *testing.T, dir string) string {
			p := catalogtest.WriteStory(t, filepath.Dir(dir), "alpha", "01-a")
			if err := os.Rename(p, p+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p+".real", p); err != nil {
				t.Fatal(err)
			}
			return p
		}, "not a regular file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.setup(t, filepath.Join(t.TempDir(), "alpha"))
			s, err := LoadStory(p)
			if c.want == "" {
				if err != nil || s.ID != "alpha" || !slices.Equal(s.Challenges, []string{"01-a"}) {
					t.Fatalf("LoadStory = %+v, %v; want alpha [01-a]", s, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), p) {
				t.Fatalf("LoadStory = %+v, %v; want an error naming %s and containing %q", s, err, p, c.want)
			}
		})
	}
}

// The scoreboard's start (LoadScored) refuses a story whose id is not its directory's
// name, and loads the same story in a directory of its name.
func TestLoadScored_StoryIDMustBeTheDirectoryName(t *testing.T) {
	chal := t.TempDir()
	putFile(t, filepath.Join(chal, "01-a"), "falco-rule.yaml", "type: trigger\nexpectedRules: [r]\n")
	root := t.TempDir()
	good := WriteStoryFor(t, root, chal, "alpha", "01-a")
	if scored, err := LoadScored(chal, good, ""); err != nil || scored.StoryID != "alpha" {
		t.Fatalf("LoadScored(%s) = %+v, %v; want the story alpha", good, scored, err)
	}
	dir := filepath.Join(root, "beta")
	putFile(t, dir, StoryDefFile, catalogtest.Def("beta", "01-a"))
	bad := putFile(t, dir, StoryFile, catalogtest.Story("alpha", "01-a"))
	if _, err := LoadScored(chal, bad, ""); err == nil || !strings.Contains(err.Error(), `id "alpha" is not the name of its directory "beta"`) {
		t.Fatalf("LoadScored(%s) = %v; want the id refused", bad, err)
	}
}

// LoadStories loads every story of a root in path order, and any file LoadStory
// refuses fails the whole set: two directories declaring one id (each id must be its
// directory's), a copy whose id was left behind next to its good sibling, a sibling with no
// challenges. A root with no story.gen.yaml is an error, never "nothing to check".
func TestLoadStories(t *testing.T) {
	root := t.TempDir()
	catalogtest.WriteStory(t, root, "beta", "02-b")
	catalogtest.WriteStory(t, root, "alpha", "01-a")
	got, err := LoadStories(root)
	if err != nil || len(got) != 2 || got[0].ID != "alpha" || got[1].ID != "beta" {
		t.Fatalf("LoadStories = %+v, %v; want alpha then beta", got, err)
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, root string)
		want   string
	}{
		{"two directories declaring one id", func(t *testing.T, root string) {
			putFile(t, filepath.Join(root, "beta"), StoryFile, catalogtest.Story("alpha", "02-b"))
		}, `id "alpha" is not the name of its directory "beta"`},
		{"a copy whose id was left behind", func(t *testing.T, root string) {
			dir := filepath.Join(root, "gamma")
			putFile(t, dir, StoryDefFile, catalogtest.Def("gamma", "02-b"))
			putFile(t, dir, StoryFile, catalogtest.Story("alpha-copy", "02-b"))
		}, `id "alpha-copy" is not the name of its directory "gamma"`},
		{"a sibling with no challenges", func(t *testing.T, root string) {
			putFile(t, filepath.Join(root, "beta"), StoryFile, edit(t, catalogtest.Story("beta", "02-b"), "challenges:\n  - 02-b\n", ""))
		}, "no challenges listed"},
		{"a sibling with an empty id", func(t *testing.T, root string) {
			putFile(t, filepath.Join(root, "beta"), StoryFile, edit(t, catalogtest.Story("beta", "02-b"), "id: beta\n", "id: \"\"\n"))
		}, `id "" is not a story name`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			catalogtest.WriteStory(t, root, "alpha", "01-a")
			catalogtest.WriteStory(t, root, "beta", "02-b")
			c.mutate(t, root)
			if got, err := LoadStories(root); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("LoadStories = %+v, %v; want an error containing %q", got, err, c.want)
			}
		})
	}
	for _, r := range []string{t.TempDir(), filepath.Join(t.TempDir(), "does-not-exist")} {
		if _, err := LoadStories(r); err == nil {
			t.Fatalf("LoadStories(%s): expected an error for a root with no story.gen.yaml", r)
		}
	}
}

func TestRestrict_SubsetOnly(t *testing.T) {
	c := sampleCatalog()
	got, err := c.Restrict([]string{"02-b", "03-c"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 challenges, got %d", len(got))
	}
	if _, ok := got["01-a"]; ok {
		t.Fatal("01-a should be excluded")
	}
}

func TestRestrict_UnknownFailsClosed(t *testing.T) {
	c := sampleCatalog()
	if _, err := c.Restrict([]string{"02-b", "99-missing"}); err == nil {
		t.Fatal("expected error for unknown challenge id")
	}
}
