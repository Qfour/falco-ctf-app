package catalog

// ADR-0057 D3 / D4, V5 and V7 (stage S5a): the strict parser of story.yaml. Fixtures are
// written under t.TempDir(), never in the real stories/ tree.

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/casetable"
)

// defActs is the acts of defBase: a prologue, a main act, and an extra act taken from
// another story.
const defActs = `acts:
  - id: intro
    title: The prologue
    kind: prologue
    intro: How to play.
    challenges:
      - 00-p
  - id: chase
    title: The chase
    kind: main
    challenges:
      - 01-a
      - 02-b
    bridge: Then the boss.
  - id: more
    title: More
    kind: extra
    from: story-b/main
`

// defBase is a story.yaml that writes every key of ADR-0057 D3 once.
const defBase = `id: story-a
title: Story A
summary: What story A is about.
outcomes:
  - first outcome
  - second outcome
  - third outcome
` + defActs + `epilogue:
  title: The end
  text: What was learnt.
timebox: {minutes: 120, introMinutes: 5, closingMinutes: 5}
formats:
  2h: {handsOnMinutes: 90, debriefMinutes: 20, playbook: playbook-2h.md}
shared:
  - 02-b
weights:
  01-a: 1
unranked:
  open: afterStory
  challenges:
    - 05-u
`

// writeSource writes <TempDir>/<dir>/<file> and returns its path.
func writeSource(t *testing.T, dir, file, body string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), dir)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, file)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// sourceCase is one defect: the base with from replaced by bad must fail with an error
// naming want and the file, and with from replaced by good (the nearest correct text)
// must load, so the check is shown to be more than always red.
type sourceCase struct {
	name, from, bad, good, want string
}

func runSourceCases(t *testing.T, dir, file, base string, cases []sourceCase, load func(string) error) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if strings.Count(base, c.from) != 1 {
				t.Fatalf("fixture: %q is not in the base exactly once", c.from)
			}
			if err := load(writeSource(t, dir, file, strings.Replace(base, c.from, c.good, 1))); err != nil {
				t.Fatalf("the corrected text was rejected: %v", err)
			}
			bad := writeSource(t, dir, file, strings.Replace(base, c.from, c.bad, 1))
			err := load(bad)
			if err == nil {
				t.Fatal("the defect was accepted")
			}
			for _, w := range []string{c.want, bad} {
				if !strings.Contains(err.Error(), w) {
					t.Fatalf("error %q does not name %q", err, w)
				}
			}
		})
	}
}

func TestLoadStoryDef_TheBaseLoads(t *testing.T) {
	d, err := LoadStoryDef(writeSource(t, "story-a", StoryDefFile, defBase))
	if err != nil {
		t.Fatal(err)
	}
	want := StoryDef{
		ID:       "story-a",
		Title:    "Story A",
		Summary:  "What story A is about.",
		Outcomes: []string{"first outcome", "second outcome", "third outcome"},
		Acts: []Act{
			{ID: "intro", Title: "The prologue", Kind: ActPrologue, Intro: "How to play.", Challenges: []string{"00-p"}},
			{ID: "chase", Title: "The chase", Kind: ActMain, Challenges: []string{"01-a", "02-b"}, Bridge: "Then the boss."},
			{ID: "more", Title: "More", Kind: ActExtra, From: "story-b/main"},
		},
		Epilogue: &Epilogue{Title: "The end", Text: "What was learnt."},
		Timebox:  Timebox{Minutes: 120, IntroMinutes: 5, ClosingMinutes: 5},
		Formats:  map[string]Format{"2h": {HandsOnMinutes: 90, DebriefMinutes: 20, Playbook: "playbook-2h.md"}},
		Shared:   []string{"02-b"},
		Weights:  map[string]int{"01-a": 1},
		Unranked: &Unranked{Open: OpenAfterStory, Challenges: []string{"05-u"}},
	}
	if !reflect.DeepEqual(d, want) {
		t.Fatalf("LoadStoryDef =\n%+v\nwant\n%+v", d, want)
	}
}

// V5 / V7: one defect per case, each with its nearest correct text loading first.
func TestLoadStoryDef_OneDefectOneCase(t *testing.T) {
	const timebox = "timebox: {minutes: 120, introMinutes: 5, closingMinutes: 5}"
	runSourceCases(t, "story-a", StoryDefFile, defBase, []sourceCase{
		// strict decode
		{"unknown key", "title: Story A\n", "title: Story A\ntitel: y\n", "title: Story A\n", "titel"},
		{"unknown key in an act", "    kind: main\n", "    kind: main\n    level: 2\n", "    kind: main\n", "level"},
		{"unknown key in timebox", "closingMinutes: 5}", "closingMinutes: 5, extra: 1}", "closingMinutes: 5}", "extra"},
		{"unknown key in a format", "playbook: playbook-2h.md}", "playbook: playbook-2h.md, extra: 1}", "playbook: playbook-2h.md}", "extra"},
		{"unknown key in unranked", "  open: afterStory\n", "  open: afterStory\n  rank: 0\n", "  open: afterStory\n", "rank"},
		{"unknown key in epilogue", "  text: What was learnt.\n", "  text: What was learnt.\n  by: x\n", "  text: What was learnt.\n", "field by"},
		{"flags key (C6)", "shared:\n", "flags: {}\nshared:\n", "shared:\n", "flags"},
		{"hints key", "shared:\n", "hints: []\nshared:\n", "shared:\n", "hints"},
		{"requirements key (derived, never declared)", "shared:\n", "requirements: {detect: false}\nshared:\n", "shared:\n", "field requirements"},
		{"requires key (a card's, not a story's)", "shared:\n", "requires: {challenges: []}\nshared:\n", "shared:\n", "field requires"},
		{"the old list key of a story", "shared:\n", "missions: [01-a]\nshared:\n", "shared:\n", "field missions"},
		{"the old time key of a story", "shared:\n", "duration: {handsOnMinutes: 1}\nshared:\n", "shared:\n", "field duration"},
		{"the old name of formats", "formats:\n", "editions:\n", "formats:\n", "field editions"},
		{"repeated key", "title: Story A\n", "title: Story A\ntitle: B\n", "title: Story A\n", `"title" already defined`},
		{"anchor", timebox, "timebox: &t {minutes: 120, introMinutes: 5, closingMinutes: 5}", timebox, "anchor"},
		{"merge key without an anchor", timebox, "timebox:\n  <<: {minutes: 120, introMinutes: 5, closingMinutes: 5}",
			"timebox:\n  minutes: 120\n  introMinutes: 5\n  closingMinutes: 5", "an anchor, an alias or a merge key"},
		{"second document", "    - 05-u\n", "    - 05-u\n---\nid: story-a\n", "    - 05-u\n", "more than one document"},
		// the story
		{"id outside the grammar", "id: story-a\n", "id: Story-A\n", "id: story-a\n", "not a story name"},
		{"id is not the directory", "id: story-a\n", "id: story-c\n", "id: story-a\n", `id "story-c" is not the name of its directory "story-a"`},
		{"two outcomes", "  - third outcome\n", "", "  - third outcome\n", "outcomes: want 3 to 5, got 2"},
		{"six outcomes", "  - third outcome\n", "  - c\n  - d\n  - e\n  - f\n", "  - c\n  - d\n  - e\n", "got 6"},
		{"empty title", "title: Story A\n", "title: \" \"\n", "title: A\n", "title is empty"},
		{"empty summary", "summary: What story A is about.\n", "summary: \"\"\n", "summary: S.\n", "summary is empty"},
		{"no act", defActs, "acts: []\n", "acts:\n  - {id: m, title: M, kind: main, challenges: [01-a, 02-b]}\n", "acts is empty"},
		{"epilogue without text", "  text: What was learnt.\n", "  text: \"\"\n", "  text: T.\n", "epilogue: title and text"},
		{"epilogue without title", "  title: The end\n", "", "  title: E\n", "epilogue: title and text"},
		// the acts
		{"an act with neither challenges nor from", "    from: story-b/main\n", "", "    challenges: [03-c]\n", "writes neither challenges nor from"},
		{"an act with both challenges and from", "    from: story-b/main\n", "    from: story-b/main\n    challenges: [03-c]\n", "    from: story-b/main\n", "writes both"},
		{"an act with no challenge", "    challenges:\n      - 00-p\n", "    challenges: []\n", "    challenges: [00-q]\n", "challenges is empty"},
		{"a challenge twice in an act", "      - 02-b\n", "      - 02-b\n      - 01-a\n", "      - 02-b\n      - 03-c\n", `challenge "01-a" is listed more than once`},
		{"a challenge that is not a challenge id", "      - 01-a\n", "      - a\n", "      - 01-z\n", `challenge "a" is not a challenge id`},
		{"an act id outside the grammar", "  - id: chase\n", "  - id: Chase\n", "  - id: hunt\n", "not a story name"},
		{"an act id twice", "  - id: more\n", "  - id: chase\n", "  - id: extra-1\n", `act id "chase" is listed more than once`},
		{"an act with no title", "    title: More\n", "    title: \"\"\n", "    title: M\n", "title is empty"},
		{"an unknown kind", "    kind: extra\n", "    kind: bonus\n", "    kind: main\n", `kind "bonus" is not one of`},
		{"no kind", "    kind: extra\n", "", "    kind: main\n", `kind "" is not one of`},
		{"a prologue that is not the first act", "    kind: main\n", "    kind: prologue\n", "    kind: main\n", "a prologue is the first act"},
		{"an extra act before a main act", "    kind: main\n", "    kind: extra\n", "    kind: main\n", "an extra act comes after a main act"},
		{"a blank intro", "    intro: How to play.\n", "    intro: \" \"\n", "    intro: Play.\n", "intro is blank"},
		{"a blank bridge", "    bridge: Then the boss.\n", "    bridge: \"\\t\"\n", "    bridge: B.\n", "bridge is blank"},
		{"from without an act", "    from: story-b/main\n", "    from: story-b\n", "    from: story-c/main\n", `from "story-b" is not <story>/<act>`},
		{"from with a third part", "    from: story-b/main\n", "    from: story-b/main/x\n", "    from: story-b/x\n", `from "story-b/main/x" is not <story>/<act>`},
		{"from with a story outside the grammar", "    from: story-b/main\n", "    from: Story-B/main\n", "    from: story-d/main\n", "is not <story>/<act>"},
		{"from the story itself", "    from: story-b/main\n", "    from: story-a/chase\n", "    from: story-b/chase\n", "names the story itself"},
		// narrative (ADR-0057 addendum 13 (3), V17): inherit, on an act taken with from, only
		{"narrative on an act with no from", "    title: The chase\n", "    title: The chase\n    narrative: inherit\n", "    title: The chase\n", "an act with no from"},
		{"narrative other than inherit", "    from: story-b/main\n", "    from: story-b/main\n    narrative: copy\n", "    from: story-b/main\n    narrative: inherit\n", `narrative "copy" is not "inherit"`},
		{"narrative written empty", "    from: story-b/main\n", "    from: story-b/main\n    narrative: \"\"\n", "    from: story-b/main\n    narrative: inherit\n", `narrative "" is not "inherit"`},
		{"narrative that is not a string", "    from: story-b/main\n", "    from: story-b/main\n    narrative: {a: b}\n", "    from: story-b/main\n    narrative: inherit\n", "cannot unmarshal"},
		// time and formats
		{"timebox of 0 minutes", "minutes: 120,", "minutes: 0,", "minutes: 11,", "timebox: minutes"},
		{"intro and closing fill the timebox", "minutes: 120,", "minutes: 10,", "minutes: 11,", "together less than minutes"},
		{"negative closing", "closingMinutes: 5}", "closingMinutes: -1}", "closingMinutes: 0}", "timebox: minutes"},
		{"format name outside the grammar", "  2h: {", "  2H: {", "  3h: {", `format name "2H" is not valid`},
		{"format of 0 hands-on minutes", "handsOnMinutes: 90", "handsOnMinutes: 0", "handsOnMinutes: 1", "handsOnMinutes must be at least 1"},
		{"playbook outside the directory", "playbook-2h.md}", "../x.md}", "x.md}", `playbook "../x.md"`},
		// shared and weights
		{"shared id twice", "shared:\n  - 02-b\n", "shared:\n  - 02-b\n  - 02-b\n", "shared:\n  - 02-b\n  - 03-c\n", `shared "02-b" is listed more than once`},
		{"a weight of 2 (v1)", "  01-a: 1\n", "  01-a: 2\n", "  01-a: 1\n", "a weight other than 1 is refused"},
		{"a weight of 0", "  01-a: 1\n", "  01-a: 0\n", "  01-a: 1\n", "a weight other than 1 is refused"},
		{"a weight of a key that is not a challenge id", "  01-a: 1\n", "  a: 1\n", "  02-b: 1\n", `weights: "a" is not a challenge id`},
		{"a weight that is not an integer", "  01-a: 1\n", "  01-a: x\n", "  01-a: 1\n", "cannot unmarshal"},
		// unranked (V7)
		{"unranked open unknown", "  open: afterStory\n", "  open: always\n", "  open: afterStory\n", `unranked.open "always" is not "afterStory"`},
		{"unranked open missing", "  open: afterStory\n", "", "  open: afterStory\n", `unranked.open "" is not "afterStory"`},
		{"unranked with no challenge", "  challenges:\n    - 05-u\n", "  challenges: []\n", "  challenges: [06-v]\n", "unranked.challenges is empty"},
		{"unranked with no challenges key", "  challenges:\n    - 05-u\n", "", "  challenges: [06-v]\n", "unranked.challenges is empty"},
		{"an unranked challenge twice", "    - 05-u\n", "    - 05-u\n    - 05-u\n", "    - 05-u\n    - 06-v\n", `unranked.challenges "05-u" is listed more than once`},
		{"an unranked id that is not a challenge id", "    - 05-u\n", "    - u\n", "    - 05-w\n", `unranked.challenges "u" is not a challenge id`},
	}, func(p string) error { _, err := LoadStoryDef(p); return err })
}

// The optional keys may be left out: a story of one act that lists its challenges, with
// none of epilogue, formats, shared, weights and unranked.
func TestLoadStoryDef_TheOptionalKeysMayBeLeftOut(t *testing.T) {
	const minimal = "id: story-a\ntitle: A\nsummary: S.\noutcomes: [a, b, c]\ntimebox: {minutes: 10}\n" +
		"acts:\n  - id: main\n    title: M\n    kind: main\n    challenges: [01-a]\n"
	d, err := LoadStoryDef(writeSource(t, "story-a", StoryDefFile, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if d.Epilogue != nil || d.Formats != nil || d.Shared != nil || d.Weights != nil || d.Unranked != nil {
		t.Fatalf("a key left out was read as written: %+v", d)
	}
}

// ADR-0057 addendum 1 (architect R4 (b)): a story whose only act is a prologue (the shape of
// stories/onboarding) is a valid story on a synthetic input, not only on the real tree: it
// loads, composes to the prologue's challenge alone (no unranked lane, the seat is that
// challenge), passes the card checks, and another story takes its act as a prologue with from.
func TestStory_APrologueOnlyStory(t *testing.T) {
	const prologueOnly = "id: story-p\ntitle: P\nsummary: The prologue alone.\noutcomes: [a, b, c]\n" +
		"timebox: {minutes: 10, introMinutes: 0, closingMinutes: 0}\n" +
		"acts:\n  - id: tutorial\n    title: How to play\n    kind: prologue\n    challenges:\n      - 00-p\n"
	d, err := LoadStoryDef(writeSource(t, "story-p", StoryDefFile, prologueOnly))
	if err != nil {
		t.Fatalf("a story of one prologue act was refused: %v", err)
	}
	if len(d.Acts) != 1 || d.Acts[0].Kind != ActPrologue || !slices.Equal(d.Acts[0].Challenges, []string{"00-p"}) {
		t.Fatalf("acts = %+v, want the one prologue act", d.Acts)
	}

	cat := composeCatalog()
	pool := map[string]StoryDef{"story-p": d}
	s, err := Compose(d, pool, cat)
	if err != nil {
		t.Fatalf("Compose of a prologue-only story: %v", err)
	}
	if !slices.Equal(s.Challenges, []string{"00-p"}) || !slices.Equal(s.Seat, []string{"00-p"}) || s.Unranked == nil || len(s.Unranked) != 0 {
		t.Fatalf("challenges %v, seat %v, unranked %#v: want [00-p], [00-p], []", s.Challenges, s.Seat, s.Unranked)
	}
	if len(s.Source.Acts) != 1 || s.Source.Acts[0].ID != "tutorial" || s.Source.Acts[0].Kind != ActPrologue ||
		s.Source.Acts[0].From != "" || !slices.Equal(s.Source.Acts[0].Challenges, []string{"00-p"}) {
		t.Fatalf("source.acts = %+v, want the one prologue act showing 00-p", s.Source.Acts)
	}
	scope, err := cat.Restrict(s.Seat)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Requirements, DeriveRequirements(scope)) {
		t.Fatalf("requirements %#v, want the seat's %#v", s.Requirements, DeriveRequirements(scope))
	}
	cards := map[string]CardFacts{"00-p": {Prologue: true, Minutes: 5}}
	if err := CheckCards(d, s, cards); err != nil {
		t.Fatalf("CheckCards: %v", err)
	}
	if err := CheckRequiresOrder(d, s, cards); err != nil {
		t.Fatalf("CheckRequiresOrder: %v", err)
	}

	// another story takes the act as its prologue (the shape of nimbusbreach-with-tutorial)
	q := fixtureDef("story-q",
		Act{ID: "intro", Title: "Intro", Kind: ActPrologue, From: "story-p/tutorial"},
		Act{ID: "main", Title: "Main", Kind: ActMain, Challenges: []string{"01-a"}},
	)
	pool["story-q"] = q
	sq, err := Compose(q, pool, cat)
	if err != nil {
		t.Fatalf("a story taking the prologue-only story's act: %v", err)
	}
	if !slices.Equal(sq.Challenges, []string{"00-p", "01-a"}) {
		t.Fatalf("challenges %v, want [00-p 01-a]", sq.Challenges)
	}
}

// A directory holds its story.yaml as a regular file: none is an error naming the
// directory, and a symlink is refused whichever loader is the entry (the file it points at
// loads).
func TestLoadStoryDefDir(t *testing.T) {
	target := writeSource(t, "story-a", "target.yaml", defBase)
	dir := filepath.Dir(target)
	if _, err := LoadStoryDefDir(dir); err == nil || !strings.Contains(err.Error(), "holds no story.yaml") || !strings.Contains(err.Error(), dir) {
		t.Fatalf("a directory with no story.yaml: %v", err)
	}
	if _, err := LoadStoryDef(target); err != nil {
		t.Fatalf("the regular file was rejected: %v", err)
	}
	link := filepath.Join(dir, StoryDefFile)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStoryDef(link); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("story.yaml as a symlink, through LoadStoryDef: %v", err)
	}
	if _, err := LoadStoryDefDir(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("story.yaml as a symlink, through LoadStoryDefDir: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(target, link); err != nil {
		t.Fatal(err)
	}
	if d, err := LoadStoryDefDir(dir); err != nil || d.ID != "story-a" {
		t.Fatalf("a directory with its story.yaml: %+v, %v", d, err)
	}
}

// A format's playbook is a regular file of the story directory (the generator checks it).
func TestCheckPlaybooks(t *testing.T) {
	p := writeSource(t, "story-a", StoryDefFile, defBase)
	d, err := LoadStoryDef(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(p)
	if err := d.CheckPlaybooks(dir); err == nil || !strings.Contains(err.Error(), `formats "2h": playbook`) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("a missing playbook: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "playbook-2h.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckPlaybooks(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a playbook that is a directory: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "playbook-2h.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "playbook-2h.md"), []byte("run of show\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckPlaybooks(dir); err != nil {
		t.Fatalf("the playbook is there: %v", err)
	}
}

// C6 / V5: the keys are exactly ADR-0057 D3's at every depth (with addendum 1's epilogue and
// addendum 3's challenges), and the generated story's are D3's, which has no tactics
// (ADR-0055 D6), with D6's four requirements (no plantMountDirs). A flags, hints, tactics,
// requires or requirements field added to the source types would make the strict decode
// accept it, and one added to the generated types would make the generator write it.
func TestStorySchemas_AreTheADRKeys(t *testing.T) {
	for _, c := range []struct {
		typ  reflect.Type
		want []string
	}{
		{reflect.TypeOf(StoryDef{}), []string{"id", "title", "summary", "outcomes", "acts", "epilogue", "timebox", "formats", "shared", "weights", "unranked"}},
		{reflect.TypeOf(Act{}), []string{"id", "title", "kind", "intro", "challenges", "from", "bridge", "narrative"}},
		{reflect.TypeOf(Epilogue{}), []string{"title", "text"}},
		{reflect.TypeOf(Timebox{}), []string{"minutes", "introMinutes", "closingMinutes"}},
		{reflect.TypeOf(Format{}), []string{"handsOnMinutes", "debriefMinutes", "playbook"}},
		{reflect.TypeOf(Unranked{}), []string{"open", "challenges"}},
		{reflect.TypeOf(Story{}), []string{"id", "title", "challenges", "source", "requirements", "unranked", "seat"}},
		{reflect.TypeOf(StorySource{}), []string{"acts"}},
		{reflect.TypeOf(StoryAct{}), []string{"id", "kind", "from", "challenges"}},
		{reflect.TypeOf(StoryRequirements{}), []string{"answers", "detect", "exfil", "rules"}},
	} {
		var got []string
		for i := range c.typ.NumField() {
			got = append(got, c.typ.Field(i).Tag.Get("yaml"))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s yaml keys = %v, want %v", c.typ.Name(), got, c.want)
		}
	}
}

// The id grammar is the story name's: every row of the shared case table goes through
// ValidStoryName, so dnsname.Label bounded by MaxStoryNameLen cannot drift from
// deploy-user.sh's STORY_PATTERN (story_name_test.go holds that one to the table).
func TestValidStoryName_SharedCaseTable(t *testing.T) {
	rows, err := casetable.Read(filepath.Join("testdata", "story-name-cases.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 40 {
		t.Fatalf("story-name-cases.tsv has %d rows, want at least 40: the table was truncated or misread", len(rows))
	}
	for _, r := range rows {
		if got := ValidStoryName(r.Input); got != r.Accept {
			t.Errorf("story-name-cases.tsv:%d: ValidStoryName(%q) = %v, want %v", r.Line, r.Input, got, r.Accept)
		}
	}
}
