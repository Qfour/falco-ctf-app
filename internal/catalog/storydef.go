package catalog

// storydef.go is the source side of ADR-0057 D3 (stage S5a): the parser of
// stories/<id>/story.yaml, the one source file of a story directory. cmd/gen-stories
// composes it (Compose, compose.go) into story.gen.yaml, and LoadStory requires it beside
// every story.gen.yaml it loads.
//
// story.yaml, and the generated story.gen.yaml (DecodeStory), are decoded strictly by
// decodeSource: a regular file (not a symlink), one document, no anchor, alias or merge
// key, and an unknown or repeated key at any depth is an error. Those rules are the ones
// edition.ParseSpec applies to edition.yaml; its size limit, UTF-8 check and invisible /
// bidi character check (sourcehygiene.Hidden) are NOT applied here. A story has no flags,
// hints, requires or requirements key (ADR-0057 D3: the requirements are derived, never
// declared), so a file that writes one is refused by the same decode (ADR-0055 C6).
//
// The shapes ADR-0057 left to this stage are its addenda 1 to 3: the prologue is the first
// act, of kind prologue, and the epilogue a mapping of title and text (addendum 1); an act
// taken with from: brings the challenge ids of that act only, never its text (addendum 2),
// and the overlay of its story only when it writes narrative: inherit (addendum 13 (3)); an
// act and unranked list their challenges under the key challenges (addendum 3: ADR-0057 D1,
// the code name of a single challenge is challenge).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/catalog/challengeid"
	"github.com/Qfour/falco-ctf-app/internal/dnsname"
)

// StoryDefFile is the source file of a stories/<id>/ directory (ADR-0057 D3).
const StoryDefFile = "story.yaml"

// The closed range of a story's outcomes (ADR-0055 D3, kept by ADR-0057 D3).
const (
	MinOutcomes = 3
	MaxOutcomes = 5
)

// The kinds of an act (ADR-0057 D3 and its addendum 1). Every kind is ranked: an extra
// act is a chapter added for the fast participants, and it counts. What does not count is
// unranked, which is not an act.
const (
	ActPrologue = "prologue"
	ActMain     = "main"
	ActExtra    = "extra"
)

// NarrativeInherit is the one value of an act's narrative (ADR-0057 addendum 13 (3)).
const NarrativeInherit = "inherit"

// OpenAfterStory is the one value of unranked.open in v1 (ADR-0057 D4): the unranked lane
// opens when every ranked challenge is solved.
const OpenAfterStory = "afterStory"

// storyLabelPrefix is what deploy-user.sh puts before a story name to make the
// value of the falco-ctf/challenge-id namespace label (story-name-cases.tsv).
const storyLabelPrefix = "story-"

// MaxStoryNameLen is the longest story name: a label value is at most 63
// characters. The limit is the one the grammar had when the prefix was 9 characters long
// (ADR-0057 D5: the grammar of the name did not change with the rename; the prefix is 6 now).
const MaxStoryNameLen = 54

// storyNameRE is one DNS label (dnsname.Label: the first and the last a letter or
// digit, a-z 0-9 and - between), composed and not spelled again.
var storyNameRE = regexp.MustCompile("^" + dnsname.Label + "$")

// ValidStoryName reports whether s is a story name: the name of a directory under
// stories/, and so the id of a story. An act id and a format name take the same grammar.
// It is the grammar of story-name-cases.tsv (deploy-user.sh's STORY_PATTERN);
// storydef_test.go runs every row of that table through it.
func ValidStoryName(s string) bool {
	return len(s) <= MaxStoryNameLen && storyNameRE.MatchString(s)
}

// StoryDef is a stories/<id>/story.yaml (ADR-0057 D3): the acts of an event, in order, and
// what the event declares around them. It has no flags, hints or requirements.
type StoryDef struct {
	ID       string            `yaml:"id"`
	Title    string            `yaml:"title"`
	Summary  string            `yaml:"summary"`
	Outcomes []string          `yaml:"outcomes"`
	Acts     []Act             `yaml:"acts"`
	Epilogue *Epilogue         `yaml:"epilogue"`
	Timebox  Timebox           `yaml:"timebox"`
	Formats  map[string]Format `yaml:"formats"`
	Shared   []string          `yaml:"shared"`
	Weights  map[string]int    `yaml:"weights"`
	Unranked *Unranked         `yaml:"unranked"`
}

// Act is one chapter of a story (ADR-0057 D3). It lists its challenges, or takes the
// challenges of an act of another story with From ("<story>/<act>", one step only); never
// both. Its title, intro and bridge are its own, also when it takes its challenges with
// From (addendum 2). Challenges is nil when the key is not written, and an empty list when
// it is written empty (which is an error). Narrative is nil when the key is not written; an
// act taken with From may write NarrativeInherit, and no other value (addendum 13 (3)).
type Act struct {
	ID         string   `yaml:"id"`
	Title      string   `yaml:"title"`
	Kind       string   `yaml:"kind"`
	Intro      string   `yaml:"intro"`
	Challenges []string `yaml:"challenges"`
	From       string   `yaml:"from"`
	Bridge     string   `yaml:"bridge"`
	Narrative  *string  `yaml:"narrative"`
}

// InheritsNarrative reports whether a takes over the overlay entries of the challenges it
// shows from the story its from names (ADR-0057 addendum 13 (3); LoadHintInputs applies them).
func (a Act) InheritsNarrative() bool { return a.Narrative != nil && *a.Narrative == NarrativeInherit }

// Epilogue is the closing text of a story (addendum 1).
type Epilogue struct {
	Title string `yaml:"title"`
	Text  string `yaml:"text"`
}

// Timebox is the story's time frame, in minutes. ADR-0057 D3's C2 holds the declared
// minutes of the ranked challenges, with introMinutes and closingMinutes, to Minutes
// (CheckCards).
type Timebox struct {
	Minutes        int `yaml:"minutes"`
	IntroMinutes   int `yaml:"introMinutes"`
	ClosingMinutes int `yaml:"closingMinutes"`
}

// Format is one entry of `formats`: the same challenges in another time and playbook
// (ADR-0057 D3: a format never changes the scope, so it lists no challenge).
type Format struct {
	HandsOnMinutes int    `yaml:"handsOnMinutes"`
	DebriefMinutes int    `yaml:"debriefMinutes"`
	Playbook       string `yaml:"playbook"`
}

// Unranked is the lane of challenges a participant may play after the story, without
// rank (ADR-0057 D4). Absent, the lane is closed.
type Unranked struct {
	Open       string   `yaml:"open"`
	Challenges []string `yaml:"challenges"`
}

// LoadStoryDefDir reads the story.yaml of dir (a stories/<id>/ directory). A directory
// with no story.yaml is an error naming it, and so is a story.yaml that is not a regular
// file.
func LoadStoryDefDir(dir string) (StoryDef, error) {
	path := filepath.Join(dir, StoryDefFile)
	ok, err := regularFile(path)
	if err != nil {
		return StoryDef{}, err
	}
	if !ok {
		return StoryDef{}, fmt.Errorf("story directory %q holds no %s (ADR-0057 D3)", dir, StoryDefFile)
	}
	return LoadStoryDef(path)
}

// LoadStoryDef reads and checks the story.yaml at path. Its id must be the name of the
// directory that holds it. Whether its challenges are in the pool, and whether the acts it
// takes with from exist, is Compose's (it needs the pools).
func LoadStoryDef(path string) (StoryDef, error) {
	var d StoryDef
	if err := readSource(path, &d); err != nil {
		return StoryDef{}, err
	}
	err := d.validate()
	if err == nil {
		err = idIsDir(d.ID, path)
	}
	if err != nil {
		return StoryDef{}, fmt.Errorf("story %q: %w", path, err)
	}
	return d, nil
}

// regularFile reports whether path is a regular file. A missing path is false; a
// symlink, a directory or a stat error is an error (fail-closed).
func regularFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("stat %q: %w", path, err)
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("%q is not a regular file", path)
	}
	return true, nil
}

// readSource reads path, which must be a regular file (a symlink is refused), and decodes
// it strictly into out.
func readSource(path string, out any) error {
	data, err := readRegular(path)
	if err != nil {
		return err
	}
	if err := decodeSource(data, out); err != nil {
		return fmt.Errorf("parse %q: %w", path, err)
	}
	return nil
}

// readRegular is the bytes of path, which must be a regular file: a symlink is refused.
func readRegular(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read %q: not a regular file (a symlink is refused)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	return data, nil
}

// decodeSource is the strict decode of a story.yaml: exactly one document, no anchor,
// alias or merge key, then KnownFields(true) on the bytes.
func decodeSource(data []byte, out any) error {
	if _, err := sourceDocument(data); err != nil {
		return err
	}
	return decodeStrictBytes(data, out)
}

// sourceDocument is the node checks of decodeSource: the one document of data, with no
// anchor, alias or merge key. DecodeStory looks at the nodes of the requirements block and
// of the two lists of the lanes (storyShape) between it and the strict decode.
func sourceDocument(data []byte) (*yaml.Node, error) {
	nodes := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := nodes.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file holds no document")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := nodes.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file holds more than one document")
	}
	if n := findAnchorOrAlias(&doc); n != nil {
		return nil, fmt.Errorf("line %d: an anchor, an alias or a merge key is not allowed", n.Line)
	}
	return &doc, nil
}

// findAnchorOrAlias is the first node, in document order, that carries an anchor, is an
// alias, or is a merge key. It is a copy of internal/edition's findAnchorOrAlias (which is
// unexported); a shared helper is a follow-up.
func findAnchorOrAlias(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || (n.Kind == yaml.ScalarNode && n.ShortTag() == "!!merge") {
		return n
	}
	for _, c := range n.Content {
		if f := findAnchorOrAlias(c); f != nil {
			return f
		}
	}
	return nil
}

// idIsDir is an error when id is not the name of the directory that holds path (ADR-0055 D2).
func idIsDir(id, path string) error {
	if dir := filepath.Base(filepath.Dir(path)); id != dir {
		return fmt.Errorf("id %q is not the name of its directory %q (ADR-0055 D2)", id, dir)
	}
	return nil
}

// validate holds a story to ADR-0057 D3 and D4 on its own: everything that needs neither
// the challenge pool nor the other stories. Compose does the rest.
func (d StoryDef) validate() error {
	if err := checkName("id", d.ID); err != nil {
		return err
	}
	switch {
	case blank(d.Title):
		return errors.New("title is empty")
	case blank(d.Summary):
		return errors.New("summary is empty")
	case len(d.Outcomes) < MinOutcomes || len(d.Outcomes) > MaxOutcomes:
		return fmt.Errorf("outcomes: want %d to %d, got %d", MinOutcomes, MaxOutcomes, len(d.Outcomes))
	case len(d.Acts) == 0:
		return errors.New("acts is empty (a story has one act or more)")
	}
	for i, o := range d.Outcomes {
		if blank(o) {
			return fmt.Errorf("outcomes[%d] is empty", i)
		}
	}
	if err := d.Timebox.validate(); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(d.Formats)) {
		if err := d.Formats[name].validate(name); err != nil {
			return err
		}
	}
	if err := d.validateActs(); err != nil {
		return err
	}
	if e := d.Epilogue; e != nil && (blank(e.Title) || blank(e.Text)) {
		return errors.New("epilogue: title and text must both be written (leave out epilogue for none)")
	}
	if err := checkChallengeIDs("shared", d.Shared); err != nil {
		return err
	}
	for _, id := range slices.Sorted(maps.Keys(d.Weights)) {
		if !challengeid.Valid(id) {
			return fmt.Errorf("weights: %q is not a challenge id (%s)", id, challengeid.Pattern)
		}
		// ADR-0057 D3 / T7: a weight is a positive integer, 1 when none is written. v1 has no
		// path that carries a weight to the scoring (story.gen.yaml has no weights key), so a
		// weight other than 1 would be read and then ignored: it is refused until one does.
		if w := d.Weights[id]; w != 1 {
			return fmt.Errorf("weights: %q is %d: v1 scores every challenge alike, so a weight other than 1 is refused (ADR-0057 D3, addendum 3)", id, w)
		}
	}
	if u := d.Unranked; u != nil {
		if u.Open != OpenAfterStory {
			return fmt.Errorf("unranked.open %q is not %q, the one value of v1 (ADR-0057 D4)", u.Open, OpenAfterStory)
		}
		if len(u.Challenges) == 0 {
			return errors.New("unranked.challenges is empty (leave out unranked to keep the lane closed)")
		}
		if err := checkChallengeIDs("unranked.challenges", u.Challenges); err != nil {
			return err
		}
	}
	return nil
}

// validateActs holds the acts to D3 and addendum 1: each act valid, no act id twice, the
// prologue only as the first act, no extra act before the first main act, and no act taken
// from the story itself.
func (d StoryDef) validateActs() error {
	ids := make([]string, 0, len(d.Acts))
	seenMain := false
	for i, a := range d.Acts {
		if err := a.validate(); err != nil {
			return fmt.Errorf("acts[%d] %q: %w", i, a.ID, err)
		}
		switch a.Kind {
		case ActPrologue:
			if i != 0 {
				return fmt.Errorf("acts[%d] %q: a prologue is the first act, and a story has one at most (ADR-0057 addendum 1)", i, a.ID)
			}
		case ActMain:
			seenMain = true
		case ActExtra:
			if !seenMain {
				return fmt.Errorf("acts[%d] %q: an extra act comes after a main act", i, a.ID)
			}
		}
		if story, _, _ := strings.Cut(a.From, "/"); a.From != "" && story == d.ID {
			return fmt.Errorf("acts[%d] %q: from %q names the story itself: list the challenges, or take them from another story", i, a.ID, a.From)
		}
		ids = append(ids, a.ID)
	}
	return noRepeat("act id", ids)
}

// validate holds one act to D3: a name, a title, a kind, and exactly one of challenges
// (one or more challenge ids, none twice) and from (<story>/<act>).
func (a Act) validate() error {
	if err := checkName("id", a.ID); err != nil {
		return err
	}
	switch {
	case blank(a.Title):
		return errors.New("title is empty")
	case a.Kind != ActPrologue && a.Kind != ActMain && a.Kind != ActExtra:
		return fmt.Errorf("kind %q is not one of %s, %s and %s", a.Kind, ActPrologue, ActMain, ActExtra)
	case a.Intro != "" && blank(a.Intro):
		return errors.New("intro is blank (leave it out for none)")
	case a.Bridge != "" && blank(a.Bridge):
		return errors.New("bridge is blank (leave it out for none)")
	case a.Narrative != nil && a.From == "":
		return errors.New("narrative is written on an act with no from: only an act taken from another story inherits its overlay (ADR-0057 addendum 13 (3))")
	case a.Narrative != nil && *a.Narrative != NarrativeInherit:
		return fmt.Errorf("narrative %q is not %q, its one value (ADR-0057 addendum 13 (3))", *a.Narrative, NarrativeInherit)
	case a.From != "" && a.Challenges != nil:
		return errors.New("the act writes both challenges and from: it lists its challenges, or takes those of another story's act")
	case a.From == "" && a.Challenges == nil:
		return errors.New("the act writes neither challenges nor from")
	case a.From != "":
		_, _, err := ParseActRef(a.From)
		return err
	case len(a.Challenges) == 0:
		return errors.New("challenges is empty")
	}
	return checkChallengeIDs("challenge", a.Challenges)
}

// ParseActRef splits ref, the value of an act's from, into the story and the act it names:
// "<story>/<act>", both in the story name grammar.
func ParseActRef(ref string) (story, act string, err error) {
	story, act, ok := strings.Cut(ref, "/")
	if !ok || !ValidStoryName(story) || !ValidStoryName(act) {
		return "", "", fmt.Errorf("from %q is not <story>/<act> (two names of story-name-cases.tsv, one /)", ref)
	}
	return story, act, nil
}

func (t Timebox) validate() error {
	if t.Minutes < 1 || t.IntroMinutes < 0 || t.ClosingMinutes < 0 || t.IntroMinutes+t.ClosingMinutes >= t.Minutes {
		return fmt.Errorf("timebox: minutes must be at least 1, introMinutes and closingMinutes at least 0 and together "+
			"less than minutes, got %d, %d, %d", t.Minutes, t.IntroMinutes, t.ClosingMinutes)
	}
	return nil
}

func (f Format) validate(name string) error {
	if !ValidStoryName(name) {
		return fmt.Errorf("format name %q is not valid (1 to %d of a-z, 0-9 and -, the first and the last a letter or digit)",
			name, MaxStoryNameLen)
	}
	if f.HandsOnMinutes < 1 || f.DebriefMinutes < 0 {
		return fmt.Errorf("formats %q: handsOnMinutes must be at least 1 and debriefMinutes at least 0, got %d and %d",
			name, f.HandsOnMinutes, f.DebriefMinutes)
	}
	if p := f.Playbook; p == "" || p == "." || p == ".." || strings.ContainsAny(p, `/\`) {
		return fmt.Errorf("formats %q: playbook %q is not a file name of the story directory", name, p)
	}
	return nil
}

// CheckPlaybooks is an error naming the first format whose playbook is not a regular file
// of dir, the story's directory. The generator calls it (the scoreboard does not read the
// playbooks).
func (d StoryDef) CheckPlaybooks(dir string) error {
	for _, name := range slices.Sorted(maps.Keys(d.Formats)) {
		p := filepath.Join(dir, d.Formats[name].Playbook)
		ok, err := regularFile(p)
		if err == nil && !ok {
			err = fmt.Errorf("%q does not exist", p)
		}
		if err != nil {
			return fmt.Errorf("formats %q: playbook: %w", name, err)
		}
	}
	return nil
}

// checkChallengeIDs is an error when an entry of list is not a challenge id, or is there
// twice.
func checkChallengeIDs(what string, list []string) error {
	for _, id := range list {
		if !challengeid.Valid(id) {
			return fmt.Errorf("%s %q is not a challenge id (%s)", what, id, challengeid.Pattern)
		}
	}
	return noRepeat(what, list)
}

// blank reports whether s holds nothing but white space.
func blank(s string) bool { return strings.TrimSpace(s) == "" }

// checkName is an error naming what and s when s is not a story name.
func checkName(what, s string) error {
	if !ValidStoryName(s) {
		return fmt.Errorf("%s %q is not a story name (1 to %d of a-z, 0-9 and -, the first and the last a letter or digit: story-name-cases.tsv)",
			what, s, MaxStoryNameLen)
	}
	return nil
}

// noRepeat is an error naming the first element of list that is there twice.
func noRepeat(what string, list []string) error {
	seen := make(map[string]bool, len(list))
	for _, s := range list {
		if seen[s] {
			return fmt.Errorf("%s %q is listed more than once", what, s)
		}
		seen[s] = true
	}
	return nil
}
