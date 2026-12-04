package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog/challengeid"
)

// flagOpen is the literal every flag begins with: flagRE is anchored on it.
const flagOpen = "FALCO{"

// MentionsFlag reports whether s holds anything shaped like a flag, anywhere in
// it. It is the one definition of that question for callers outside this package
// (ADR-0056 D10 T7 / B3, internal/edition) so none of them keeps a copy of
// flagRE. It is deliberately wider than flagRE: a flag is `flagOpen` plus a body
// plus a closing brace, so every string flagRE matches contains flagOpen, and an
// unterminated or out-of-grammar `flagOpen` counts as well; the comparison folds
// ASCII case only: a look-alike letter outside ASCII is not folded (the answer
// formats admit ASCII alone, so one cannot pass them). (mentionsflag_test.go holds
// it wider than flagRE.)
//
// The board's flag-shape gate (flagShapePattern in internal/scoreboard/api, the
// case-sensitive `FALCO\{[^}]*\}`) is a separate and narrower definition: whatever it
// matches this matches too, but not the other way round (an unterminated or lower-case
// `falco{` is caught here only), so the board accepts text that this refuses (ADR-0056 #608).
func MentionsFlag(s string) bool {
	return strings.Contains(strings.Map(foldASCIIUpper, s), flagOpen)
}

func foldASCIIUpper(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return r - ('a' - 'A')
	}
	return r
}

// ErrFlagOverrides wraps every rejection of a flags file, so the caller can
// tell "the flags file is unusable" apart from a catalog/story load error.
var ErrFlagOverrides = errors.New("flag overrides rejected")

// Scored is the catalog a scoreboard instance scores, plus the story it
// was scoped to.
//
// Two scopes (ADR-0057 D4, S5c). What is SCORED (Catalog, Order, the ranking) is the
// story's ranked lane, `challenges:`. What the SEAT holds (Seat, SeatCatalog) is the
// ranked lane and then the unranked one, `seat:`: the materials of an unranked
// challenge are on the seat from the deploy on, so the flags file must carry the
// flag of every evade challenge of the seat, and the readers of what a seat holds
// (internal/edition: the evidence, the answers table and the scope digest) read the
// seat through SeatView. With no story, or a story with no unranked challenge, the
// two scopes are the same challenges.
type Scored struct {
	// Catalog holds only the challenges in scope, with per-event flags
	// applied when a flags file was given. It is the ranked lane: what the
	// scoreboard scores (the unranked lane's Grader is S7a's).
	Catalog Catalog
	// StoryID is the pinned story's id, "" when none is pinned.
	StoryID string
	// Order is the mission sequence: the story's explicit order, or the
	// catalog's sorted ids when no story is pinned.
	Order []string
	// Seat is what the seat holds, in order: the story's seat (Order and then
	// the unranked lane, ADR-0057 D3), or Order when no story is pinned.
	Seat []string
	// SeatCatalog holds the challenges of Seat, with the per-event flags
	// applied when a flags file was given (the flags file was held complete
	// for it: an unranked evade challenge's flag is planted on the seat too).
	// Every challenge of Catalog is in it, with the same value. The ranked
	// lane's scoring never reads it: it is SeatView's input.
	SeatCatalog Catalog
	// FullCatalog is every challenge under ChallengesDir, before the story
	// restriction, with the repository defaults (no flags file applied): what
	// catalog.Load returned. It exists for edition.Load, which reads the practice
	// answers of every challenge of the tree (ADR-0056 D8 (iii), D10 T6, A4a-3), so
	// that the scope (Catalog) and the tree the practice answers come from are one
	// value and cannot be two different trees. NOTHING THAT SCORES may read it: the
	// scoreboard scores Catalog only (a challenge outside the story is not scored).
	// The one other reader is Table (below, in this file): the cards of the ATT&CK table
	// are the whole tree's (ADR-0057 D7), and it scores nothing.
	// Every challenge of Catalog is in FullCatalog with the same Type and Dir; only
	// ExpectedFlag differs when a flags file was given (Catalog's is the event's value,
	// FullCatalog's the repository default). edition.Load refuses a Scored where that
	// does not hold, or that has no FullCatalog or ChallengesDir (ErrInconsistentScored).
	// internal/edition/load_input_source_test.go (TestLoadTakesOneScoredInput) fixes
	// the readers by reading the sources.
	FullCatalog Catalog
	// ChallengesDir is the directory FullCatalog was read from (the challengesDir
	// LoadScored was given).
	ChallengesDir string
	// Story is the pinned story's story.gen.yaml and StoryDef the story.yaml of its
	// directory, as LoadStory read and checked them against each other (the acts, in
	// order); both nil when no story is pinned. They are for the display of the story
	// (ADR-0057 D7: GET /api/story and the journey's act and chapter): its title,
	// summary, acts, epilogue, time frame and which act shows which ranked challenge.
	// Nothing that scores reads them (it reads Catalog and Order, which LoadScored
	// derived from the same file).
	Story    *Story
	StoryDef *StoryDef
}

// Table is the ATT&CK table of s (ADR-0057 D2 / D7, S7b): the card of every challenge of
// the tree (LoadCards over FullCatalog: the table shows the cards outside the story too, and
// a card's requires may name one), and the matrix built from them (BuildMatrix), whose
// columns are covered by the cards of the seat (Seat: the ranked and the unranked
// challenges; every challenge when no story is pinned). It is display only (GET /api/story,
// the journey's cards); it reads FullCatalog for the cards and scores nothing. A Scored
// that LoadScored did not make (no FullCatalog) is refused.
func (s Scored) Table(tbl *attack.Table) (Cards, Matrix, error) {
	if s.FullCatalog == nil || s.ChallengesDir == "" {
		return nil, Matrix{}, errors.New("table: not a Scored that LoadScored made (no FullCatalog or ChallengesDir)")
	}
	cards, err := LoadCards(s.ChallengesDir, s.FullCatalog, tbl)
	if err != nil {
		return nil, Matrix{}, fmt.Errorf("table: %w", err)
	}
	m, err := BuildMatrix(tbl, s.FullCatalog, cards, s.Seat)
	if err != nil {
		return nil, Matrix{}, fmt.Errorf("table: %w", err)
	}
	return cards, m, nil
}

// LoadScored builds the catalog the scoreboard scores, in one step: load
// challengesDir, restrict to storyFile's seat (when set), apply flagsFile (when
// set) to the seat, and take the ranked lane of it as the scored catalog. It is
// the only entry point for per-event flags, so the story restriction and the flag
// override cannot be wired in the wrong order or against the wrong catalog by a
// caller.
//
// The flags file is held complete for the SEAT (ADR-0057 D4, S5c): an evade
// challenge of the unranked lane has its flag planted on the seat from the deploy
// on, so a file without it is refused here as it is by validate-flags-file.sh
// (the scope of both is the seat).
//
// A flags-file rejection is wrapped in ErrFlagOverrides; a placement rejection
// (an evade challenge after an investigate challenge in the order, A3b-5 / V39) in
// ErrEvadeAfterInvestigate; a story whose requirements are not the ones its scope
// derives (ADR-0055 D6) in ErrRequirementsDiffer.
func LoadScored(challengesDir, storyFile, flagsFile string) (Scored, error) {
	full, err := Load(challengesDir)
	if err != nil {
		return Scored{}, fmt.Errorf("catalog load %q: %w", challengesDir, err)
	}
	out := Scored{FullCatalog: full, ChallengesDir: challengesDir}
	var ids, seatIDs []string // nil = every challenge
	var sc Story
	if storyFile != "" {
		var def StoryDef
		if sc, def, err = loadStoryAndDef(storyFile); err != nil {
			return Scored{}, fmt.Errorf("story load %q: %w", storyFile, err)
		}
		ids, seatIDs = sc.Challenges, sc.Seat
		out.StoryID = sc.ID
		out.Story, out.StoryDef = &sc, &def
	}
	if out.SeatCatalog, err = full.scored(seatIDs, flagsFile); err != nil {
		return Scored{}, err
	}
	// The scored catalog is the ranked lane of the seat's (the same values, flags
	// applied): with no story it is every challenge, as the seat is.
	scoredIDs := ids
	if scoredIDs == nil {
		scoredIDs = out.SeatCatalog.IDs()
	}
	if out.Catalog, err = out.SeatCatalog.Restrict(scoredIDs); err != nil {
		return Scored{}, err
	}
	// ADR-0055 D6 (S3a): the story's requirements are the ones its seat derives (ADR-0057 D3:
	// the ranked challenges and then the unranked ones), from the seat's catalog alone (flags
	// do not enter the derivation). The platform reads them from the same file, so a stale
	// block must not start a scoreboard. The scored catalog stays the ranked lane's (ids).
	if storyFile != "" {
		seat, err := full.Restrict(sc.Seat)
		if err == nil {
			err = sc.checkRequirements(seat)
		}
		if err != nil {
			return Scored{}, fmt.Errorf("story %q: %w", storyFile, err)
		}
	}
	if ids != nil {
		out.Order = ids
		out.Seat = seatIDs
	} else {
		out.Order = out.Catalog.IDs()
		out.Seat = out.Order
	}
	// The story placement rule (ADR-0056 A3b-5 / V39), on the order the scoreboard
	// walks, with or without a story: no evade challenge after an investigate one.
	if err := checkPlacement(out.Catalog, out.Order); err != nil {
		if storyFile != "" {
			return Scored{}, fmt.Errorf("story %q: %w", storyFile, err)
		}
		return Scored{}, fmt.Errorf("challenges %q (no story: the order is the sorted ids): %w", challengesDir, err)
	}
	// The same rule on the unranked lane alone (ADR-0057 D4: lane by lane; the generator
	// holds it too). The unranked lane is walked after the ranked one is solved, never
	// with it, so the two lanes are not held as one order.
	if storyFile != "" {
		if err := checkPlacement(out.SeatCatalog, sc.Unranked); err != nil {
			return Scored{}, fmt.Errorf("story %q: the unranked lane: %w", storyFile, err)
		}
	}
	return out, nil
}

// SeatView is s seen as what its seat holds (ADR-0057 D4, S5c): Catalog is SeatCatalog
// (the ranked challenges and then the unranked ones, flags applied) and Order is Seat;
// the other fields are s's. It is for the readers of what a seat holds, which the
// unranked lane changes: internal/edition's evidence, answers table and scope digest
// (the edition of an unranked investigate challenge is rendered, checked and loaded
// with the ranked ones, and ScopeDigest is of the seat). It is NEVER the input of the
// ranked lane's Grader, journey or ranking: those read s itself.
//
// A Scored that LoadScored did not make has no SeatCatalog; its seat is then its
// Catalog (s is returned as it is), which is what such a value (a test's) means. With
// no unranked challenge, SeatView has the same ids in the same order as s.
func (s Scored) SeatView() Scored {
	if s.SeatCatalog == nil {
		return s
	}
	v := s
	v.Catalog, v.Order = s.SeatCatalog, s.Seat
	return v
}

// UnrankedLane is the unranked lane of s (ADR-0057 D4, S7a): ids is the part of Seat after
// Order (the story's unranked list, in the story's order) and cat holds the challenges of
// SeatCatalog that ids names, with the per-event flags applied. Both are empty, not nil, when
// s has no unranked challenge: no story, a story with none, or a Scored that LoadScored did
// not make (no SeatCatalog). It is the input of the unranked lane's Grader
// (scoring.NewUnranked) and of nothing that ranks: the ranked lane reads Catalog and Order.
//
// It is fail-closed: a Seat that does not begin with Order, an id of the lane that is in
// Order or is there twice, and an id that SeatCatalog does not hold are errors (LoadScored
// makes none of them).
func (s Scored) UnrankedLane() (cat Catalog, ids []string, err error) {
	if s.SeatCatalog == nil {
		return Catalog{}, []string{}, nil
	}
	if len(s.Seat) < len(s.Order) || !slices.Equal(s.Seat[:len(s.Order)], s.Order) {
		return nil, nil, errors.New("unranked lane: the seat does not begin with the ranked order (ADR-0057 D3)")
	}
	ids = append([]string{}, s.Seat[len(s.Order):]...)
	cat = make(Catalog, len(ids))
	for _, id := range ids {
		if slices.Contains(s.Order, id) {
			return nil, nil, fmt.Errorf("unranked lane: %q is a ranked challenge too (ADR-0057 D4)", id)
		}
		if _, twice := cat[id]; twice {
			return nil, nil, fmt.Errorf("unranked lane: %q is listed twice", id)
		}
		ch, ok := s.SeatCatalog[id]
		if !ok {
			return nil, nil, fmt.Errorf("unranked lane: %q is not in the seat's catalog", id)
		}
		cat[id] = ch
	}
	return cat, ids, nil
}

// scored returns a NEW catalog holding the challenges named by ids (nil =
// all of c), with the per-event flags from flagsPath applied. c itself is
// never modified and keeps the repository defaults.
//
// The public repo's falco-rule.yaml carries only FALCO{dev-...} placeholders;
// real flags are injected at deploy time from a mounted secret (rendered from
// falco-ctf-platform's events/<date>/flags.sops.yaml). The planting side
// (charts/ctf-user/validate-flags-file.sh, called by deploy-user.sh
// --flags-file) pre-checks the same file before it touches a cluster; this
// function is the authority on what is scored. The two are kept in step by
// the shared cases in testdata/flags-parity.
//
// Fail-closed — when flagsPath is set, each of these is an error and no flag
// is applied:
//   - the file is unreadable, not a single YAML document, has any top-level
//     key other than `flags:`, or `flags:` is not a block mapping with at
//     least one entry
//   - a key is not shaped like a challengeId, or appears twice
//   - an entry names a challenge that is not in c, or is not evade
//   - a value is not a scalar written literally on the same line as its key,
//     alone up to the end of that line (no escapes, tags, anchors, inline
//     comments, block/flow/multi-line forms or aliases), or does not match
//     FALCO{...} (only A-Za-z0-9_- inside the braces)
//   - a value equals the repository default of ANY challenge
//   - two entries carry the same value
//   - an evade challenge in scope has no entry (it would otherwise keep
//     being scored against the repository default)
//
// LoadScored gives the seat's ids (ADR-0057 D4), so "in scope" is the seat: the
// ranked challenges and then the unranked ones.
//
// One event file serves every story: an entry for an evade challenge
// outside ids is validated but not applied.
//
// Error messages name challenge ids and line numbers only, never a flag
// value or any other unvalidated text from the file.
//
// An empty flagsPath applies nothing (local dev / tests run against the
// placeholders).
func (c Catalog) scored(ids []string, flagsPath string) (Catalog, error) {
	out := make(Catalog, len(c))
	if ids == nil {
		for id, ch := range c {
			out[id] = ch
		}
	} else {
		r, err := c.Restrict(ids)
		if err != nil {
			return nil, err
		}
		out = r
	}
	if flagsPath == "" {
		return out, nil
	}
	reject := func(format string, args ...any) (Catalog, error) {
		return nil, fmt.Errorf("%w: flags file %q: %s", ErrFlagOverrides, flagsPath, fmt.Sprintf(format, args...))
	}

	entries, err := readFlagsFile(flagsPath)
	if err != nil {
		return reject("%s", err)
	}

	// Validate every entry against the full catalog before applying any.
	// entries are in file order, so the first reported problem is stable.
	byValue := make(map[string]string, len(entries)) // value -> id that carries it
	supplied := make(map[string]string, len(entries))
	for _, e := range entries {
		ch, ok := c[e.id]
		if !ok {
			return reject("unknown challengeId %q", e.id)
		}
		if ch.Type != "evade" {
			return reject("challenge %q is type %q, only evade challenges have flags", e.id, ch.Type)
		}
		if !flagRE.MatchString(e.value) {
			return reject("flag for %q must match FALCO{...} (only A-Za-z0-9_- inside the braces)", e.id)
		}
		for _, other := range c.IDs() {
			if c[other].Type == "evade" && c[other].ExpectedFlag == e.value {
				return reject("flag for %q is the same as a repository default (of %q); supply a per-event value", e.id, other)
			}
		}
		if first, dup := byValue[e.value]; dup {
			return reject("flag for %q is the same as the flag for %q; every challenge needs its own value", e.id, first)
		}
		byValue[e.value] = e.id
		supplied[e.id] = e.value
	}

	var missing []string
	for id, ch := range out {
		if ch.Type != "evade" {
			continue
		}
		if _, ok := supplied[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return reject("no flag supplied for evade challenge(s) in scope: %s", strings.Join(missing, ", "))
	}

	for id, value := range supplied {
		ch, inScope := out[id]
		if !inScope {
			continue
		}
		ch.ExpectedFlag = value
		out[id] = ch
	}
	return out, nil
}

// writtenLiterally reports whether the scalar v is, in the source, exactly
// its decoded value — bare, or wrapped in one pair of quotes — running from
// the node's own column to the end of the line (trailing whitespace aside).
// Anything else on that stretch (an escape that decodes to the value, a tag,
// an anchor, an inline comment) fails, so text elsewhere on the line can
// never stand in for the value.
func writtenLiterally(lines []string, v *yaml.Node) bool {
	if v.Line < 1 || v.Line > len(lines) {
		return false
	}
	line := lines[v.Line-1]
	if v.Column < 1 || v.Column > len(line) {
		return false
	}
	src := strings.TrimRight(line[v.Column-1:], " \t\r")
	return src == v.Value || src == `"`+v.Value+`"` || src == "'"+v.Value+"'"
}

type flagEntry struct {
	id    string
	value string
}

// readFlagsFile parses the `{flags: {<challengeId>: <flag>}}` file into
// entries in file order. It works on yaml.Node rather than a typed struct so
// that it can (1) reject duplicate keys and extra documents itself instead of
// relying on decoder defaults, (2) require each value to be written literally
// on the same line as its key (no escapes, block scalars, flow mappings or
// aliases — forms the planting side's line-based reader cannot see the same
// way), and (3) report
// line numbers without ever quoting file content. Returned errors are safe to
// log.
func readFlagsFile(path string) ([]flagEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// *PathError: names the path and the OS reason, no file content.
		return nil, fmt.Errorf("read: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("no flags found under top-level `flags:` key")
		}
		// yaml's own message is dropped: it is not needed to find the
		// problem and is not guaranteed to be free of file content.
		return nil, errors.New("not valid YAML")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("must be a single YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("top level must be a mapping with a `flags:` key")
	}
	root := doc.Content[0]
	var flags *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i]
		if k.Kind != yaml.ScalarNode || k.Value != "flags" {
			// The key is not echoed: it is unvalidated file content.
			return nil, fmt.Errorf("line %d: unexpected top-level key (the file may hold only `flags:`)", k.Line)
		}
		if flags != nil {
			return nil, fmt.Errorf("line %d: `flags:` appears more than once", k.Line)
		}
		flags = root.Content[i+1]
	}
	if flags == nil || flags.Kind != yaml.MappingNode || len(flags.Content) == 0 {
		return nil, errors.New("no flags found under top-level `flags:` key")
	}
	if flags.Style&yaml.FlowStyle != 0 {
		return nil, fmt.Errorf("line %d: `flags:` must be a block mapping, one entry per line", flags.Line)
	}

	lines := strings.Split(string(data), "\n")
	seen := make(map[string]bool, len(flags.Content)/2)
	entries := make([]flagEntry, 0, len(flags.Content)/2)
	for i := 0; i+1 < len(flags.Content); i += 2 {
		k, v := flags.Content[i], flags.Content[i+1]
		// A key outside the challenge-id grammar (challengeid.Valid, app#437) is never
		// echoed: a line with key and value swapped would otherwise put a flag value
		// in the log.
		if k.Kind != yaml.ScalarNode || !challengeid.Valid(k.Value) {
			return nil, fmt.Errorf("line %d: malformed entry (key is not a challengeId)", k.Line)
		}
		id := k.Value
		if seen[id] {
			return nil, fmt.Errorf("line %d: challengeId %q appears more than once", k.Line, id)
		}
		seen[id] = true
		if v.Kind != yaml.ScalarNode || v.Line != k.Line || v.Value == "" || !writtenLiterally(lines, v) {
			return nil, fmt.Errorf("line %d: flag for %q must be a plain string written literally on the same line", k.Line, id)
		}
		entries = append(entries, flagEntry{id: id, value: v.Value})
	}
	return entries, nil
}
