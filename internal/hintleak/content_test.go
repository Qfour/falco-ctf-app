package hintleak_test

// content_test.go assembles hintleak.Input for each scope from the REAL
// challenges/ and stories/ trees (ADR-0026 D5-1 / D5-5). Free-display items
// come from the production call sequence (catalog.LoadScored -> LoadHintInputs:
// the journeys, the narrative overrides and the rule excerpts; the one reader
// cmd/scoreboard/main.go shows and the event validator's B5 checks, ADR-0056
// A4e-2c), so what is counted as "free" is what a participant is actually
// shown, not what happens to be in a file. The Hints and Free items
// themselves are built by scope.Assemble (internal/hintleak/scope, ADR-0056 B5:
// the one definition, also used by the event validator); this file only loads the
// trees and calls it (V56). It is shared by the V5
// test (fixtures_test.go) and the V6 mutation tests (hintleak_test.go), which
// mutate a COPY of the tracked files in a temp dir and run the same loader.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
	"github.com/Qfour/falco-ctf-app/internal/hintleak/scope"
)

// scopeData is one evaluation scope ("full" or "story/<name>").
type scopeData struct {
	name     string
	ids      []string // challenges in scope (a story's ranked lane)
	unranked []string // a story's unranked lane (ADR-0057 D4): its hints and steps are targets
	in       hintleak.Input
	// wantPrompts: questions declared by the scope's investigate challenges. The
	// prompt items actually in Free are counted from in.Free (scope.CountPromptItems),
	// never from a value the assembler kept (ADR-0056 V24 / V35).
	wantPrompts int
	// cardLeaks: the cards held to the hints of the scope (scope.CardHintLeaks, fix A-M1):
	// a card value carrying a hint's n-gram that the hint's challenge does not show for
	// free without the cards.
	cardLeaks []hintleak.Violation
	// rowLeaks: every ranked challenge's journey row (title, tagline and the bridge after the
	// overlay) held to the hints of every challenge of the seat, each minus what the hint's
	// challenge shows for free (scope.JourneyRowHintLeaks, ADR-0057 addendum 15 (2) and 16 (3)
	// V20); rowTexts is how many texts were held.
	rowLeaks []hintleak.Violation
	rowTexts int
	// rowNames: the ranked rows whose name is held to the hints by a check (heldRowNames). The
	// name is what the journey's row and detail return as title: the journey's title, or the
	// card's when the journey has none (ADR-0057 addendum 19 (5), PR-E1).
	rowNames int
	// storyLeaks: the story's text that GET /api/story returns whatever the progress (title,
	// summary, the acts' title, intro and bridge, the epilogue) held to the same hints
	// (scope.StoryTextHintLeaks, ADR-0057 addendum 16 V21); storyTexts is how many were held.
	storyLeaks []hintleak.Violation
	storyTexts int
	// narrated: the ids the story's narrative (its own entries and the inherited ones) names:
	// their bridge is the overlay's, not the journey's. No entry replaces a briefing (ADR-0057
	// addendum 13 (2)).
	narrated map[string]bool
}

func (s scopeData) has(id string) bool {
	for _, x := range s.ids {
		if x == id {
			return true
		}
	}
	return false
}

// repoData is every scope of one tree.
type repoData struct {
	root         string
	scopes       []scopeData
	fixtureCount int // fixture files scanned (the same set in every scope)
}

func (r repoData) scope(t *testing.T, name string) scopeData {
	t.Helper()
	for _, s := range r.scopes {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("scope %q not found", name)
	return scopeData{}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolving repo root: %v", err)
	}
	// Not a Skip: a scan that silently covers nothing is exactly the failure
	// mode V5 exists to prevent (ADR-0026 V5: "走査 0 件は fail").
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root not found at %s: %v", root, err)
	}
	return root
}

// trackedFiles lists the files under dir (relative to root, slash-separated).
// In a git checkout it is `git ls-files` — the same reference as the image
// check (V1) — so an untracked/ignored file (.DS_Store) is not scanned. Where
// there is no .git (the Dockerfile.test copy), it walks the files on disk.
func trackedFiles(t *testing.T, root, dir string) []string {
	t.Helper()
	var out []string
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		cmd := exec.Command("git", "-C", root, "-c", "core.quotepath=off", "ls-files", "-z", "--", dir)
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("git ls-files %s: %v", dir, err)
		}
		for _, p := range bytes.Split(b, []byte{0}) {
			if len(p) > 0 {
				out = append(out, string(p))
			}
		}
	} else {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				rel, _ := filepath.Rel(root, p)
				out = append(out, filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	sort.Strings(out)
	return out
}

var fixturePathRE = regexp.MustCompile(`^challenges/[^/]+/fixtures/.+`)

func readFixtures(t *testing.T, root string) []hintleak.Item {
	t.Helper()
	var items []hintleak.Item
	for _, rel := range trackedFiles(t, root, "challenges") {
		if !fixturePathRE.MatchString(rel) {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(rel))
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("fixture %s is not a regular file (symlink/special/missing): %v", rel, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		items = append(items, hintleak.Item{Source: strings.TrimPrefix(rel, "challenges/"), Text: string(b)})
	}
	return items
}

// loadScope runs the production sequence for one scope (storyFile "" = the
// full catalog) and assembles the D5-1 inputs.
//
// The scope of a story (ADR-0057 D4 security boundaries 2 and 3, S5c): the hints
// checked and the journeys shown for free are the RANKED lane's (scored.Order); the
// unranked lane's hints and steps are targets next to the fixtures (an unranked text
// must not carry a ranked hint); the cards of the tree (every challenge's, shown on the
// ATT&CK table) are free by their field values. cards is loadRepo's (one read of the
// tree).
func loadScope(t *testing.T, chalDir, name, storyFile string, fixtures []hintleak.Item, cards catalog.Cards) scopeData {
	t.Helper()
	scored, err := catalog.LoadScored(chalDir, storyFile, "")
	if err != nil {
		t.Fatalf("scope %s: catalog.LoadScored: %v", name, err)
	}
	// What the seat holds: the ranked lane and then the unranked one.
	seat := scored.SeatView()
	if len(seat.Order) < len(scored.Order) || !slices.Equal(seat.Order[:len(scored.Order)], scored.Order) {
		t.Fatalf("scope %s: the seat %v does not begin with the ranked order %v", name, seat.Order, scored.Order)
	}
	unranked := seat.Order[len(scored.Order):]
	cat := seat.Catalog
	for _, id := range cat.IDs() {
		if cat[id].Dir() != id {
			t.Fatalf("challenge %q lives in directory %q: challengeId must equal the directory name (journeys are keyed by directory, so it would silently drop out of this check)", id, cat[id].Dir())
		}
	}
	// The journeys with the story's narrative overrides (a bridge only: ADR-0057 addendum 13 (2))
	// and the rule excerpts, read by the reader the scoreboard's start-up and the event validator
	// use (ADR-0056 A4e-2c, V89).
	shown, err := catalog.LoadHintInputs(chalDir, storyFile, cat)
	if err != nil {
		t.Fatalf("scope %s: catalog.LoadHintInputs: %v", name, err)
	}
	narrated := map[string]bool{}
	for _, id := range shown.BridgeOverridden {
		narrated[id] = true
	}

	ids := scored.Order
	in, wantPrompts := scope.Assemble(ids, unranked, cat, shown.Journeys, shown.Excerpts, cards, fixtures)
	cardLeaks, err := scope.CardHintLeaks(ids, unranked, shown.Journeys, shown.Excerpts, cards)
	if err != nil {
		t.Fatalf("scope %s: scope.CardHintLeaks: %v", name, err)
	}
	rowLeaks, rowTexts, err := scope.JourneyRowHintLeaks(ids, unranked, shown.Journeys, shown.Excerpts)
	if err != nil {
		t.Fatalf("scope %s: scope.JourneyRowHintLeaks: %v", name, err)
	}
	// The story.yaml LoadScored read (nil for "full"): the text GET /api/story returns.
	storyLeaks, storyTexts, err := scope.StoryTextHintLeaks(ids, unranked, scored.StoryDef, shown.Journeys, shown.Excerpts)
	if err != nil {
		t.Fatalf("scope %s: scope.StoryTextHintLeaks: %v", name, err)
	}
	return scopeData{name: name, ids: ids, unranked: unranked, narrated: narrated, in: in, wantPrompts: wantPrompts,
		cardLeaks: cardLeaks, rowLeaks: rowLeaks, rowTexts: rowTexts, rowNames: heldRowNames(ids, shown.Journeys, cards, in.Free),
		storyLeaks: storyLeaks, storyTexts: storyTexts}
}

// heldRowNames counts the rows of ids (a story's ranked lane) whose name is a text that a
// check holds to the hints of the scope. A journey's title, when written, is the name and must
// be a target of V20 (scope.JourneyRowItems, the targets of scope.JourneyRowHintLeaks). A
// journey with no title shows the card's title (ADR-0057 addendum 19 (5), PR-E1), which must
// be a card item: scope.Assemble puts the card items in free, and scope.CardHintLeaks holds
// the same items (cardItems, one definition) to the hints in every scope. A row whose name is
// empty, or reaches neither check, is not counted.
func heldRowNames(ids []string, journeys catalog.Journeys, cards catalog.Cards, free []hintleak.Item) int {
	rowTargets := map[hintleak.Item]bool{}
	for _, it := range scope.JourneyRowItems(ids, journeys) {
		rowTargets[it] = true
	}
	cardTexts := map[hintleak.Item]bool{}
	for _, it := range free {
		cardTexts[it] = true
	}
	n := 0
	for _, id := range ids {
		if title := journeys[id].Title; title != "" {
			if rowTargets[hintleak.Item{Source: id + " title", Text: title}] {
				n++
			}
			continue
		}
		if title := cards[id].Title; title != "" && cardTexts[hintleak.Item{Source: id + " card.yaml title", Text: title}] {
			n++
		}
	}
	return n
}

// loadCards reads the cards of every challenge of the tree (catalog.LoadCards, the one
// reader, over the full catalog and the pinned ATT&CK table).
func loadCards(t *testing.T, chalDir string) catalog.Cards {
	t.Helper()
	full, err := catalog.Load(chalDir)
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatalf("attack.Enterprise: %v", err)
	}
	cards, err := catalog.LoadCards(chalDir, full, tbl)
	if err != nil {
		t.Fatalf("catalog.LoadCards: %v", err)
	}
	if len(cards) == 0 {
		t.Fatal("no card was read: the cards would add nothing to Free, and that must not read as \"no card text\"")
	}
	return cards
}

// promptCountProblem is ADR-0056 V24's count check on one scope: a call of
// scope.PromptCountProblem (the definition lives in internal/hintleak/scope).
func promptCountProblem(s scopeData) error {
	return scope.PromptCountProblem(s.name, s.in.Free, s.wantPrompts)
}

// loadRepo builds every scope (full + each stories/*/story.gen.yaml, D5-5) of
// the tree at root.
func loadRepo(t *testing.T, root string) repoData {
	t.Helper()
	chalDir := filepath.Join(root, "challenges")
	fixtures := readFixtures(t, root)
	cards := loadCards(t, chalDir)
	r := repoData{root: root, fixtureCount: len(fixtures)}
	r.scopes = append(r.scopes, loadScope(t, chalDir, "full", "", fixtures, cards))
	manifests, err := filepath.Glob(filepath.Join(root, "stories", "*", "story.gen.yaml"))
	if err != nil {
		t.Fatalf("glob stories: %v", err)
	}
	sort.Strings(manifests)
	for _, m := range manifests {
		r.scopes = append(r.scopes, loadScope(t, chalDir, "story/"+filepath.Base(filepath.Dir(m)), m, fixtures, cards))
	}
	return r
}

// check runs hintleak.Check on one scope.
func check(t *testing.T, r repoData, name string) []hintleak.Violation {
	t.Helper()
	vs, err := hintleak.Check(r.scope(t, name).in)
	if err != nil {
		t.Fatalf("scope %s: hintleak.Check: %v", name, err)
	}
	return vs
}

// --- mutation helpers: edit a COPY of the tracked files, then run the real loader ---

// copyRepo copies the tracked challenges/ and stories/ files into a temp dir.
func copyRepo(t *testing.T) string {
	t.Helper()
	src := repoRoot(t)
	dst := t.TempDir()
	for _, dir := range []string{"challenges", "stories"} {
		for _, rel := range trackedFiles(t, src, dir) {
			b, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			writeFile(t, filepath.Join(dst, filepath.FromSlash(rel)), b)
		}
	}
	return dst
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendFile(t *testing.T, path, text string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, append(b, []byte(text)...))
}

// editJourney rewrites <root>/challenges/<id>/journey.yaml after fn edits it.
func editJourney(t *testing.T, root, id string, fn func(*catalog.Journey)) {
	t.Helper()
	p := filepath.Join(root, "challenges", id, "journey.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var j catalog.Journey
	if err := yaml.Unmarshal(b, &j); err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	fn(&j)
	var node yaml.Node
	if err := node.Encode(&j); err != nil {
		t.Fatal(err)
	}
	// A journey with no title leaves the key out (ADR-0057 addendum 19 (5)): the encoder
	// writes `title: ""`, which LoadJourneys refuses, so the pair is taken out of the mapping.
	if j.Title == "" && node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "title" {
				node.Content = append(node.Content[:i], node.Content[i+2:]...)
				break
			}
		}
	}
	out, err := yaml.Marshal(&node)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, out)
}

// setNarrativeEntry writes the entry of id into <root>/stories/<story>/narrative.yaml, creating
// the file when the story has none and replacing an entry the file has for id: the bridge, after
// the key and value pairs of extra written as they are (a key the schema refuses, for a case
// that expects the read to fail; ADR-0057 addendum 13 (2)). A replica case writes its own
// synthetic entry, so it does not depend on what the real overlays hold.
func setNarrativeEntry(t *testing.T, root, story, id, bridge string, extra ...string) {
	t.Helper()
	p := filepath.Join(root, "stories", story, catalog.NarrativeFile)
	b, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 { // no file, or no document in it
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	str := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
	if len(extra)%2 != 0 {
		t.Fatalf("setNarrativeEntry: extra is key and value pairs, got %d strings", len(extra))
	}
	entry := &yaml.Node{Kind: yaml.MappingNode}
	for _, s := range extra {
		entry.Content = append(entry.Content, str(s))
	}
	entry.Content = append(entry.Content, str("bridge"), str(bridge))
	set := func(m *yaml.Node, key string, v *yaml.Node) *yaml.Node {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				m.Content[i+1] = v
				return v
			}
		}
		m.Content = append(m.Content, str(key), v)
		return v
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode {
		t.Fatalf("%s: the document is not a mapping", p)
	}
	overrides := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "overrides" && top.Content[i+1].Kind == yaml.MappingNode {
			overrides = top.Content[i+1]
		}
	}
	set(set(top, "overrides", overrides), id, entry)
	out, err := yaml.Marshal(&doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, out)
}

func addHint(j *catalog.Journey, text string) {
	j.Hints = append(j.Hints, catalog.JourneyHint{Kind: "solution", Text: text})
}

func addFixture(t *testing.T, root, relUnderChallenges, text string) {
	t.Helper()
	writeFile(t, filepath.Join(root, "challenges", filepath.FromSlash(relUnderChallenges)), []byte(text))
}

// describe renders violations for a failure message: one line per target.
func describe(vs []hintleak.Violation) string {
	byTarget := map[string][]string{}
	for _, v := range vs {
		byTarget[v.Target] = append(byTarget[v.Target], fmt.Sprintf("%q (hint: %s)", v.Gram, strings.Join(v.HintSources, ", ")))
	}
	var lines []string
	for f, gs := range byTarget {
		lines = append(lines, fmt.Sprintf("  %s: %d distinct n-gram(s), first %s", f, len(gs), gs[0]))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}
