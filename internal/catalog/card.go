package catalog

// ADR-0057 D2: the card of a challenge, challenges/<id>/card.yaml. A
// card is the one place of a challenge's public name, summary, declared time, level (★) and
// main ATT&CK technique. The type is not on the card: it is the challenge's `type:`
// (falco-rule.yaml), read through Challenge.Type, so there is no copy to drift.
//
//	title:     string — public; plain, on the line of its key
//	summary:   string — public; one paragraph; neither a hint nor an answer
//	minutes:   int >= 1 — declared, not measured; the left side of a Story's C2 (ADR-0057 追補)
//	level:     1..5 (★)
//	requires:  {challenges: [<challenge id>...], seatState: []} — both keys written, [] if none
//	prologue:  true — only on a prologue card (ADR-0057 T4); a prologue card has no attack
//	attack:    {primary: {tactic: <v19 tactic name>, techniqueId: <Txxxx[.yyy]>}, also: [...]}
//	           — every other card; also is optional and never places the card in a column
//
// The decode is strict (unknown key, repeated key, anchor / alias / merge key, a second
// document: all refused), and title / prologue / attack.primary are held to the line shape
// scripts/gen-attack-layer.py reads (cardShape), so the two readers cannot read one file two
// ways. LoadCards refuses a challenge without a card (fail-closed) and a card without a
// challenge.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/attack"
)

// CardFile is the name of a card in its challenge directory.
const CardFile = "card.yaml"

const (
	maxTitleRunes   = 80
	maxSummaryRunes = 300
	minLevel        = 1
	maxLevel        = 5
)

// seatStates is the closed set of values of requires.seatState. None is defined yet: a value
// is a decision (what the seat must hold, and who checks it) taken with the change that adds
// it here, so every value is refused until then.
var seatStates = map[string]bool{}

// TechniqueRef names one technique of the ATT&CK table under one of its tactics.
type TechniqueRef struct {
	Tactic      string `yaml:"tactic"`      // the v19 tactic name, e.g. "Execution"
	TechniqueID string `yaml:"techniqueId"` // e.g. "T1059.004"
}

// CardAttack is a card's ATT&CK block.
type CardAttack struct {
	// Primary places the card in the column of its tactic (the only thing that does).
	Primary *TechniqueRef `yaml:"primary"`
	// Also is shown on the card as related techniques only.
	Also []TechniqueRef `yaml:"also"`
}

// CardRequires is what a challenge expects before it (ADR-0057 D3 C3 checks the order).
type CardRequires struct {
	Challenges []string `yaml:"challenges"`
	SeatState  []string `yaml:"seatState"`
}

// Card is a decoded, validated challenges/<id>/card.yaml.
type Card struct {
	Title    string        `yaml:"title"`
	Summary  string        `yaml:"summary"`
	Minutes  int           `yaml:"minutes"`
	Level    int           `yaml:"level"`
	Requires *CardRequires `yaml:"requires"`
	Prologue *bool         `yaml:"prologue"`
	Attack   *CardAttack   `yaml:"attack"`
}

// IsPrologue is whether the card is a prologue card: not on the ATT&CK table (ADR-0057 T4).
func (c Card) IsPrologue() bool { return c.Prologue != nil && *c.Prologue }

// Cards is the card of every challenge of a catalog, by challenge id.
type Cards map[string]Card

// For is the card of ch.
func (cs Cards) For(ch Challenge) (Card, bool) {
	c, ok := cs[ch.ID]
	return c, ok
}

// LoadCards reads <dir>/<id>/card.yaml for every challenge of cat and checks each against tbl
// and cat. cat is the full catalog of dir (Load(dir), not a Restrict of it): a card's
// requires may name a challenge outside a Story, and the table shows the cards outside a
// Story too (ADR-0057 D7). It is an error when a challenge has no card, when a directory of
// dir has a card but no challenge, when cat is not the full catalog of dir, and when a card
// is refused for any reason below.
func LoadCards(dir string, cat Catalog, tbl *attack.Table) (Cards, error) {
	if tbl == nil {
		return nil, errors.New("cards: no ATT&CK table")
	}
	if err := checkCardTree(dir, cat); err != nil {
		return nil, err
	}
	out := make(Cards, len(cat))
	for _, id := range cat.IDs() {
		path := filepath.Join(dir, id, CardFile)
		data, err := readCardFile(path)
		if err != nil {
			return nil, fmt.Errorf("challenge %q: %w", id, err)
		}
		c, err := parseCard(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if err := checkCardAttack(c, tbl); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if err := checkCardRequires(id, c, cat); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[id] = c
	}
	if err := checkRequiresAcyclic(out); err != nil {
		return nil, err
	}
	return out, nil
}

// readCardFile is the bytes of a card: a regular file, not a symlink. A missing card is the
// fail-closed refusal of ADR-0057 D2 (every challenge has one).
func readCardFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no %s (every challenge has a card: ADR-0057 D2)", CardFile)
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (a symlink or a directory is refused)", path)
	}
	return os.ReadFile(path)
}

// checkCardTree is an error when a directory of dir has a card.yaml and no falco-rule.yaml
// (a card nothing loads would look live on a screen built from cards), or has a
// falco-rule.yaml and is not in cat (cat is not the full catalog of dir).
func checkCardTree(dir string, cat Catalog) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read challenges dir %q: %w", dir, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		_, cardErr := os.Lstat(filepath.Join(dir, e.Name(), CardFile))
		_, ruleErr := os.Lstat(filepath.Join(dir, e.Name(), "falco-rule.yaml"))
		switch {
		case cardErr == nil && ruleErr != nil:
			return fmt.Errorf("%s has a %s but no falco-rule.yaml: a card without a challenge", filepath.Join(dir, e.Name()), CardFile)
		case ruleErr == nil:
			if _, ok := cat[e.Name()]; !ok {
				return fmt.Errorf("cards: challenge %q of %s is not in the catalog given (LoadCards takes the full catalog, Load(dir))", e.Name(), dir)
			}
		}
	}
	return nil
}

// parseCard decodes one card strictly and checks every field that needs neither the ATT&CK
// table nor the catalog.
func parseCard(data []byte) (Card, error) {
	if bytes.ContainsRune(data, '\r') {
		return Card{}, errors.New("a CR (the file is read by lines, LF only)")
	}
	doc, err := cardDocument(data)
	if err != nil {
		return Card{}, err
	}
	if err := cardShape(data, doc); err != nil {
		return Card{}, err
	}
	var c Card
	if err := decodeStrictBytes(data, &c); err != nil {
		return Card{}, err
	}
	if err := checkText("title", c.Title, maxTitleRunes); err != nil {
		return Card{}, err
	}
	if err := checkText("summary", c.Summary, maxSummaryRunes); err != nil {
		return Card{}, err
	}
	if c.Minutes < 1 {
		return Card{}, fmt.Errorf("minutes must be an integer of at least 1, got %d", c.Minutes)
	}
	if c.Level < minLevel || c.Level > maxLevel {
		return Card{}, fmt.Errorf("level must be %d..%d, got %d", minLevel, maxLevel, c.Level)
	}
	if c.Requires == nil || c.Requires.Challenges == nil || c.Requires.SeatState == nil {
		return Card{}, errors.New("requires must be written with both keys (requires: {challenges: [], seatState: []} when there is none)")
	}
	if c.Prologue != nil && !*c.Prologue {
		return Card{}, errors.New("prologue: false is refused: a card that is not a prologue card leaves the key out (one way to write it)")
	}
	switch {
	case c.IsPrologue() && c.Attack != nil:
		return Card{}, errors.New("a prologue card has no attack block (it is not on the ATT&CK table: ADR-0057 D2 / T4)")
	case !c.IsPrologue() && c.Attack == nil:
		return Card{}, errors.New("attack is required (every card but a prologue card has exactly one attack.primary: ADR-0057 D2)")
	case c.Attack != nil && c.Attack.Primary == nil:
		return Card{}, errors.New("attack.primary is required")
	}
	return c, nil
}

// checkText is an error when s is empty, has a space at either end, has a control character
// (a newline included) or is longer than limit runes.
func checkText(field, s string, limit int) error {
	switch {
	case s == "":
		return fmt.Errorf("%s must not be empty", field)
	case !utf8.ValidString(s):
		return fmt.Errorf("%s is not valid UTF-8", field)
	case strings.TrimSpace(s) != s:
		return fmt.Errorf("%s has a space at an end", field)
	case strings.IndexFunc(s, unicode.IsControl) >= 0:
		return fmt.Errorf("%s has a control character (one line, one paragraph)", field)
	case utf8.RuneCountInString(s) > limit:
		return fmt.Errorf("%s is %d runes, at most %d", field, utf8.RuneCountInString(s), limit)
	}
	return nil
}

// cardDocument is the one document of data, with no anchor, alias or merge key, whose root
// is a mapping. (The same checks as the story sources'; a shared helper is a follow-up.)
func cardDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file holds no document")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file holds more than one document")
	}
	if n := cardAnchorOrAlias(&doc); n != nil {
		return nil, fmt.Errorf("line %d: an anchor, an alias or a merge key is not allowed", n.Line)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the document is not a mapping")
	}
	return &doc, nil
}

func cardAnchorOrAlias(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || (n.Kind == yaml.ScalarNode && n.ShortTag() == "!!merge") {
		return n
	}
	for _, c := range n.Content {
		if f := cardAnchorOrAlias(c); f != nil {
			return f
		}
	}
	return nil
}

// cardShape holds the lines scripts/gen-attack-layer.py reads to the one form it reads:
//
//	title: <the value, plain, nothing after it>
//	prologue: true
//	attack:
//	  primary:
//	    tactic: <name>
//	    techniqueId: <id>
//
// Every other line is YAML's alone (the script skips it), so it may take any form the strict
// decode accepts.
func cardShape(data []byte, doc *yaml.Node) error {
	lines := strings.Split(string(data), "\n")
	raw := func(n int) string {
		if n < 1 || n > len(lines) {
			return ""
		}
		return strings.TrimRight(lines[n-1], " \t")
	}
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		switch k.Value {
		case "title":
			if v.Kind != yaml.ScalarNode || raw(k.Line) != "title: "+v.Value {
				return fmt.Errorf("line %d: write title plain on the line of its key, with nothing after it (`title: <text>`; no quotes, no comment, one line)", k.Line)
			}
		case "prologue":
			if raw(k.Line) != "prologue: true" {
				return fmt.Errorf("line %d: write the prologue mark as `prologue: true`, alone on its line", k.Line)
			}
		case "attack":
			if v.Kind != yaml.MappingNode || v.Style&yaml.FlowStyle != 0 || raw(k.Line) != "attack:" {
				return fmt.Errorf("line %d: attack is a block mapping (`attack:` alone on its line)", k.Line)
			}
			for j := 0; j+1 < len(v.Content); j += 2 {
				pk, pv := v.Content[j], v.Content[j+1]
				if pk.Value != "primary" {
					continue
				}
				if pv.Kind != yaml.MappingNode || pv.Style&yaml.FlowStyle != 0 || raw(pk.Line) != "  primary:" {
					return fmt.Errorf("line %d: attack.primary is a block mapping indented by 2 (`  primary:` alone on its line)", pk.Line)
				}
				for m := 0; m+1 < len(pv.Content); m += 2 {
					fk, fv := pv.Content[m], pv.Content[m+1]
					if fv.Kind != yaml.ScalarNode || raw(fk.Line) != "    "+fk.Value+": "+fv.Value {
						return fmt.Errorf("line %d: write attack.primary.%s plain, indented by 4, with nothing after it", fk.Line, fk.Value)
					}
				}
			}
		}
	}
	return nil
}

// checkCardAttack checks a card's techniques against the ATT&CK table (ADR-0057 V10).
func checkCardAttack(c Card, tbl *attack.Table) error {
	if c.Attack == nil {
		return nil // a prologue card (parseCard checked the pairing)
	}
	p := *c.Attack.Primary
	if err := tbl.Check(p.Tactic, p.TechniqueID); err != nil {
		return fmt.Errorf("attack.primary: %w", err)
	}
	tc, _ := tbl.TacticByName(p.Tactic)
	if key, excluded := tbl.Excluded(tc.ID); excluded {
		return fmt.Errorf("attack.primary: tactic %q is excluded by this kit (%s, internal/attack/excluded.tsv): no card is placed in its column", p.Tactic, key)
	}
	seen := map[string]bool{p.TechniqueID: true}
	for i, a := range c.Attack.Also {
		if err := tbl.Check(a.Tactic, a.TechniqueID); err != nil {
			return fmt.Errorf("attack.also[%d]: %w", i, err)
		}
		if seen[a.TechniqueID] {
			return fmt.Errorf("attack.also[%d]: technique %q is named twice on the card (primary included)", i, a.TechniqueID)
		}
		seen[a.TechniqueID] = true
	}
	return nil
}

// checkCardRequires checks requires against the catalog: every required challenge exists, is
// not the card's own, and is named once; every seat state is defined (none is, yet).
func checkCardRequires(id string, c Card, cat Catalog) error {
	seen := map[string]bool{}
	for _, r := range c.Requires.Challenges {
		switch {
		case r == id:
			return fmt.Errorf("requires.challenges: %q requires itself", r)
		case seen[r]:
			return fmt.Errorf("requires.challenges: %q twice", r)
		}
		if _, ok := cat[r]; !ok {
			return fmt.Errorf("requires.challenges: %q is not a challenge of this catalog", r)
		}
		seen[r] = true
	}
	for _, s := range c.Requires.SeatState {
		if !seatStates[s] {
			return fmt.Errorf("requires.seatState: %q is not a defined seat state (none is defined yet; adding one is a decision of its own)", s)
		}
	}
	return nil
}

// checkRequiresAcyclic is an error when requires.challenges has a cycle: no order of a Story
// could satisfy it (ADR-0057 D3 C3).
func checkRequiresAcyclic(cards Cards) error {
	const (
		unvisited = iota
		visiting
		done
	)
	state := map[string]int{}
	var visit func(id string, path []string) error
	visit = func(id string, path []string) error {
		switch state[id] {
		case visiting:
			return fmt.Errorf("requires.challenges has a cycle: %s", strings.Join(append(path, id), " -> "))
		case done:
			return nil
		}
		state[id] = visiting
		next := append(slices.Clone(path), id)
		for _, r := range cards[id].Requires.Challenges {
			if err := visit(r, next); err != nil {
				return err
			}
		}
		state[id] = done
		return nil
	}
	ids := make([]string, 0, len(cards))
	for id := range cards {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := visit(id, nil); err != nil {
			return err
		}
	}
	return nil
}

// ColumnState is the state of one column of the ATT&CK table (ADR-0057 D2 / D7).
type ColumnState string

const (
	// ColumnCovered: a card in scope has its attack.primary in this tactic.
	ColumnCovered ColumnState = "covered"
	// ColumnNone: no card in scope is in this tactic.
	ColumnNone ColumnState = "none"
	// ColumnExcluded: this kit leaves the tactic out on purpose (internal/attack/excluded.tsv).
	ColumnExcluded ColumnState = "excluded"
)

// MatrixColumn is one column: a tactic of the table, in the table's order.
type MatrixColumn struct {
	TacticID  string
	Name      string
	Order     int // 1-based position in the table
	State     ColumnState
	ReasonKey string // set only when State is ColumnExcluded; the sentence is content's
}

// MatrixCard is one card on the table.
type MatrixCard struct {
	ChallengeID   string
	Type          string // the challenge's type (falco-rule.yaml), not a field of the card
	TacticID      string
	TechniqueID   string
	TechniqueName string // the display name of the table ("<parent>: <own>")
	Title         string
	Level         int
	Minutes       int
	InScope       bool // the challenge is in scope (the Story's, when one is given)
}

// Matrix is the ATT&CK table built from the cards (ADR-0057 A2): the columns are the table's
// tactics, the cards are every card of the catalog but the prologue cards.
type Matrix struct {
	Version string
	Columns []MatrixColumn
	Cards   []MatrixCard
}

// BuildMatrix builds the table. scope is the challenge ids whose cards make a column
// covered (a Story's ids; nil = every challenge of cat). Every card of cat is on the table
// whether in scope or not (InScope tells which); a prologue card is never on it. Cards are
// ordered by column, then technique id, then challenge id.
func BuildMatrix(tbl *attack.Table, cat Catalog, cards Cards, scope []string) (Matrix, error) {
	if tbl == nil {
		return Matrix{}, errors.New("matrix: no ATT&CK table")
	}
	inScope := map[string]bool{}
	if scope == nil {
		scope = cat.IDs()
	}
	for _, id := range scope {
		if _, ok := cat[id]; !ok {
			return Matrix{}, fmt.Errorf("matrix: scope id %q is not a challenge of this catalog", id)
		}
		inScope[id] = true
	}
	tactics := tbl.Tactics()
	colOf := map[string]int{}
	cols := make([]MatrixColumn, len(tactics))
	for i, tc := range tactics {
		colOf[tc.ID] = i
		cols[i] = MatrixColumn{TacticID: tc.ID, Name: tc.Name, Order: i + 1, State: ColumnNone}
		if key, ok := tbl.Excluded(tc.ID); ok {
			cols[i].State, cols[i].ReasonKey = ColumnExcluded, key
		}
	}
	var out []MatrixCard
	for _, id := range cat.IDs() {
		c, ok := cards[id]
		if !ok {
			return Matrix{}, fmt.Errorf("matrix: challenge %q has no card", id)
		}
		if c.IsPrologue() {
			continue
		}
		p := *c.Attack.Primary
		tc, ok := tbl.TacticByName(p.Tactic)
		if !ok {
			return Matrix{}, fmt.Errorf("matrix: challenge %q: tactic %q is not in the table", id, p.Tactic)
		}
		name, ok := tbl.DisplayName(p.TechniqueID)
		if !ok {
			return Matrix{}, fmt.Errorf("matrix: challenge %q: technique %q is not in the table", id, p.TechniqueID)
		}
		col := &cols[colOf[tc.ID]]
		if col.State == ColumnExcluded {
			return Matrix{}, fmt.Errorf("matrix: challenge %q is placed in the excluded column %q", id, tc.Name)
		}
		if inScope[id] {
			col.State = ColumnCovered
		}
		out = append(out, MatrixCard{
			ChallengeID:   id,
			Type:          cat[id].Type,
			TacticID:      tc.ID,
			TechniqueID:   p.TechniqueID,
			TechniqueName: name,
			Title:         c.Title,
			Level:         c.Level,
			Minutes:       c.Minutes,
			InScope:       inScope[id],
		})
	}
	slices.SortStableFunc(out, func(a, b MatrixCard) int {
		if d := colOf[a.TacticID] - colOf[b.TacticID]; d != 0 {
			return d
		}
		if d := strings.Compare(a.TechniqueID, b.TechniqueID); d != 0 {
			return d
		}
		return strings.Compare(a.ChallengeID, b.ChallengeID)
	})
	return Matrix{Version: tbl.Version(), Columns: cols, Cards: out}, nil
}
