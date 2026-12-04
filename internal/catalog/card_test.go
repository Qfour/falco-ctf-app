package catalog_test

// ADR-0057 D2 / V10: the challenge card (card.yaml), its strict decode, its checks against
// the ATT&CK table and the catalog, and the table built from the cards (BuildMatrix).

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

func writeCard(t *testing.T, dir, name, src string) {
	t.Helper()
	cdir := filepath.Join(dir, name)
	if err := os.MkdirAll(cdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cdir, catalog.CardFile), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

func enterprise(t *testing.T) *attack.Table {
	t.Helper()
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

const (
	cardHead = "title: Web Shell\nsummary: Web サーバのプロセスからシェルを起動する。\nminutes: 8\nlevel: 3\n"
	cardReq  = "requires:\n  challenges: []\n  seatState: []\n"
	cardAtk  = "attack:\n  primary:\n    tactic: Execution\n    techniqueId: T1059.004\n  also: []\n"
	goodCard = cardHead + cardReq + cardAtk
	// a prologue card: the mark, no attack block
	prologueCard = "title: 遊び方\nsummary: ポータルでの遊び方を体験する。\nminutes: 5\nlevel: 1\n" + cardReq + "prologue: true\n"
)

// cardTree is a challenges dir of three challenges: 01-a (trigger, goodCard unless
// overridden), 02-b (evade, a Discovery card) and 00-p (trigger, a prologue card).
func cardTree(t *testing.T, card01 string) string {
	t.Helper()
	dir := t.TempDir()
	writeChallenge(t, dir, "00-p", "type: trigger\nexpectedRules: [r0]\n")
	writeChallenge(t, dir, "01-a", "type: trigger\nexpectedRules: [r1]\n")
	writeChallenge(t, dir, "02-b", "type: evade\nexpectedFlag: FALCO{dev-b}\n")
	writeCard(t, dir, "00-p", prologueCard)
	if card01 != "" {
		writeCard(t, dir, "01-a", card01)
	}
	writeCard(t, dir, "02-b", "title: Recon\nsummary: 周りを偵察する。\nminutes: 6\nlevel: 1\n"+cardReq+
		"attack:\n  primary:\n    tactic: Discovery\n    techniqueId: T1613\n")
	return dir
}

func loadCards(t *testing.T, dir string) (catalog.Catalog, catalog.Cards, error) {
	t.Helper()
	cat, err := catalog.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cards, err := catalog.LoadCards(dir, cat, enterprise(t))
	return cat, cards, err
}

func TestLoadCards_Valid(t *testing.T) {
	dir := cardTree(t, goodCard)
	cat, cards, err := loadCards(t, dir)
	if err != nil {
		t.Fatalf("LoadCards: %v", err)
	}
	if len(cards) != 3 {
		t.Fatalf("%d cards, want 3", len(cards))
	}
	c, ok := cards.For(cat["01-a"])
	if !ok {
		t.Fatal("no card for 01-a")
	}
	if c.Title != "Web Shell" || c.Minutes != 8 || c.Level != 3 || c.IsPrologue() {
		t.Errorf("card = %+v", c)
	}
	if c.Attack == nil || c.Attack.Primary == nil || *c.Attack.Primary != (catalog.TechniqueRef{Tactic: "Execution", TechniqueID: "T1059.004"}) {
		t.Errorf("attack = %+v", c.Attack)
	}
	if p := cards["00-p"]; !p.IsPrologue() || p.Attack != nil {
		t.Errorf("prologue card = %+v", p)
	}
}

// V10: each of these is refused, for the reason named. The control is TestLoadCards_Valid.
func TestLoadCards_Refuses(t *testing.T) {
	edit := func(old, new string) string {
		t.Helper()
		if !strings.Contains(goodCard, old) {
			t.Fatalf("the case edits %q, which the good card does not contain", old)
		}
		return strings.Replace(goodCard, old, new, 1)
	}
	for _, c := range []struct{ name, card, want string }{
		// the file
		{"no card (fail-closed)", "", "no card.yaml"},
		{"a CR", strings.ReplaceAll(goodCard, "\n", "\r\n"), "a CR"},
		{"a second document", goodCard + "---\ntitle: x\n", "more than one document"},
		{"an anchor and an alias", edit("minutes: 8\n", "minutes: &m 8\n") + "x: *m\n", "an anchor, an alias or a merge key"},
		{"not a mapping", "- title\n", "not a mapping"},
		// strict decode
		{"an unknown key", goodCard + "difficulty: 3\n", "field difficulty not found"},
		{"the type on the card (derived, not declared)", goodCard + "type: trigger\n", "field type not found"},
		{"an unknown key under attack", goodCard[:len(goodCard)-len("  also: []\n")] + "  tags: []\n", "field tags not found"},
		{"an unknown key under primary", edit("    techniqueId: T1059.004\n", "    techniqueId: T1059.004\n    techniqueName: x\n"), "field techniqueName not found"},
		{"a repeated key", goodCard + "minutes: 9\n", `"minutes" already defined`},
		{"minutes as a string", edit("minutes: 8", `minutes: "8"`), "cannot unmarshal"},
		// the lines gen-attack-layer.py reads
		{"a quoted title", edit("title: Web Shell", `title: "Web Shell"`), "write title plain"},
		{"a comment after the title", edit("title: Web Shell", "title: Web Shell # x"), "write title plain"},
		{"attack in flow style", edit(cardAtk, "attack: {primary: {tactic: Execution, techniqueId: T1059.004}}\n"), "attack is a block mapping"},
		{"primary in flow style", edit("  primary:\n    tactic: Execution\n    techniqueId: T1059.004\n", "  primary: {tactic: Execution, techniqueId: T1059.004}\n"), "attack.primary is a block mapping"},
		{"a quoted technique id", edit("techniqueId: T1059.004", `techniqueId: "T1059.004"`), "write attack.primary.techniqueId plain"},
		{"prologue: false", goodCard + "prologue: false\n", "prologue: true"},
		{"prologue: yes", prologueCard[:len(prologueCard)-len("prologue: true\n")] + "prologue: yes\n", "prologue: true"},
		// the fields
		{"an empty title", edit("title: Web Shell", "title: ''"), "write title plain"},
		{"no title", edit("title: Web Shell\n", ""), "title must not be empty"},
		{"no summary", edit("summary: Web サーバのプロセスからシェルを起動する。\n", ""), "summary must not be empty"},
		{"a summary of two lines", edit("summary: Web サーバのプロセスからシェルを起動する。\n", "summary: |-\n  one\n  two\n"), "summary has a control character"},
		{"a summary too long", edit("summary: Web サーバのプロセスからシェルを起動する。", "summary: "+strings.Repeat("あ", 301)), "at most 300"},
		{"minutes 0", edit("minutes: 8", "minutes: 0"), "minutes must be an integer of at least 1"},
		{"no minutes", edit("minutes: 8\n", ""), "minutes must be an integer of at least 1"},
		{"level 0", edit("level: 3", "level: 0"), "level must be 1..5"},
		{"level 6", edit("level: 3", "level: 6"), "level must be 1..5"},
		{"no requires", edit(cardReq, ""), "requires must be written with both keys"},
		{"requires without seatState", edit(cardReq, "requires:\n  challenges: []\n"), "requires must be written with both keys"},
		{"requires itself", edit("  challenges: []", "  challenges: [01-a]"), "requires itself"},
		{"requires an unknown challenge", edit("  challenges: []", "  challenges: [09-zz]"), "not a challenge of this catalog"},
		{"requires one twice", edit("  challenges: []", "  challenges: [02-b, 02-b]"), "twice"},
		{"a seat state (none is defined)", edit("  seatState: []", "  seatState: [flags-planted]"), "not a defined seat state"},
		// prologue / attack pairing
		{"neither prologue nor attack", edit(cardAtk, ""), "attack is required"},
		{"prologue and attack", goodCard + "prologue: true\n", "a prologue card has no attack block"},
		{"attack without primary", edit(cardAtk, "attack:\n  also: []\n"), "attack.primary is required"},
		// the ATT&CK table
		{"the pre-v19 tactic name", edit("tactic: Execution", "tactic: Defense Evasion"), "not a tactic of the ATT&CK table"},
		{"a technique not in the table", edit("techniqueId: T1059.004", "techniqueId: T1059.006"), "not a technique of the ATT&CK table"},
		{"a technique not in its tactic", edit("tactic: Execution", "tactic: Discovery"), "does not belong to the tactic"},
		{"also names the primary again", edit("  also: []\n", "  also:\n    - tactic: Execution\n      techniqueId: T1059.004\n"), "named twice"},
		{"also not in the table", edit("  also: []\n", "  also:\n    - tactic: Execution\n      techniqueId: T9999\n"), "attack.also[0]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := loadCards(t, cardTree(t, c.card))
			wantLoadError(t, err, c.want)
		})
	}
}

func TestLoadCards_RefusesACycleOfRequires(t *testing.T) {
	dir := cardTree(t, strings.Replace(goodCard, "  challenges: []", "  challenges: [02-b]", 1))
	writeCard(t, dir, "02-b", "title: Recon\nsummary: 周りを偵察する。\nminutes: 6\nlevel: 1\n"+
		"requires:\n  challenges: [01-a]\n  seatState: []\n"+
		"attack:\n  primary:\n    tactic: Discovery\n    techniqueId: T1613\n")
	_, _, err := loadCards(t, dir)
	wantLoadError(t, err, "has a cycle")

	// control: one direction only loads
	ok := cardTree(t, strings.Replace(goodCard, "  challenges: []", "  challenges: [02-b]", 1))
	if _, _, err := loadCards(t, ok); err != nil {
		t.Fatalf("a requires without a cycle must load: %v", err)
	}
}

func TestLoadCards_RefusesAnOrphanCardAndAPartialCatalog(t *testing.T) {
	dir := cardTree(t, goodCard)
	writeCard(t, dir, "03-orphan", goodCard)
	_, _, err := loadCards(t, dir)
	wantLoadError(t, err, "a card without a challenge")

	dir = cardTree(t, goodCard)
	cat, err := catalog.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	partial := catalog.Catalog{"01-a": cat["01-a"], "02-b": cat["02-b"]} // a Story's scope, say
	_, err = catalog.LoadCards(dir, partial, enterprise(t))
	wantLoadError(t, err, "takes the full catalog")
}

func TestLoadCards_RefusesASymlinkedCard(t *testing.T) {
	dir := cardTree(t, goodCard)
	target := filepath.Join(t.TempDir(), "card.yaml")
	if err := os.WriteFile(target, []byte(goodCard), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "01-a", catalog.CardFile)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	_, _, err := loadCards(t, dir)
	wantLoadError(t, err, "not a regular file")
}

// A card cannot sit in a column this kit excludes. The real table has no technique under an
// excluded tactic, so the case is built on a table of its own.
func TestLoadCards_RefusesAnExcludedTactic(t *testing.T) {
	tbl, err := attack.Parse(
		[]byte("version\t19\ntactic\tTA0002\tExecution\ntactic\tTA0004\tPrivilege Escalation\n"+
			"technique\tT1059\tCommand and Scripting Interpreter\tTA0002\n"+
			"technique\tT1059.004\tUnix Shell\tTA0002\n"+
			"technique\tT1548\tAbuse Elevation Control Mechanism\tTA0004\n"),
		[]byte("TA0004\talways-root\n"))
	if err != nil {
		t.Fatal(err)
	}
	card := strings.Replace(strings.Replace(goodCard, "tactic: Execution", "tactic: Privilege Escalation", 1), "T1059.004", "T1548", 1)
	dir := t.TempDir()
	writeChallenge(t, dir, "01-a", "type: trigger\nexpectedRules: [r1]\n")
	writeCard(t, dir, "01-a", card)
	cat, err := catalog.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = catalog.LoadCards(dir, cat, tbl)
	wantLoadError(t, err, "is excluded by this kit")

	// control: the same tree with the Execution card loads on that table
	writeCard(t, dir, "01-a", goodCard)
	if _, err := catalog.LoadCards(dir, cat, tbl); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestBuildMatrix(t *testing.T) {
	dir := cardTree(t, goodCard)
	cat, cards, err := loadCards(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	tbl := enterprise(t)

	m, err := catalog.BuildMatrix(tbl, cat, cards, []string{"01-a", "00-p"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != tbl.Version() || len(m.Columns) != len(tbl.Tactics()) {
		t.Fatalf("version %q, %d columns; want %q, %d", m.Version, len(m.Columns), tbl.Version(), len(tbl.Tactics()))
	}
	state := map[string]catalog.ColumnState{}
	for i, col := range m.Columns {
		if col.Order != i+1 || col.TacticID != tbl.Tactics()[i].ID {
			t.Errorf("column %d = %+v: the order is the table's", i, col)
		}
		state[col.Name] = col.State
		if _, excluded := tbl.Excluded(col.TacticID); excluded != (col.State == catalog.ColumnExcluded) || excluded != (col.ReasonKey != "") {
			t.Errorf("column %q: state %q, reasonKey %q", col.Name, col.State, col.ReasonKey)
		}
	}
	// 01-a (Execution) is in scope; 02-b (Discovery) is on the table but not in scope
	if state["Execution"] != catalog.ColumnCovered || state["Discovery"] != catalog.ColumnNone || state["Persistence"] != catalog.ColumnNone {
		t.Errorf("states = %v", state)
	}
	if state["Initial Access"] != catalog.ColumnExcluded {
		t.Errorf("Initial Access = %q, want excluded (internal/attack/excluded.tsv)", state["Initial Access"])
	}
	// A2: the cards are every card but the prologue ones, in scope or not; the type is the
	// challenge's, not the card's
	var ids []string
	for _, c := range m.Cards {
		ids = append(ids, c.ChallengeID)
	}
	if !slices.Equal(ids, []string{"01-a", "02-b"}) {
		t.Fatalf("cards = %v, want 01-a (Execution) then 02-b (Discovery): ordered by column", ids)
	}
	if c := m.Cards[0]; !c.InScope || c.Type != "trigger" || c.TechniqueName != "Command and Scripting Interpreter: Unix Shell" || c.Title != "Web Shell" {
		t.Errorf("card 0 = %+v", c)
	}
	if c := m.Cards[1]; c.InScope || c.Type != "evade" {
		t.Errorf("card 1 = %+v", c)
	}

	// nil scope = every challenge: Discovery becomes covered
	all, err := catalog.BuildMatrix(tbl, cat, cards, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range all.Columns {
		if col.Name == "Discovery" && col.State != catalog.ColumnCovered {
			t.Errorf("Discovery with every challenge in scope = %q", col.State)
		}
	}

	if _, err := catalog.BuildMatrix(tbl, cat, cards, []string{"09-zz"}); err == nil {
		t.Error("an unknown scope id was accepted")
	}
	delete(cards, "02-b")
	if _, err := catalog.BuildMatrix(tbl, cat, cards, nil); err == nil {
		t.Error("a challenge without a card was accepted")
	}
}
