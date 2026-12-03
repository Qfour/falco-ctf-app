package catalog_test

// ADR-0057 V10 / V11 / V12 on the committed tree: every real challenge has a card the table
// accepts, the ATT&CK table built from the cards holds every challenge but the prologue
// ones, no challenge id is written on the table's side, and the committed Navigator layer
// (scripts/gen-attack-layer.py, `make gen-attack`) is the cards' with the investigate
// challenges left out (D8). These run in `go test ./...` (the required `test` job), so a
// card edited without `make gen-attack` is red here even though gen-diff-check is advisory.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

const realChallenges = "../../challenges"

func realCards(t *testing.T) (catalog.Catalog, catalog.Cards) {
	t.Helper()
	cat, err := catalog.Load(realChallenges)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat) == 0 {
		t.Fatal("the real catalog is empty: the path is wrong or the tree was emptied")
	}
	cards, err := catalog.LoadCards(realChallenges, cat, enterprise(t))
	if err != nil {
		t.Fatalf("a real card is refused: %v", err)
	}
	if len(cards) != len(cat) {
		t.Fatalf("%d cards for %d challenges", len(cards), len(cat))
	}
	return cat, cards
}

// V11 / A2: the cards on the table = the challenges but the prologue ones.
func TestRealCards_TableHoldsEveryChallengeButThePrologue(t *testing.T) {
	cat, cards := realCards(t)
	m, err := catalog.BuildMatrix(enterprise(t), cat, cards, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	for _, c := range m.Cards {
		got = append(got, c.ChallengeID)
	}
	prologue := 0
	for _, id := range cat.IDs() {
		if cards[id].IsPrologue() {
			prologue++
			continue
		}
		want = append(want, id)
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("cards on the table = %v, want %v", got, want)
	}
	if len(want) == 0 {
		t.Fatal("no card on the table")
	}
	if prologue == 0 {
		t.Error("no prologue card in the real tree: the prologue path of the table is untested on real data")
	}
}

// V11: the table's side names no challenge: no challenge-id-shaped literal in the code and
// data the table is built from (the cards decide; a list here would be a second source).
func TestTableSources_NameNoChallenge(t *testing.T) {
	id := regexp.MustCompile(`\b[0-9]{2}-[a-z][a-z0-9]*(-[a-z0-9]+)*\b`)
	files := []string{
		"card.go",
		filepath.Join("..", "attack", "attack.go"),
		filepath.Join("..", "attack", "enterprise.tsv"),
		filepath.Join("..", "attack", "excluded.tsv"),
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := id.Find(data); m != nil {
			t.Errorf("%s names a challenge (%q): the table is built from the cards", f, m)
		}
	}
	// the check can fail
	if id.FindString("see 06-web-rce-shell") == "" {
		t.Fatal("the pattern does not find a challenge id")
	}
}

type navigatorLayer struct {
	Versions struct {
		Attack string `json:"attack"`
	} `json:"versions"`
	Techniques []struct {
		TechniqueID string `json:"techniqueID"`
		Comment     string `json:"comment"`
	} `json:"techniques"`
}

// V12 (ADR-0057 D8): the committed Navigator layer is the Falco-observed coverage: the
// primary technique of every card that is neither a prologue card nor an investigate
// challenge, each with exactly those challenges in its comment, and the table's version.
func TestRealNavigatorLayer_IsTheCardsWithoutInvestigate(t *testing.T) {
	cat, cards := realCards(t)
	data, err := os.ReadFile(filepath.Join(realChallenges, "attack-navigator-layer.json"))
	if err != nil {
		t.Fatal(err)
	}
	var layer navigatorLayer
	if err := json.Unmarshal(data, &layer); err != nil {
		t.Fatal(err)
	}
	if layer.Versions.Attack != enterprise(t).Version() {
		t.Errorf("layer version %q, table version %q: run make gen-attack", layer.Versions.Attack, enterprise(t).Version())
	}

	want := map[string][]string{} // technique -> challenge ids
	investigate := 0
	for _, id := range cat.IDs() {
		c := cards[id]
		if c.IsPrologue() {
			continue
		}
		if cat[id].Type == catalog.TypeInvestigate {
			investigate++
			continue
		}
		tid := c.Attack.Primary.TechniqueID
		want[tid] = append(want[tid], id)
	}
	got := map[string][]string{}
	for _, tq := range layer.Techniques {
		if _, dup := got[tq.TechniqueID]; dup {
			t.Errorf("technique %s twice in the layer", tq.TechniqueID)
		}
		var ids []string
		for _, part := range strings.Split(tq.Comment, "; ") {
			ids = append(ids, strings.SplitN(part, " ", 2)[0])
		}
		sort.Strings(ids)
		got[tq.TechniqueID] = ids
	}
	if len(want) == 0 {
		t.Fatal("no Falco-observed card in the real tree")
	}
	for tid, ids := range want {
		if !slices.Equal(got[tid], ids) {
			t.Errorf("layer technique %s: challenges %v, want %v (run make gen-attack)", tid, got[tid], ids)
		}
	}
	for tid, ids := range got {
		if _, ok := want[tid]; !ok {
			t.Errorf("layer technique %s (%v) is no Falco-observed card's (run make gen-attack)", tid, ids)
		}
	}
	if investigate == 0 {
		t.Error("no investigate challenge in the real tree: the evidence the D8 exclusion is checked on is gone")
	}
}
