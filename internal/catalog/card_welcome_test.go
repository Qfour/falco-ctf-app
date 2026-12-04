package catalog_test

// ADR-0057 V13 / A9, the part a machine can compare today: the stars (the level) and the
// type shown on a challenge's fixtures/welcome.txt equal its card's level and its type
// (falco-rule.yaml's type:, the catalog's). The card is the one place (D2); welcome.txt is
// a surface that repeats them. The name and the main technique on the other surfaces
// (portal, docs, handbook) are not compared here (ADR-0057 Verification, V13's note).
// fixtures are not edited by this test: a mismatch is reported, the fix is content's.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

const (
	welcomeStar      = "★" // the filled star of the level line
	welcomeEmptyStar = "☆" // the empty star
	welcomeLevelKey  = "難易度:"
)

var welcomeTypeRE = regexp.MustCompile(`Type: ([A-Z]+) `)

// welcomeStarsAndType reads the one level line of a welcome.txt: the number of filled
// stars (1 to 5, filled then empty, 5 in all) and the upper-case type on the same line.
// No level line, two of them, or a line of another shape is an error.
func welcomeStarsAndType(text string) (int, string, error) {
	var lines []string
	for _, ln := range strings.Split(text, "\n") {
		if strings.Contains(ln, welcomeLevelKey) {
			lines = append(lines, ln)
		}
	}
	if len(lines) != 1 {
		return 0, "", fmt.Errorf("%d level lines (%q), want exactly 1", len(lines), welcomeLevelKey)
	}
	ln := lines[0]
	m := welcomeTypeRE.FindStringSubmatch(ln)
	if m == nil {
		return 0, "", errors.New("the level line names no type")
	}
	rest := strings.TrimLeft(ln[strings.Index(ln, welcomeLevelKey)+len(welcomeLevelKey):], " ")
	filled := 0
	for strings.HasPrefix(rest, welcomeStar) {
		filled++
		rest = rest[len(welcomeStar):]
	}
	empty := 0
	for strings.HasPrefix(rest, welcomeEmptyStar) {
		empty++
		rest = rest[len(welcomeEmptyStar):]
	}
	if filled < 1 || filled+empty != 5 {
		return 0, "", fmt.Errorf("the level line has %d filled and %d empty stars, want 1 to 5 filled of 5", filled, empty)
	}
	return filled, m[1], nil
}

func TestWelcomeStarsAndType_TheReader(t *testing.T) {
	line := func(typ, stars string) string {
		return "+----+\n| Type: " + typ + " x " + welcomeLevelKey + " " + stars + " |\n+----+\n"
	}
	s, e := welcomeStar, welcomeEmptyStar
	for _, tc := range []struct {
		name    string
		text    string
		level   int
		typ     string
		wantErr string
	}{
		{"three of five", line("EVADE", s+s+s+e+e), 3, "EVADE", ""},
		{"five of five, text after", line("TRIGGER", s+s+s+s+s) + "BOSS " + s + "\n", 5, "TRIGGER", ""},
		{"no level line", "| Type: TRIGGER x |\n", 0, "", "0 level lines"},
		{"two level lines", line("TRIGGER", s+e+e+e+e) + line("TRIGGER", s+e+e+e+e), 0, "", "2 level lines"},
		{"four stars in all", line("TRIGGER", s+s+e+e), 0, "", "2 filled and 2 empty"},
		{"no filled star", line("TRIGGER", e+e+e+e+e), 0, "", "0 filled and 5 empty"},
		{"no type", "| " + welcomeLevelKey + " " + s + e + e + e + e + " |\n", 0, "", "names no type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			level, typ, err := welcomeStarsAndType(tc.text)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || level != tc.level || typ != tc.typ {
				t.Fatalf("= %d, %q, %v; want %d, %q", level, typ, err, tc.level, tc.typ)
			}
		})
	}
}

func TestCards_TheWelcomeStarsAndTypeAreTheCards(t *testing.T) {
	const dir = "../../challenges"
	cat, err := catalog.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cards, err := catalog.LoadCards(dir, cat, enterprise(t))
	if err != nil {
		t.Fatalf("LoadCards: %v", err)
	}
	examined := 0
	for _, id := range cat.IDs() {
		b, err := os.ReadFile(filepath.Join(dir, id, "fixtures", "welcome.txt"))
		if errors.Is(err, fs.ErrNotExist) {
			continue // no welcome.txt: no surface to compare
		}
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		level, typ, err := welcomeStarsAndType(string(b))
		if err != nil {
			t.Errorf("%s/fixtures/welcome.txt: %v", id, err)
			continue
		}
		examined++
		if want := cards[id].Level; level != want {
			t.Errorf("%s: welcome.txt shows %d stars, the card's level is %d (ADR-0057 A9: the card is the one place)", id, level, want)
		}
		if want := strings.ToUpper(cat[id].Type); typ != want {
			t.Errorf("%s: welcome.txt shows type %s, the challenge's type is %s", id, typ, want)
		}
	}
	if examined == 0 {
		t.Fatal("no welcome.txt was examined: the root is wrong or the fixtures moved")
	}
}
