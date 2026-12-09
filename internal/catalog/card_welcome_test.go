package catalog_test

// ADR-0057 V13 / A9, the part a machine can compare today: the stars (the level) and the
// type shown on a challenge's fixtures/welcome.txt equal its card's level and its type
// (falco-rule.yaml's type:, the catalog's). The card is the one place (D2); welcome.txt is
// a surface that repeats them. The name on the welcome.txt (its 2nd line) is compared too
// (ADR-0057 addendum 11: Signpost 10 fired in app#728, and the rule for "the same name" is
// fixed in welcomeTitle). The name and the main technique on the other surfaces (docs,
// handbook tables) and the main technique on welcome.txt are not compared here (ADR-0057
// Verification, V13's note). fixtures are not edited by this test: a mismatch is reported,
// the fix is content's.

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

const (
	welcomeFrame  = "│"            // the box's vertical rule (U+2502), at both ends of the 2nd line
	welcomeBrand  = "Falco CTF · " // the head of the 2nd line, then the name: the kit's name (ADR-0057 addendum 19 (6) (ii), plan B)
	welcomeNameAt = 1              // the 0-based line of the name: the line under the top rule

	// welcomeBrandOld is the head the 16 welcome.txt had before plan B: the name of a
	// company inside one story, not the kit. ADR-0057 V25: it is not accepted any more
	// (a welcome.txt that still starts with it is red); it stays here only so the
	// reader's negative case and the V25 test can name it.
	welcomeBrandOld = "CTF Company · "
)

// welcomeSeriesRE is the optional "Scenario NN — " between the brand and the name
// (challenges 00 to 13). The investigate challenges (50, 51) have none.
var welcomeSeriesRE = regexp.MustCompile(`^Scenario [0-9]{2} — `)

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

// welcomeTitle reads the name from the 2nd line of a welcome.txt. The rule (ADR-0057
// addendum 11): the line is "│ <brand>[Scenario NN — ]<title>" and the box's rule
// again at the end, the right side padded with spaces to the box's width (the brand is
// "Falco CTF · " exactly, ADR-0057 addendum 19 (6) and V25). Take off the
// frame at both ends, the one space after the left frame, the padding, the leading brand and, when there,
// "Scenario NN — " (NN = two digits); what is left, without the padding, is the title. A line of another shape,
// or an empty title, is an error. The box's width (68 columns, a CJK character = 2) is not
// checked: it is a looks matter, not the name.
func welcomeTitle(text string) (string, error) {
	lines := strings.Split(text, "\n")
	if len(lines) <= welcomeNameAt {
		return "", errors.New("no 2nd line")
	}
	ln := lines[welcomeNameAt]
	if !strings.HasPrefix(ln, welcomeFrame) || !strings.HasSuffix(ln, welcomeFrame) {
		return "", fmt.Errorf("the 2nd line %q is not framed by %q at both ends", ln, welcomeFrame)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(ln, welcomeFrame), welcomeFrame)
	rest, ok := strings.CutPrefix(inner, " "+welcomeBrand) // one space after the frame
	if !ok {
		return "", fmt.Errorf("the 2nd line %q does not start with %q and %q", ln, welcomeFrame+" ", welcomeBrand)
	}
	rest = welcomeSeriesRE.ReplaceAllString(rest, "")
	title := strings.TrimRight(rest, " ") // the padding up to the right frame
	if title == "" {
		return "", fmt.Errorf("the 2nd line %q has no title", ln)
	}
	return title, nil
}

// checkWelcomeTitle is nil when the welcome.txt's name is exactly the card's title.
func checkWelcomeTitle(text, cardTitle string) error {
	got, err := welcomeTitle(text)
	if err != nil {
		return err
	}
	if got != cardTitle {
		return fmt.Errorf("welcome.txt shows the name %q, the card's title is %q", got, cardTitle)
	}
	return nil
}

func TestWelcomeTitle_TheReader(t *testing.T) {
	box := func(second string) string {
		return "┌────┐\n" + second + "\n│ Type: TRIGGER · 難易度: ★☆☆☆☆ │\n└────┘\n"
	}
	for _, tc := range []struct {
		name      string
		text      string
		cardTitle string
		wantErr   string
	}{
		{"with the series word, padded", box("│ Falco CTF · Scenario 03 — 監視の目を外れた読み取り        │"), "監視の目を外れた読み取り", ""},
		{"no series (investigate), padded", box("│ Falco CTF · 事案調査 — Web から始まった侵入を辿る     │"), "事案調査 — Web から始まった侵入を辿る", ""},
		{"the title has its own dash after the series", box("│ Falco CTF · Scenario 00 — はじめての Falco — 遊び方 │"), "はじめての Falco — 遊び方", ""},
		{"no padding at all", box("│ Falco CTF · Scenario 13 — アーカイブ│"), "アーカイブ", ""},
		{"one character of the title differs", box("│ Falco CTF · Scenario 03 — 監視の目を外れた読取り        │"), "監視の目を外れた読み取り", "the card's title is"},
		{"the series is kept in the card's title", box("│ Falco CTF · Scenario 03 — x │"), "Scenario 03 — x", "the card's title is"},
		{"a space is not trimmed off the card's title", box("│ Falco CTF · Scenario 03 — x │"), "x ", "the card's title is"},
		{"one-digit series is part of the name", box("│ Falco CTF · Scenario 3 — x │"), "x", "the card's title is"},
		{"ascii hyphen for the series is part of the name", box("│ Falco CTF · Scenario 03 - x │"), "x", "the card's title is"},
		{"no frame at the start", box("  Falco CTF · Scenario 03 — x │"), "x", "not framed"},
		{"no frame at the end", box("│ Falco CTF · Scenario 03 — x"), "x", "not framed"},
		{"the old head (a company in one story) is red (ADR-0057 V25)", box("│ " + welcomeBrandOld + "Scenario 03 — x │"), "x", "does not start with"},
		{"another brand", box("│ Other Co · Scenario 03 — x │"), "x", "does not start with"},
		{"brand without the middle dot", box("│ Falco CTF Scenario 03 — x │"), "x", "does not start with"},
		{"no title", box("│ Falco CTF · Scenario 03 — │"), "x", "no title"},
		{"only the brand", box("│ Falco CTF ·  │"), "x", "no title"},
		{"two spaces after the left frame", box("│  Falco CTF · Scenario 03 — x │"), "x", "does not start with"},
		{"a single line", "│ Falco CTF · x │", "x", "no 2nd line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkWelcomeTitle(tc.text, tc.cardTitle)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestCards_TheWelcomeTitleIsTheCardsTitle(t *testing.T) {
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
		examined++
		if err := checkWelcomeTitle(string(b), cards[id].Title); err != nil {
			t.Errorf("%s/fixtures/welcome.txt: %v (ADR-0057 A9: the card is the one place)", id, err)
		}
	}
	if examined == 0 {
		t.Fatal("no welcome.txt was examined: the root is wrong or the fixtures moved")
	}
}

// welcomeHeadIsKit reports whether the 2nd line starts with the frame, one space and the
// kit's name exactly (ADR-0057 V25). It says nothing about the title after it.
func welcomeHeadIsKit(text string) bool {
	lines := strings.Split(text, "\n")
	return len(lines) > welcomeNameAt && strings.HasPrefix(lines[welcomeNameAt], welcomeFrame+" "+welcomeBrand)
}

func TestA57V25_TheWelcomeHeadReaderTakesOnlyTheKitName(t *testing.T) {
	box := func(second string) string { return "┌────┐\n" + second + "\n└────┘\n" }
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		{"the kit's name", box("│ Falco CTF · Scenario 03 — x │"), true},
		{"the old company name", box("│ " + welcomeBrandOld + "Scenario 03 — x │"), false},
		{"the kit's name without the middle dot", box("│ Falco CTF Scenario 03 — x │"), false},
		{"the kit's name not at the 2nd line", "│ Falco CTF · x │", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := welcomeHeadIsKit(tc.text); got != tc.want {
				t.Fatalf("welcomeHeadIsKit = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestA57V25_EveryWelcomeHeadStartsWithTheKitName is ADR-0057 V25 (addendum 19 (6) (ii),
// plan B): the 2nd line of every welcome.txt starts with the kit's name, exactly. A file
// that still has the old head (the name of a company inside one story) is red. The name
// after the head is the card's title (TestCards_TheWelcomeTitleIsTheCardsTitle).
func TestA57V25_EveryWelcomeHeadStartsWithTheKitName(t *testing.T) {
	const dir = "../../challenges"
	cat, err := catalog.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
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
		examined++
		if !welcomeHeadIsKit(string(b)) {
			t.Errorf("%s/fixtures/welcome.txt: the 2nd line does not start with %q (ADR-0057 V25: the kit's name, not a company in one story)", id, welcomeFrame+" "+welcomeBrand)
		}
	}
	if examined == 0 {
		t.Fatal("no welcome.txt was examined: the root is wrong or the fixtures moved")
	}
}
