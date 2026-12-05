package main

// ADR-0056 amendment 36, the tool (4h), PR 4h-2: `edition clue-salt` and `edition clue-draw` on
// editiontest's clue fixture, run as the command (runEdition). The salt is a file of 0600 that is
// never written over; the draw puts a new --out tree (0700 / 0600) and refuses one that exists;
// what is printed (stdout and stderr, on success and on a refusal) holds neither the salt nor a
// word drawn (security-engineer's condition: an event's values are not put in a CI log), and the
// salt is taken from no argument. Every value is a placeholder.

import (
	"bytes"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

// clueWords are a stair of hex ids, which E2 (e8) refuses and a draw changes.
var clueWords = []string{"a1b2c3d4e5f1", "a1b2c3d4e5f2", "a1b2c3d4e5f3", "a1b2c3d4e5f4", "a1b2c3d4e5f5", "a1b2c3d4e5f6", "a1b2c3d4e5f7", "a1b2c3d4e5f8", "a1b2c3d4e5f9"}

// clueRun runs `scoreboard edition <args>`, fails unless it exits want, and returns what it
// printed on both streams.
func clueRun(t *testing.T, want int, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := runEdition(args, &out, &errb); code != want {
		t.Fatalf("%v: exit %d, want %d (stderr %q)", args[0], code, want, errb.String())
	}
	return out.String() + errb.String()
}

// clueMode is the permission bits of the path.
func clueMode(t *testing.T, p string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestEditionClueCommands_SaltDrawAndWhatIsPrinted(t *testing.T) {
	tr := editiontest.NewTree(t)
	tr.PlaceClueEdition(editiontest.ClueCID, 1, clueWords, []string{"parent " + clueWords[0]})
	salt := tr.Path("salt.hex")
	ch := tr.Path(editiontest.ChallengesRel)

	printed := clueRun(t, exitAccepted, "clue-salt", "--salt-file", salt, "--challenges", ch)
	text := tr.Read("salt.hex")
	if len(text) != 65 || !strings.HasSuffix(text, "\n") || strings.Trim(text[:64], "0123456789abcdef") != "" {
		t.Fatalf("the salt file is not 64 lower-case hex digits and a newline (%d bytes)", len(text))
	}
	if m := clueMode(t, salt); m != 0o600 {
		t.Errorf("the salt file has mode %#o, want 0600", m)
	}
	printed += clueRun(t, exitUsage, "clue-salt", "--salt-file", salt, "--challenges", ch)
	if tr.Read("salt.hex") != text {
		t.Fatal("a second clue-salt changed the salt file")
	}

	draw := []string{"clue-draw", "--challenges", tr.Path(editiontest.ChallengesRel), "--edition-root", tr.Path(editiontest.EditionRootRel),
		"--cid", editiontest.ClueCID, "--salt-file", salt, "--out", tr.Path("out/draw")}
	drew := clueRun(t, exitAccepted, draw...)
	if !strings.Contains(drew, "column blocks[0] word=5 kind=hex12 drawn=9 replaced=11\n") || !strings.Contains(drew, "ok clue-draw draws=") {
		t.Errorf("clue-draw printed %q", drew)
	}
	printed += drew + clueRun(t, exitUsage, draw...)
	for _, p := range []string{"out/draw", "out/draw/" + editiontest.ClueCID, "out/draw/" + editiontest.ClueCID + "/" + edition.TemplateDirName} {
		if m := clueMode(t, tr.Path(p)); m != 0o700 {
			t.Errorf("%s has mode %#o, want 0700", p, m)
		}
	}
	for _, p := range []string{"out/draw/" + edition.ClueDrawMapFileName, "out/draw/" + editiontest.ClueCID + "/" + edition.SpecFileName, "out/draw/" + editiontest.ClueCID + "/" + edition.TemplateDirName + "/b.log"} {
		if m := clueMode(t, tr.Path(p)); m != 0o600 {
			t.Errorf("%s has mode %#o, want 0600", p, m)
		}
	}

	secrets := []string{strings.TrimSpace(text)}
	for _, l := range strings.Split(strings.TrimSpace(tr.Read("out/draw/"+edition.ClueDrawMapFileName)), "\n")[1:] {
		f := strings.Split(l, "\t")
		secrets = append(secrets, f[len(f)-1])
	}
	if len(secrets) != 1+len(clueWords) {
		t.Fatalf("the map has %d new words, want %d", len(secrets)-1, len(clueWords))
	}
	for _, s := range secrets {
		if len(s) < 12 || strings.Contains(printed, s) {
			t.Errorf("what was printed holds the salt or a new word (or the word read is too short to tell)")
		}
	}
}

// A draw that every attempt is refused (an address column of three /24s of three addresses each:
// the groups refuse it whatever the last octets are) exits 1, puts nothing at --out and prints no
// address of the column.
func TestEditionClueDraw_RefusedPutsNothingAndNamesNoWord(t *testing.T) {
	tr := editiontest.NewTree(t)
	words := []string{"10.0.1.5", "10.0.1.77", "10.0.1.200", "10.0.2.9", "10.0.2.66", "10.0.2.180", "10.0.3.14", "10.0.3.99", "10.0.3.250"}
	tr.PlaceClueEdition(editiontest.ClueCID, 2, words, nil)
	salt := tr.Path("salt.hex")
	clueRun(t, exitAccepted, "clue-salt", "--salt-file", salt, "--challenges", tr.Path(editiontest.ChallengesRel))
	printed := clueRun(t, exitRefused, "clue-draw", "--challenges", tr.Path(editiontest.ChallengesRel), "--edition-root", tr.Path(editiontest.EditionRootRel),
		"--cid", editiontest.ClueCID, "--salt-file", salt, "--out", tr.Path("out/draw"))
	if _, err := os.Lstat(tr.Path("out/draw")); err == nil {
		t.Error("a refused draw put something at --out")
	}
	if strings.Contains(printed, "10.0.") || strings.Contains(printed, strings.TrimSpace(tr.Read("salt.hex"))) {
		t.Error("the refusal printed an address of the column or the salt")
	}
	if !strings.Contains(printed, "draws=") {
		t.Errorf("the refusal does not say the draws made: %q", printed)
	}
}

// clueErrTexts is the text of err and of every error it wraps (Unwrap, one or many).
func clueErrTexts(err error) []string {
	if err == nil {
		return nil
	}
	out := []string{err.Error()}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			out = append(out, clueErrTexts(e)...)
		}
	case interface{ Unwrap() error }:
		out = append(out, clueErrTexts(u.Unwrap())...)
	}
	return out
}

// The texts of the tool's refusals (the review's LOW of PR 725): the error DrawClues returns, every
// error it wraps, and all that `edition clue-draw` prints hold no word of the column (the answer's
// among them), of another challenge's column, nor a marker of their shape (the shared prefix of the
// hex words, the names' "qmark", "10.0."), for E2's refusals (a time, an IPv6 address or a port
// among names, an address among names, an also's question), the limit of the draws, a column that
// is not the tool's, a word shared without --also, and a salt that is refused. Each must be refused.
func TestEditionClueDraw_RefusalsNameNoWord(t *testing.T) {
	var names, timed []string
	for _, n := range []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india"} {
		names = append(names, "qmark"+n+".example")
	}
	for _, w := range clueWords {
		timed = append(timed, w+"-10:15")
	}
	nameAnd := func(w string) []string { return append(slices.Clone(names[:8]), w) }
	addr3 := []string{"10.0.1.5", "10.0.1.77", "10.0.1.200", "10.0.2.9", "10.0.2.66", "10.0.2.180", "10.0.3.14", "10.0.3.99", "10.0.3.250"}
	const shape = "IPv6 address or with a port"
	for _, c := range []struct {
		name     string
		words    []string
		attempts int
		other    []string // 02-clue's column, whose extra line holds the column's fourth word
		otherAt  int      // the attempts of 02-clue's question
		also     bool
		salt     string // "" = clue-salt's; "short" = 31 bytes; "absent"; "in-tree"
		must     string // a text the refusal holds ("" = none asked)
	}{
		{"a time in the words", timed, 1, nil, 0, false, "", ""},
		{"an IPv6 address among names", nameAnd("2001:db8::7"), 1, nil, 0, false, "", shape},
		{"a name with a port among names", nameAnd("qmarkzulu.example:443"), 1, nil, 0, false, "", shape},
		{"an IPv4 address among names", nameAnd("192.0.2.55"), 1, nil, 0, false, "", ""},
		{"an also's question refused", clueWords, 1, names, 5, true, "", ""},
		{"the limit of the draws", addr3, 2, nil, 0, false, "", "draws"},
		{"a column not the tool's", names, 1, nil, 0, false, "", "not the tool's"},
		{"a word shared without --also", clueWords, 1, names, 1, false, "", ""},
		{"a salt of 31 bytes", clueWords, 1, nil, 0, false, "short", "--salt-file"},
		{"no salt file", clueWords, 1, nil, 0, false, "absent", "--salt-file"},
		{"a salt in the challenges tree", clueWords, 1, nil, 0, false, "in-tree", "--salt-file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := editiontest.NewTree(t)
			tr.PlaceClueEdition(editiontest.ClueCID, c.attempts, c.words, []string{"parent " + c.words[0]})
			markers := append(slices.Clone(c.words), "a1b2c3d4e5f", "qmark", "10.0.")
			in := edition.ClueDrawInput{
				Challenges:  tr.Path(editiontest.ChallengesRel),
				EditionRoot: tr.Path(editiontest.EditionRootRel),
				CID:         editiontest.ClueCID,
				SaltFile:    tr.Path("salt.hex"),
				Out:         tr.Path("out/draw"),
			}
			if c.other != nil {
				tr.PlaceClueEdition(editiontest.ClueOtherCID, c.otherAt, c.other, []string{"from " + c.words[3]})
				markers = append(markers, c.other...)
				if c.also {
					in.Also = []string{editiontest.ClueOtherCID}
				}
			}
			switch c.salt {
			case "short":
				if err := os.WriteFile(in.SaltFile, []byte(strings.Repeat("ab", 31)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "":
				clueRun(t, exitAccepted, "clue-salt", "--salt-file", in.SaltFile, "--challenges", in.Challenges)
			case "in-tree":
				clueRun(t, exitAccepted, "clue-salt", "--salt-file", in.SaltFile, "--challenges", in.Challenges)
				p := tr.Path(editiontest.ChallengesRel + "/salt-copy.hex")
				if err := os.WriteFile(p, []byte(tr.Read("salt.hex")), 0o600); err != nil {
					t.Fatal(err)
				}
				in.SaltFile = p
			}
			_, err := edition.DrawClues(in)
			args := []string{"clue-draw", "--challenges", in.Challenges, "--edition-root", in.EditionRoot, "--cid", in.CID, "--salt-file", in.SaltFile, "--out", in.Out}
			for _, a := range in.Also {
				args = append(args, "--also", a)
			}
			var o, e bytes.Buffer
			code := runEdition(args, &o, &e)
			if err == nil || code == exitAccepted {
				t.Fatalf("the case was not refused (DrawClues %v, exit %d)", err, code)
			}
			texts := append(clueErrTexts(err), o.String()+e.String())
			if c.must != "" && !strings.Contains(strings.Join(texts, "\n"), c.must) {
				t.Errorf("the refusal does not hold %q: it is not the refusal this case makes", c.must)
			}
			for i, s := range texts {
				for j, m := range markers {
					if strings.Contains(s, m) {
						t.Errorf("text %d of the refusal holds marker %d (a word of a column or its shape)", i, j)
					}
				}
			}
		})
	}
}

// The arguments: each required one missing, an unknown one (the salt as a value among them), an
// argument without its value, a positional word and an argument given twice are usage errors
// (exit 2), and so is a salt file of the wrong form: no draw is made.
func TestEditionClueCommands_UsageErrors(t *testing.T) {
	tr := editiontest.NewTree(t)
	tr.PlaceClueEdition(editiontest.ClueCID, 1, clueWords, nil)
	salt := tr.Path("salt.hex")
	full := []string{"--challenges", tr.Path(editiontest.ChallengesRel), "--edition-root", tr.Path(editiontest.EditionRootRel),
		"--cid", editiontest.ClueCID, "--salt-file", salt, "--out", tr.Path("out/draw")}
	without := func(name string) []string {
		var out []string
		for i := 0; i < len(full); i += 2 {
			if full[i] != name {
				out = append(out, full[i], full[i+1])
			}
		}
		return append([]string{"clue-draw"}, out...)
	}
	ch := tr.Path(editiontest.ChallengesRel)
	cases := [][]string{
		{"clue-salt"},
		{"clue-salt", "--salt-file"},
		{"clue-salt", "--salt-file", salt},
		{"clue-salt", "--challenges", ch},
		{"clue-salt", "--salt-file", salt, "--challenges"},
		{"clue-salt", "--salt-file", salt, "--challenges", ch, "--salt", "not-a-salt"},
		{"clue-salt", "--salt-file", salt, "--challenges", ch, "extra"},
		{"clue-salt", "--salt-file", salt, "--challenges", ch, "--salt-file", salt},
		// fix F-M1: a salt file in the challenges tree is refused before it is written
		{"clue-salt", "--salt-file", tr.Path(editiontest.ChallengesRel + "/salt.hex"), "--challenges", ch},
		append(append([]string{"clue-draw"}, full...), "--salt", "not-a-salt"),
		append(append([]string{"clue-draw"}, full...), "--also"),
		append(append([]string{"clue-draw"}, full...), "--cid", editiontest.ClueCID),
	}
	for _, name := range []string{"--challenges", "--edition-root", "--cid", "--salt-file", "--out"} {
		cases = append(cases, without(name))
	}
	for _, args := range cases {
		clueRun(t, exitUsage, args...)
	}
	if _, err := os.Lstat(salt); err == nil {
		t.Fatal("a usage error of clue-salt wrote the salt file")
	}
	if _, err := os.Lstat(tr.Path(editiontest.ChallengesRel + "/salt.hex")); err == nil {
		t.Fatal("clue-salt wrote a salt file in the challenges tree")
	}
	// A salt file of the wrong form: 31 bytes, a mode others can read, upper-case digits.
	for i, c := range []struct {
		name string
		text string
		mode fs.FileMode
	}{
		{"31 bytes", strings.Repeat("ab", 31) + "\n", 0o600},
		{"readable by others", strings.Repeat("ab", 32) + "\n", 0o644},
		{"upper-case digits", strings.Repeat("AB", 32) + "\n", 0o600},
		{"no newline at its end", strings.Repeat("ab", 32), 0o600},
	} {
		p := tr.Path("bad-salt-" + strings.Repeat("x", i+1))
		if err := os.WriteFile(p, []byte(c.text), c.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, c.mode); err != nil {
			t.Fatal(err)
		}
		clueRun(t, exitUsage, append(without("--salt-file"), "--salt-file", p)...)
		if _, err := os.Lstat(tr.Path("out/draw")); err == nil {
			t.Fatalf("%s: a salt file of the wrong form drew", c.name)
		}
	}
	// The same call with a salt file of the form draws (the cases above are refused for their salt).
	clueRun(t, exitAccepted, "clue-salt", "--salt-file", salt, "--challenges", ch)
	// fix F-M1: the same salt, copied into the challenges tree, is refused before it is read.
	inTree := tr.Path(editiontest.ChallengesRel + "/salt-copy.hex")
	if err := os.WriteFile(inTree, []byte(tr.Read("salt.hex")), 0o600); err != nil {
		t.Fatal(err)
	}
	clueRun(t, exitUsage, append(without("--salt-file"), "--salt-file", inTree)...)
	if _, err := os.Lstat(tr.Path("out/draw")); err == nil {
		t.Fatal("a salt file in the challenges tree drew")
	}
	clueRun(t, exitAccepted, append([]string{"clue-draw"}, full...)...)
}
