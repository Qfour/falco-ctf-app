package edition_test

// ADR-0056 amendment 36, the tool (4h), its I/O (A7-x PR 4h-2): edition.DrawClues and
// edition.MakeClueSalt on editiontest's clue fixture on disk. The output tree is the core's output
// (DrawClueFilesForTest of the same salt's bytes and the same root) byte for byte; the input is held
// to E2 before any draw (an also's refusal, and a refusal of cid that a draw does not change, stop
// the tool); --out is refused when it exists or is in the challenges tree. The salt is read from
// its file only. Every value is a placeholder.

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

// cioTree is the clue fixture of the words on disk (cdExtra's records, q1 of the attempts) and a
// salt file made by MakeClueSalt; it returns the tree and the input of a draw to out/draw.
func cioTree(t *testing.T, words []string, attempts int) (*editiontest.Tree, edition.ClueDrawInput) {
	t.Helper()
	tr := editiontest.NewTree(t)
	tr.PlaceClueEdition(editiontest.ClueCID, attempts, words, cdExtra(words))
	if _, err := edition.MakeClueSalt(tr.Path("salt.hex")); err != nil {
		t.Fatal(err)
	}
	return tr, edition.ClueDrawInput{
		Challenges:  tr.Path(editiontest.ChallengesRel),
		EditionRoot: tr.Path(editiontest.EditionRootRel),
		CID:         editiontest.ClueCID,
		SaltFile:    tr.Path("salt.hex"),
		Out:         tr.Path("out/draw"),
	}
}

// cioOut is the files of the tree at dir (slash path -> text).
func cioOut(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The tree DrawClues puts at --out is the core's output for the salt in the file and the root on
// disk, byte for byte, and the report is the core's.
func TestDrawClues_TheOutputIsTheCoresForTheSaltFile(t *testing.T) {
	tr, in := cioTree(t, cdHex, 1)
	rep, err := edition.DrawClues(in)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := hex.DecodeString(strings.TrimSuffix(tr.Read("salt.hex"), "\n"))
	if err != nil || len(salt) != 32 {
		t.Fatalf("the salt file is not 32 bytes of hex (%d bytes, %v)", len(salt), err)
	}
	root := map[string]edition.ClueEditionForTest{editiontest.ClueCID: cdEdition(cdHex, cdExtra(cdHex))}
	want, cols, draws, err := edition.DrawClueFilesForTest(salt, editiontest.ClueCID, nil, root, cdQuestions(1, editiontest.ClueCID))
	if err != nil {
		t.Fatal(err)
	}
	got := cioOut(t, in.Out)
	if len(got) != len(want) {
		t.Fatalf("the output has %d files, the core's %d", len(got), len(want))
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: the output is not the core's", p)
		}
	}
	if rep.Draws != draws || len(rep.Columns) != len(cols) || rep.Columns[0] != cols[0] {
		t.Errorf("the report is %+v, the core's %+v (draws %d)", rep, cols, draws)
	}
}

// What DrawClues refuses before a draw, with nothing at --out: an --out that exists or is in the
// challenges tree, a cid that is no investigate challenge or has no edition, an also twice, and an
// also whose edition E2 refuses (a rule's refusal, not a draw's).
func TestDrawClues_RefusesBeforeADraw(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(tr *editiontest.Tree, in *edition.ClueDrawInput)
		input  bool // an *InputError (2); else a *Violation (1)
	}{
		{"an --out that exists", func(tr *editiontest.Tree, in *edition.ClueDrawInput) { tr.Put("out/draw/x", "") }, true},
		{"an --out in the challenges tree", func(tr *editiontest.Tree, in *edition.ClueDrawInput) {
			in.Out = filepath.Join(in.Challenges, "draw")
		}, true},
		{"a cid with no edition", func(tr *editiontest.Tree, in *edition.ClueDrawInput) { in.CID = editiontest.ClueOtherCID }, true},
		{"an also twice", func(tr *editiontest.Tree, in *edition.ClueDrawInput) {
			in.Also = []string{editiontest.ClueOtherCID, editiontest.ClueOtherCID}
		}, true},
		{"an empty salt file argument", func(tr *editiontest.Tree, in *edition.ClueDrawInput) { in.SaltFile = "" }, true},
		{"an also that E2 refuses (5 attempts want more decoys than its 8)", func(tr *editiontest.Tree, in *edition.ClueDrawInput) {
			tr.PlaceClueEdition(editiontest.ClueOtherCID, 5, cdNames, []string{"from " + cdHex[3]})
			in.Also = []string{editiontest.ClueOtherCID}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, in := cioTree(t, cdHex, 1)
			c.change(tr, &in)
			_, err := edition.DrawClues(in)
			var ie *edition.InputError
			var v *edition.Violation
			if c.input && !errors.As(err, &ie) || !c.input && (errors.As(err, &ie) || !errors.As(err, &v)) {
				t.Fatalf("DrawClues = %v; want an input error %v", err, c.input)
			}
			if c.name != "an --out that exists" {
				if _, err := os.Lstat(in.Out); err == nil {
					t.Error("a refusal put something at --out")
				}
			}
		})
	}
}

// MakeClueSalt writes 64 lower-case hex digits and a newline at 0600 and never writes over a path
// that exists (a file, a directory); two salts differ.
func TestMakeClueSalt(t *testing.T) {
	tr := editiontest.NewTree(t)
	a, b := tr.Path("a.hex"), tr.Path("b.hex")
	for _, p := range []string{a, b} {
		if _, err := edition.MakeClueSalt(p); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("the salt file's mode is not 0600 (%v)", err)
		}
	}
	ta := tr.Read("a.hex")
	if len(ta) != 65 || strings.Trim(ta[:64], "0123456789abcdef") != "" || ta[64] != '\n' {
		t.Fatalf("the salt file is not 64 lower-case hex digits and a newline (%d bytes)", len(ta))
	}
	if ta == tr.Read("b.hex") {
		t.Error("two salts are the same")
	}
	tr.Put("dir/x", "")
	for _, p := range []string{a, tr.Path("dir"), ""} {
		var ie *edition.InputError
		if _, err := edition.MakeClueSalt(p); !errors.As(err, &ie) {
			t.Errorf("MakeClueSalt over an existing or empty path = %v; want an input error", err)
		}
	}
	if tr.Read("a.hex") != ta {
		t.Error("a refused MakeClueSalt changed the salt file")
	}
}
