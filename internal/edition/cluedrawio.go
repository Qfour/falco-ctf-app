package edition

// cluedrawio.go is the I/O of the tool of ADR-0056 amendment 36 (4h, A7-x PR 4h-2) around its
// core (cluedraw.go, drawClueEditions): `scoreboard edition clue-salt` (MakeClueSalt) and
// `edition clue-draw` (DrawClues). cmd/scoreboard reads the arguments and prints; the files are
// read and written here, as the other commands' are (D20: the layers).
//
//   - the salt is a file and only a file. MakeClueSalt writes clueSaltBytes of crypto/rand, as
//     lower-case hex and a newline, to a new file (writeFileAtomic: 0600, never over a path that
//     exists). Both MakeClueSalt and DrawClues refuse a salt file in a git worktree or in the
//     challenges tree (checkOutsideRepo, --out's guard; fix F-M1). readClueSalt reads it as readKeyFile reads a key (openRegular: no link; no
//     permission for its group or others; one line of an even number of lower-case hex digits,
//     minClueDrawSalt bytes at least; maxClueSaltFile bytes at most). The salt is in no argument,
//     no report and no error, and its buffers are cleared before the functions return;
//   - the input: --challenges (catalog.Load: the questions of cid and of each --also, each an
//     investigate challenge) and --edition-root (every directory of it named like a challenge
//     id, read by readEditionFiles, `edition check`'s reader). cid's edition is held to E2 and
//     refused unless each refusal is one a draw changes (clueDrawRedrawable); an also's is held
//     to E2 whole;
//   - the output: --out, a new tree (writeTreeAtomic: directories 0700, files 0600), refused
//     when it exists, when it is in a git worktree and when it is in the challenges tree
//     (checkRenderOut, `edition render`'s guard). It holds <cid>/edition.yaml and <cid>/template/
//     of each challenge replaced, and clue-draw-map.tsv (old word, new word): the answers, kept as
//     the flags are. Nothing is put at --out when the draw is refused;
//   - the report: the draws made and, per column, its kind and counts. No word, no salt.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/challengeid"
)

const (
	// clueSaltBytes is the size of the salt MakeClueSalt makes: the shortest drawClueEditions takes.
	clueSaltBytes = minClueDrawSalt
	// maxClueSaltFile is the largest salt file readClueSalt reads (a key file's limit).
	maxClueSaltFile = MaxKeyFileBytes
)

// ClueDrawInput is what `edition clue-draw` is given: the paths of its arguments and the
// challenges. Every field is required but Also (the other challenges of the edition root whose
// files hold a drawn word, replaced with it).
type ClueDrawInput struct {
	Challenges  string
	EditionRoot string
	CID         string
	SaltFile    string
	Out         string
	Also        []string
}

// ClueDrawReport is what the command prints of a draw that is in place: the draws made and the
// columns (counts and kinds, no word).
type ClueDrawReport struct {
	Draws   int
	Columns []ClueColumnReport
}

// clueSaltWhat names the salt file in the refusals of the place guard (checkOutsideRepo).
const clueSaltWhat = "the salt file (--salt-file)"

// MakeClueSalt writes a new salt at path (clueSaltBytes of crypto/rand as lower-case hex and a
// newline; writeFileAtomic: 0600, never over a path that exists). The path is held to the guard
// of --out first (checkOutsideRepo: not in a git worktree, not in the challenges tree, which is
// why it takes challenges; fix F-M1): the salt and the public practice inputs make the map of a
// draw again, so it is kept where the answers are. left is, as writeFileAtomic's, a temporary name
// that could not be removed after the commit point. The salt is not returned: `edition
// clue-draw` reads it from the file.
func MakeClueSalt(path, challenges string) (left []string, err error) {
	if path == "" {
		return nil, inputErr("the salt file (--salt-file) is missing or empty")
	}
	if challenges == "" {
		return nil, inputErr("the argument --challenges is missing or empty (the salt is not written in the challenges tree)")
	}
	if err := checkOutsideRepo(clueSaltWhat, path, challenges); err != nil {
		return nil, err
	}
	salt := make([]byte, clueSaltBytes)
	defer clear(salt)
	if _, err := rand.Read(salt); err != nil {
		return nil, &OutputError{Err: fmt.Errorf("edition: crypto/rand gave no salt: %w", err)}
	}
	text := make([]byte, 2*len(salt)+1)
	defer clear(text)
	hex.Encode(text, salt)
	text[len(text)-1] = '\n'
	left, err = writeFileAtomic(path, text)
	if errors.Is(err, ErrOutputExists) {
		return nil, &InputError{Msg: "the salt file (--salt-file) exists: a salt is never written over (clue-draw reads it as it is)", Err: ErrOutputExists}
	}
	return left, err
}

// readClueSalt reads --salt-file as readKeyFile reads a key: a regular file (openRegular) that its
// group and others have no permission on, of one line of an even number of lower-case hex digits
// (2 x minClueDrawSalt at least) and a newline, of maxClueSaltFile bytes at most. Every defect is
// an *InputError with no byte of the file. The buffer it reads into is cleared before it returns;
// the salt it returns is the caller's to clear.
func readClueSalt(path string) ([]byte, error) {
	const what = "the salt file (--salt-file) "
	f, err := openRegular(path)
	if err != nil {
		return nil, &InputError{Msg: what + "cannot be read", Err: err}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, &InputError{Msg: what + "cannot be read", Err: err}
	}
	if info.Mode().Perm()&keyFileOthersBits != 0 {
		return nil, inputErr(what + "has a permission for its group or others (0600 or 0400)")
	}
	buf := make([]byte, maxClueSaltFile+1)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	switch {
	case err == nil:
		return nil, inputErr(what + "is larger than its limit")
	case err != io.EOF && err != io.ErrUnexpectedEOF:
		return nil, &InputError{Msg: what + "cannot be read", Err: err}
	}
	digits, ok := bytes.CutSuffix(buf[:n], []byte("\n"))
	if !ok || !lowerHex(digits) || len(digits)%2 != 0 || len(digits) < 2*minClueDrawSalt {
		return nil, inputErr(fmt.Sprintf(what+"is not one line of an even number (%d or more) of lower-case hex digits and a newline", 2*minClueDrawSalt))
	}
	salt := make([]byte, len(digits)/2)
	if _, err := hex.Decode(salt, digits); err != nil {
		clear(salt)
		return nil, inputErr(what + "is not lower-case hex digits")
	}
	return salt, nil
}

// validate holds the arguments to their form before anything is read: every one given but Also,
// cid and each also a challenge id, each given once, --out free (checkRenderOut), and the salt
// file in no git worktree and not in the challenges tree (checkOutsideRepo, as clue-salt wrote it;
// fix F-M1: a salt found there is refused before it is read).
func (in ClueDrawInput) validate() error {
	for _, a := range []struct{ name, val string }{
		{"--challenges", in.Challenges}, {"--edition-root", in.EditionRoot}, {"--cid", in.CID}, {"--salt-file", in.SaltFile}, {"--out", in.Out},
	} {
		if a.val == "" {
			return inputErr("the argument " + a.name + " is missing or empty (every argument but --also is required)")
		}
	}
	ids := append([]string{in.CID}, in.Also...)
	for i, id := range ids {
		if !challengeid.Valid(id) || slices.Contains(ids[:i], id) {
			return inputErr("--cid and each --also are challenge ids (" + challengeid.Pattern + "), each given once")
		}
	}
	if err := checkOutsideRepo(clueSaltWhat, in.SaltFile, in.Challenges); err != nil {
		return err
	}
	return checkRenderOut(in.Out, in.Challenges)
}

// readClueRoot reads the edition of every directory of the root named like a challenge id, in the
// order os.ReadDir gives (by name), with readEditionFiles. An entry so named that is not a
// directory is an *InputError; other entries are not read.
func readClueRoot(root string) ([]string, map[string]*eventEdition, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, &InputError{Msg: "the edition root (--edition-root) cannot be read", Err: err}
	}
	var ids []string
	eds := map[string]*eventEdition{}
	for _, e := range entries {
		switch name := e.Name(); {
		case !challengeid.Valid(name):
		case !e.IsDir():
			return nil, nil, inputErr("the entry " + name + " of the edition root is not a directory (a link or a file is refused)")
		default:
			ed, err := readEditionFiles(name, filepath.Join(root, name))
			if err != nil {
				return nil, nil, classify("the edition of "+name+" cannot be read", err)
			}
			ids, eds[name] = append(ids, name), ed
		}
	}
	return ids, eds, nil
}

// DrawClues is `edition clue-draw`, as the header of this file says. The report is the draws
// made (also when the draw is refused: the number it stopped at) and, when the output is in
// place, the columns. The errors are the kinds the command turns into exit codes: an *InputError
// (2), a *Violation of E2 or of the limit of the draws (1), an *OutputError (3).
func DrawClues(in ClueDrawInput) (ClueDrawReport, error) {
	var rep ClueDrawReport
	if err := in.validate(); err != nil {
		return rep, err
	}
	cat, err := catalog.Load(in.Challenges)
	if err != nil {
		return rep, &InputError{Msg: "the challenges tree (--challenges) cannot be loaded", Err: err}
	}
	ids, eds, err := readClueRoot(in.EditionRoot)
	if err != nil {
		return rep, err
	}
	qs := map[string][]catalog.Question{}
	for _, id := range append([]string{in.CID}, in.Also...) {
		ch, ok := cat[id]
		if !ok || ch.Type != catalog.TypeInvestigate || ch.Investigate == nil || eds[id] == nil {
			return rep, inputErr("the challenge " + id + " is not an investigate challenge of --challenges with an edition in --edition-root")
		}
		qs[id] = ch.Investigate.Questions
		// The input: E2 refuses nothing of an also, and nothing of cid but what a draw changes.
		if err := clueDrawE2(id, qs[id], eds[id]); err != nil && (id != in.CID || !clueDrawRedrawable(err, in.CID)) {
			return rep, err
		}
	}
	salt, err := readClueSalt(in.SaltFile)
	if err != nil {
		return rep, err
	}
	drawn, err := drawClueEditions(salt, in.CID, in.Also, ids, eds, qs)
	clear(salt)
	rep.Draws = drawn.draws
	if err != nil {
		return rep, err
	}
	if err := writeTreeAtomic(in.Out, drawn.files); err != nil {
		return rep, err
	}
	rep.Columns = drawn.columns
	return rep, nil
}
