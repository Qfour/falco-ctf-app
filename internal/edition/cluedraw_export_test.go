package edition

import (
	"maps"
	"slices"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// cluedraw_export_test.go is compiled into the package's TEST binary only (as export_test.go): it
// hands the external tests the core of `edition clue-draw` (drawClueEditions, ADR-0056 amendment
// 36, A7-x PR 4h-1) on editions in memory. The command's caller of it, which reads the salt's
// file and the edition root and writes the output, is DrawClues (cluedrawio.go, 4h-2); this door
// is not part of the package's API.

// ClueEditionForTest is one challenge's edition in memory: the bytes of its edition.yaml and its
// template files, as readEditionFiles would read them.
type ClueEditionForTest struct {
	Spec     []byte
	Template []BundleFile
}

// DrawClueFilesForTest runs drawClueEditions with the salt's bytes on root (the edition root: cid
// -> edition, in the order of its ids, as a directory lists them) for cid and alsoIDs, whose
// questions are qs. It returns the files of the output (slash path -> text) and the columns'
// reports when a draw passed, nil for both otherwise, and the draws made. No file is read or
// written.
func DrawClueFilesForTest(salt []byte, cid string, alsoIDs []string, root map[string]ClueEditionForTest, qs map[string][]catalog.Question) (map[string]string, []ClueColumnReport, int, error) {
	ids := slices.Sorted(maps.Keys(root))
	eds := map[string]*eventEdition{}
	for id, ed := range root {
		eds[id] = &eventEdition{specData: ed.Spec, template: ed.Template}
	}
	d, err := drawClueEditions(salt, cid, alsoIDs, ids, eds, qs)
	if err != nil {
		return nil, nil, d.draws, err
	}
	files := map[string]string{}
	for _, f := range d.files {
		files[f.Path] = string(f.Data)
	}
	return files, d.columns, d.draws, nil
}

// RoundLastOctetForTest is roundLastOctet (amendment 38) of a last octet: the one definition of the
// round octets, which the external tests hold the tool's output to.
func RoundLastOctetForTest(o uint8) bool { return roundLastOctet(uint32(o)) }
