package editiontest

// clue.go is the fixture of `edition clue-draw` (ADR-0056 amendment 36, the tool (4h)): an edition
// of one block in the two-step shape, for an investigate challenge of one timestamp question (q1).
// a.log is the block: the answer's line and one line per decoy, each a time and a key (k<j>).
// b.log holds the clue line of each key, `container <word> proc daemon` (its word the one clue
// column; the answer's word is the clue), then the extra lines, which hold clue words in other
// records. Every value is a placeholder. PlaceClueEdition puts it on disk, with the challenge's
// falco-rule.yaml (ClueRule), for `edition clue-draw` (4h-2).

import (
	"fmt"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// The challenges of the clue fixture.
const (
	ClueCID      = "01-clue"
	ClueOtherCID = "02-clue"
)

// ClueRule is the challenge's falco-rule.yaml: q1, a timestamp of a 3600 s window and the given
// attempts.
func ClueRule(attempts int) string {
	return fmt.Sprintf("type: investigate\ninvestigate:\n  evidence: {mountDir: /opt/ctf/evidence}\n  questions:\n    - id: q1\n      format: timestamp\n      attempts: %d\n      params: {windowSeconds: 3600}\n", attempts)
}

// PlaceClueEdition puts the challenge cid (ClueRule of the attempts) in the challenges tree, its
// edition (ClueSpec, ClueBlock, ClueLines of the words and the extra lines) in the edition root,
// and makes the directory OutRel (empty but for a placeholder file).
func (tr *Tree) PlaceClueEdition(cid string, attempts int, words, extra []string) {
	tr.T.Helper()
	tr.Put(ChallengesRel+"/"+cid+"/falco-rule.yaml", ClueRule(attempts))
	dir := EditionRootRel + "/" + cid + "/"
	tr.Put(dir+edition.SpecFileName, ClueSpec(words))
	tr.Put(dir+edition.TemplateDirName+"/a.log", ClueBlock(len(words)))
	tr.Put(dir+edition.TemplateDirName+"/b.log", ClueLines(words, extra))
	tr.Put(OutRel+"/.keep", "")
}

// ClueSpec is the edition.yaml: the answer when (q1) with len(words) - 1 decoys and words[0] as its
// clue, the key (KeyVocab) and the time of each clue line, and the block over a.log.
func ClueSpec(words []string) string {
	n := len(words)
	var b strings.Builder
	fmt.Fprintf(&b, "version: 1\ntime:\n  base: \"2001-01-01T00:00:00Z\"\nslots:\n  - name: when\n    role: answer\n    question: q1\n    decoys: %d\n    window: {from: 0, to: 3600}\n    clues: [%q]\n", n-1, words[0])
	for j := range n {
		fmt.Fprintf(&b, "  - {name: k%d, role: filler, format: name, vocab: %s}\n", j, KeyVocab)
	}
	for j := range n {
		fmt.Fprintf(&b, "  - {name: c%d, role: filler, format: timestamp, window: {from: 3600, to: 7200}}\n", j)
	}
	fmt.Fprintf(&b, "blocks:\n  - {file: a.log, from: 1, to: %d}\n", n)
	return b.String()
}

// ClueBlock is a.log of a group of n lines.
func ClueBlock(n int) string {
	var b strings.Builder
	b.WriteString("at {{ctf:when}} seen key {{ctf:k0}}\n")
	for j := 1; j < n; j++ {
		fmt.Fprintf(&b, "at {{ctf:when-d%d}} seen key {{ctf:k%d}}\n", j, j)
	}
	return b.String()
}

// ClueLines is b.log: the clue line of each key, then the extra lines.
func ClueLines(words, extra []string) string {
	var b strings.Builder
	for j, w := range words {
		fmt.Fprintf(&b, "at {{ctf:c%d}} key {{ctf:k%d}} container %s proc daemon\n", j, j, w)
	}
	for _, l := range extra {
		b.WriteString(l + "\n")
	}
	return b.String()
}
