package edition_test

// ADR-0056 E2 (e8), the address column (amendment 34, A7-x PR 4f; security-engineer's judgment of
// 2026-12-01: allowed on the condition of the group check), through Spec.CheckBlocksAndClues and
// Spec.CheckClueGroups on cluekind_test.go's edition with ONE clue (an address column is the
// one clue of its block): irregular addresses pass both, evenly spaced ones and an address column
// in a block of two clues are one violation of (e8), and an answer alone in its /24 is one
// violation of the groups; none names a word. This file goes with clueaddress.go. Every address is
// a placeholder.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// caOneClue is the edition with the clue lines' first clue column col (the answer's first) as its
// one clue: the second column holds one word on every line, so it is no clue column ((e4)). The
// group has as many lines as col (ckColumn's).
func caOneClue(t *testing.T, col []string) (*edition.Spec, []edition.BundleFile) {
	t.Helper()
	words := make([]string, len(col))
	for i, w := range col {
		words[i] = "container " + w + " proc daemon"
	}
	r := rsCheck(t, rsSpec(rsOpts{clues: fmt.Sprintf("[%q]", col[0]), lines: len(col)}), rsBlockOf(len(col)), rsClues(words, nil))
	return r.spec, r.tmpl
}

// caWantOne fails unless err is one violation of E2 that says want, at b.log and blocks[0], naming
// no word of col.
func caWantOne(t *testing.T, err error, col []string, want ...string) {
	t.Helper()
	vs := sbViolations(err)
	if len(vs) != 1 || vs[0].Rule != edition.RuleSpecQuestion || vs[0].File != "b.log" || vs[0].At != "blocks[0]" || vs[0].Line != 0 {
		t.Fatalf("E2 = %v; want one violation at b.log, blocks[0], no line", err)
	}
	for _, w := range want {
		if !strings.Contains(vs[0].Msg, w) {
			t.Errorf("the violation %q does not say %q", vs[0].Msg, w)
		}
	}
	ckNoWord(t, err, col)
}

func TestCheckBlocksAndClues_E8AddressColumn(t *testing.T) {
	// Irregular addresses all in one /24, and each in a /24 of its own (of one /16): E2 and the
	// groups accept both (every partition puts the words in one group or each in a group of its own).
	irregular := []string{"10.0.5.3", "10.0.5.77", "10.0.5.9", "10.0.5.143", "10.0.5.31"}
	for _, col := range [][]string{irregular, {"10.0.5.3", "10.0.6.77", "10.0.7.9", "10.0.9.143", "10.0.12.31"}} {
		spec, tmpl := caOneClue(t, col)
		if err := spec.CheckBlocksAndClues(rsCID, tmpl); err != nil {
			t.Errorf("E2 = %v; want a column of irregular addresses accepted", err)
		}
		if err := spec.CheckClueGroups(rsCID, rsQuestions(), tmpl); err != nil {
			t.Errorf("the groups = %v; want them accepted", err)
		}
	}

	stepped := []string{"10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40", "10.0.0.50"}
	spec, tmpl := caOneClue(t, stepped)
	caWantOne(t, spec.CheckBlocksAndClues(rsCID, tmpl), stepped, "(e8)", "IPv4 addresses", "evenly spaced")

	// (3') (amendment 36, A7-x PR 4g): six addresses evenly spaced (not neighbours: .15 and .33
	// among them) are refused; five pass. (a) passes both. No last octet is round (amendment 38).
	run := []string{"10.0.0.3", "10.0.0.12", "10.0.0.15", "10.0.0.23", "10.0.0.33", "10.0.0.34", "10.0.0.45", "10.0.0.56", "10.0.0.67", "10.0.0.77"}
	spec, tmpl = caOneClue(t, run)
	caWantOne(t, spec.CheckBlocksAndClues(rsCID, tmpl), run, "(e8) (3')", "IPv4 addresses", "six or more")
	five := []string{"10.0.0.3", "10.0.0.12", "10.0.0.15", "10.0.0.23", "10.0.0.33", "10.0.0.34", "10.0.0.45", "10.0.0.56", "10.0.0.77"}
	spec, tmpl = caOneClue(t, five)
	if err := spec.CheckBlocksAndClues(rsCID, tmpl); err != nil {
		t.Errorf("E2 = %v; want five addresses evenly spaced accepted ((3') refuses six)", err)
	}

	// Two clues (the fixture's second clue column, sh): refused whatever the addresses.
	twoClues := []string{"10.0.5.3", "10.0.5.77", "10.0.6.9", "10.0.6.140", "10.0.7.31"}
	err := ckE2(t, twoClues)
	caWantOne(t, err, twoClues, "(e8)", "more than one clue")

	// The answer alone in its /24, and the answer in the larger of two /24s (which the threshold of
	// 2 passed before amendment 37): E2's (e8) passes both, the groups refuse both.
	alone := []string{"10.0.9.77", "10.0.5.3", "10.0.5.77", "10.0.5.143", "10.0.5.201"}
	larger := []string{"10.0.5.3", "10.0.5.77", "10.0.5.143", "10.0.5.201", "10.0.9.77"}
	for _, col := range [][]string{alone, larger} {
		spec, tmpl = caOneClue(t, col)
		if err := spec.CheckBlocksAndClues(rsCID, tmpl); err != nil {
			t.Fatalf("E2 = %v; want (e8) to pass the column (the groups are another check)", err)
		}
		caWantOne(t, spec.CheckClueGroups(rsCID, rsQuestions(), tmpl), col, "(e8)", "groups", "neither in one group nor each in a group of its own")
	}

	// (r) (amendment 38, fix F-M3): one round last octet in the accepted column is one violation.
	round := []string{"10.0.5.3", "10.0.5.77", "10.0.5.9", "10.0.5.140", "10.0.5.31"}
	spec, tmpl = caOneClue(t, round)
	caWantOne(t, spec.CheckBlocksAndClues(rsCID, tmpl), round, "(e8)", "IPv4 addresses", "round octet")

	// No question of the answer slot: refused (fail-closed).
	spec, tmpl = caOneClue(t, irregular)
	caWantOne(t, spec.CheckClueGroups(rsCID, []catalog.Question{}, tmpl), irregular, "(e8)", "names no question")
}
