package edition_test

// ADR-0056 E2 (e8) (amendment 34, A7-x PR 4f), V115, through Spec.CheckBlocksAndClues (the E2 the
// renderer and `edition check` both call): the synthetic two-step edition of rowsymmetry_test.go
// with the words of its first clue column (alpha's: alpha, beta, alpha, beta, gamma) replaced. The
// answer's word is declared as the clue (quoted in edition.yaml), so (e1) to (e7) hold and the one
// violation is (e8)'s. It names the rule, the check, the file of the clue lines and the block; no
// line and no word. The bounds of each check are cluekind_internal_test.go's; the address column is
// clueaddress_test.go's. Every value is a placeholder.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// ckColumn is the first len(col) lines of rsClueWords with the words of the first clue column
// replaced by col (5 words, the answer's first), and the edition.yaml of a group of as many lines
// that declares col[0] and sh as when's clues. E2 without the questions (CheckBlocksAndClues) and
// the groups (CheckClueGroups) do not read K, so the group keeps the 5 lines of the columns.
func ckColumn(col []string) (string, string) {
	words := make([]string, len(col))
	for i, c := range col {
		f := strings.Fields(rsClueWords[i])
		f[1] = c
		words[i] = strings.Join(f, " ")
	}
	return rsSpec(rsOpts{clues: fmt.Sprintf("[%q, sh]", col[0]), lines: len(col)}), rsClues(words, nil)
}

// ckE2 is E2 on the edition with the first clue column col.
func ckE2(t *testing.T, col []string) error {
	t.Helper()
	spec, clues := ckColumn(col)
	r := rsCheck(t, spec, rsBlockOf(len(col)), clues)
	return r.spec.CheckBlocksAndClues(rsCID, r.tmpl)
}

// ckNoWord fails if the error names a word of col.
func ckNoWord(t *testing.T, err error, col []string) {
	t.Helper()
	rsNoValue(t, err)
	if err == nil {
		return
	}
	for _, w := range col {
		if strings.Contains(err.Error(), w) {
			t.Errorf("the error names a word of the clue column (%s): %v", w, err)
		}
	}
}

// V115: one defect of each check, one violation of E2 that names (e8), its check, b.log (the clue
// lines' file) and blocks[0], and no line.
func TestCheckBlocksAndClues_E8Refusals(t *testing.T) {
	cases := []struct {
		name  string
		col   []string
		check string // a part of the message: the check
	}{
		{"(1) a time word (H:MM:SS)", []string{"alpha", "beta", "alpha", "17:20:59", "gamma"}, "(e8) (1)"},
		{"(1) H:MM inside a word", []string{"alpha", "beta", "alpha", "run-9:05", "gamma"}, "(e8) (1)"},
		{"(1) a date", []string{"alpha", "beta", "alpha", "2026-10-21", "gamma"}, "(e8) (1)"},
		{"(1) a time of RFC 3339 as the answer's word", []string{"2026-10-21T17:20:59Z", "beta", "alpha", "beta", "gamma"}, "(e8) (1)"},
		{"(2) a counter (proc-0017)", []string{"proc-0017", "proc-0018", "proc-0023", "proc-0031", "proc-0042"}, "(e8) (2)"},
		{"(2) sizes with a unit", []string{"4.2K", "17M", "880K", "1.5G", "12K"}, "(e8) (2)"},
		{"(3) short hex ids", []string{"a3f9c1", "0b7e2d", "f41c8a", "9d2b6e", "c07f3a"}, "fewer than 8"},
		{"(3) stepped hex ids", []string{"0a1b2c3d4e5f", "1a2b3c4d5e6f", "2a3b4c5d6e7f", "3a4b5c6d7e8f", "4a5b6c7d8e9f"}, "evenly spaced"},
		{"(1) ISO 8601's basic form", []string{"alpha", "beta", "alpha", "20261021T172059Z", "gamma"}, "(e8) (1)"},
		{"the words do not differ (a word is the shared prefix alone)", []string{"node", "node-a", "node-b", "node-c", "node-d"}, "do not differ"},
		{"(3) the decoys stepped, the answer off the step", []string{"7c1e9a04b3d2", "0a1b2c3d4e5f", "1a2b3c4d5e6f", "2a3b4c5d6e7f", "3a4b5c6d7e8f"}, "once one of them is left out"},
		{"(4) the answer's word alone a number among hex ids", []string{"123412341234", "e52b8f0d6a17", "3a9d04c7e1f5", "b06f3e2a9d84", "48e7c1b5f02a"}, "(e8) (4)"},
		{"(4) the answer's word alone hex among names", []string{"cafe", "beta", "alpha", "beta", "gamma"}, "(e8) (4)"},
		// (3') (amendment 36, A7-x PR 4g): 0, 1, 2, 6 and 13 times 0x10000001 above a base, so
		// exactly two pairs one step apart, and (3) passes.
		{"(3') three hex ids evenly spaced among five", []string{"2b5c7d90", "3b5c7d91", "4b5c7d92", "8b5c7d96", "fb5c7d9d"}, "(e8) (3'), the step of the integers"},
		{"(3') a stair written digit by digit (its integers carry)", []string{"24c9e1ba", "54c9e1bd", "84c9e1b0", "c4c9e1b7", "e4c9e1b2"}, "(e8) (3'), the step of the digits"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ckE2(t, c.col)
			vs := sbViolations(err)
			if len(vs) != 1 || vs[0].Rule != edition.RuleSpecQuestion || !strings.Contains(vs[0].Msg, "(e8)") || !strings.Contains(vs[0].Msg, c.check) {
				t.Fatalf("E2 = %v; want one violation of (e8) that says %q", err, c.check)
			}
			if v := vs[0]; v.File != "b.log" || v.Line != 0 || v.At != "blocks[0]" {
				t.Errorf("the violation is at file %q line %d %q; want b.log, no line, blocks[0]", v.File, v.Line, v.At)
			}
			ckNoWord(t, err, c.col)
		})
	}
}

// V115's green cases: clue columns of identifiers with no order and no size.
func TestCheckBlocksAndClues_E8Accepts(t *testing.T) {
	cases := []struct {
		name string
		col  []string
	}{
		{"names (the fixture's column)", []string{"alpha", "beta", "alpha", "beta", "gamma"}},
		{"random hex ids of 12 digits", []string{"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "b06f3e2a9d84", "48e7c1b5f02a"}},
		{"random hex ids, a decoy's of digits only", []string{"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "123412341234", "48e7c1b5f02a"}},
		{"UUID v4", []string{"f47ac10b-58cc-4372-a567-0e02b2c3d479", "9b2e6d1a-3c4f-4a8b-9e7d-2f1c5b6a8e03", "1c8e4f2a-6b9d-4e3c-8a7f-5d2b0e9c1a46", "6d3a9b7e-1f2c-4c5d-b8e6-7a0f3c2d9b51", "b5f02c8d-9e4a-4b1f-a3c6-8d7e1f0a2c94"}},
		{"(3') every distance held by one pair (hex ids of 8 digits)", []string{"17e3a9d2", "37e3a9d7", "67e3a9d1", "a7e3a9dc", "d7e3a9d4"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := ckE2(t, c.col); err != nil {
				t.Errorf("E2 = %v; want the edition accepted", err)
			}
		})
	}
}

// ckGroups is the part of (e8) that takes the questions (Spec.CheckClueGroups) on the edition with
// the first clue column col, for a question of the given attempts; E2 without the questions
// (CheckBlocksAndClues) must pass the column, so a refusal is the threshold's.
func ckGroups(t *testing.T, col []string, attempts int) error {
	t.Helper()
	spec, clues := ckColumn(col)
	r := rsCheckOf(t, rsQuestionsOf(attempts), spec, rsBlockOf(len(col)), clues)
	if err := r.spec.CheckBlocksAndClues(rsCID, r.tmpl); err != nil {
		t.Fatalf("E2 = %v; want (e8) without the questions to pass the column", err)
	}
	return r.spec.CheckClueGroups(rsCID, rsQuestionsOf(attempts), r.tmpl)
}

// (e8) (4) with the question (amendment 37, narrowing the MED of security's review of the diff of
// PR 710): a clue column of two kinds or more is one violation, whatever the attempts and
// whichever kind the answer is of (3 hex ids and 2 names, the answer hex, was accepted with one
// attempt before); a column of one kind is accepted. The second clue column (sh, init, cron) is of
// one kind.
func TestCheckClueGroups_E8MixedKinds(t *testing.T) {
	three := []string{"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "nginx", "sshd"}
	four := []string{"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "b06f3e2a9d84", "nginx"}
	for _, attempts := range []int{1, 2} {
		caWantOne(t, ckGroups(t, three, attempts), three, "(e8) (4)", "two kinds")
		caWantOne(t, ckGroups(t, four, attempts), four, "(e8) (4)", "two kinds")
	}
	hex := []string{"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "b06f3e2a9d84", "48e7c1b5f02a"}
	if err := ckGroups(t, hex, 2); err != nil {
		t.Errorf("a column of one kind (hex ids): %v; want it accepted", err)
	}
}

// V115 on the real tree: every investigate challenge with blocks holds to E2, (e8) with it (50's
// clue columns are random hex ids of 12 digits; 51 joins when PR 6 gives it blocks). The golden
// render of the practice editions calls the same E2, so a refusal fails it too.
func TestCheckBlocksAndClues_E8TheRealTreeHolds(t *testing.T) {
	blocked := 0
	for _, c := range rpRealInputs(t) {
		if len(c.spec.Blocks) == 0 {
			continue
		}
		blocked++
		if err := c.spec.CheckBlocksAndClues(c.id, c.tmpl); err != nil {
			t.Errorf("%s: E2 = %v; want its practice edition accepted", c.id, err)
		}
		if err := c.spec.CheckClueGroups(c.id, c.qs, c.tmpl); err != nil {
			t.Errorf("%s: the groups of (e8)'s clue columns = %v; want its practice edition accepted", c.id, err)
		}
	}
	if blocked == 0 {
		t.Fatal("no investigate challenge of the real tree has a block: (e8) is asked of nothing")
	}
}
