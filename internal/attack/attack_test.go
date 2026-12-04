package attack

import (
	"errors"
	"strings"
	"testing"
)

// The embedded data parses, pins v19 (ADR-0024; a bump is a decision of its own, made with
// the data), and carries the record of where it came from (ADR-0057 D2: the header names the
// source and the retrieval).
func TestEnterprise_Parses(t *testing.T) {
	tbl, err := Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	if tbl.Version() != "19" {
		t.Errorf("version = %q, want 19 (ADR-0024)", tbl.Version())
	}
	for _, h := range []string{"\n# source: ", "\n# retrieved: ", "\n# verified: "} {
		if !strings.Contains(string(enterpriseTSV), h) {
			t.Errorf("enterprise.tsv has no header line %q", strings.TrimSpace(h))
		}
	}
	if len(tbl.Tactics()) == 0 {
		t.Fatal("no tactic")
	}
	// every excluded tactic is a column (Parse checks it; this is the real file)
	n := 0
	for _, tc := range tbl.Tactics() {
		if _, ok := tbl.Excluded(tc.ID); ok {
			n++
		}
	}
	if n == 0 {
		t.Fatal("excluded.tsv names no tactic: the real file was emptied")
	}
}

func TestTable_CheckAndDisplayName(t *testing.T) {
	tbl, err := Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.Check("Execution", "T1059.004"); err != nil {
		t.Errorf("Execution / T1059.004: %v", err)
	}
	for _, c := range []struct {
		tactic, id string
		want       error
	}{
		{"Defense Evasion", "T1564", ErrUnknownTactic}, // the pre-v19 name (ADR-0024)
		{"execution", "T1059.004", ErrUnknownTactic},   // the name is exact
		{"Execution", "T9999", ErrUnknownTechnique},
		{"Execution", "T1059.04", ErrUnknownTechnique},
		{"Discovery", "T1059.004", ErrNotInTactic},
	} {
		if err := tbl.Check(c.tactic, c.id); !errors.Is(err, c.want) {
			t.Errorf("Check(%q, %q) = %v, want %v", c.tactic, c.id, err, c.want)
		}
	}
	if got, _ := tbl.DisplayName("T1059.004"); got != "Command and Scripting Interpreter: Unix Shell" {
		t.Errorf("DisplayName(T1059.004) = %q", got)
	}
	if got, _ := tbl.DisplayName("T1613"); got != "Container and Resource Discovery" {
		t.Errorf("DisplayName(T1613) = %q", got)
	}
	if _, ok := tbl.DisplayName("T9999"); ok {
		t.Error("DisplayName of an unknown id is ok")
	}
}

const goodEnterprise = "# h\nversion\t19\ntactic\tTA0002\tExecution\ntactic\tTA0007\tDiscovery\n" +
	"technique\tT1059\tCommand and Scripting Interpreter\tTA0002\n" +
	"technique\tT1059.004\tUnix Shell\tTA0002\n"

const goodExcluded = "# h\nTA0007\tsome-reason\n"

func TestParse_Good(t *testing.T) {
	tbl, err := Parse([]byte(goodEnterprise), []byte(goodExcluded))
	if err != nil {
		t.Fatal(err)
	}
	if got := tbl.Tactics(); len(got) != 2 || got[0].Name != "Execution" || got[1].ID != "TA0007" {
		t.Errorf("tactics (order of the rows) = %v", got)
	}
	if k, ok := tbl.Excluded("TA0007"); !ok || k != "some-reason" {
		t.Errorf("Excluded(TA0007) = %q, %v", k, ok)
	}
	if _, ok := tbl.Excluded("TA0002"); ok {
		t.Error("TA0002 is not excluded")
	}
}

// Each broken file is refused for the reason named (the control above parses).
func TestParse_Refuses(t *testing.T) {
	edit := func(old, new string) string {
		if !strings.Contains(goodEnterprise, old) {
			t.Fatalf("the case edits %q, which the good file does not contain", old)
		}
		return strings.Replace(goodEnterprise, old, new, 1)
	}
	for _, c := range []struct {
		name, enterprise, excluded, want string
	}{
		{"no version row", edit("version\t19\n", ""), goodExcluded, "no version row"},
		{"two version rows", goodEnterprise + "version\t19\n", goodExcluded, "a second version row"},
		{"a version that is not a number", edit("version\t19", "version\tv19"), goodExcluded, "not a version number"},
		{"a tactic id outside the grammar", edit("TA0002\tExecution", "TA02\tExecution"), goodExcluded, "does not match"},
		{"a tactic id twice", edit("TA0007\tDiscovery", "TA0002\tDiscovery"), goodExcluded, "tactic id \"TA0002\" twice"},
		{"a tactic name twice", edit("TA0007\tDiscovery", "TA0007\tExecution"), goodExcluded, "tactic name \"Execution\" twice"},
		{"a technique id outside the grammar", edit("T1059\tCommand", "T159\tCommand"), goodExcluded, "does not match"},
		{"a technique id twice", goodEnterprise + "technique\tT1059\tX\tTA0002\n", goodExcluded, "technique id \"T1059\" twice"},
		{"a technique in an unknown tactic", edit("Unix Shell\tTA0002", "Unix Shell\tTA0099"), goodExcluded, "has no tactic row"},
		{"a technique's tactic twice", edit("Unix Shell\tTA0002", "Unix Shell\tTA0002,TA0002"), goodExcluded, "twice"},
		{"a sub-technique without its parent", edit("technique\tT1059\tCommand and Scripting Interpreter\tTA0002\n", ""), goodExcluded, "no row for its parent"},
		{"a sub-technique outside its parent's tactics", edit("Unix Shell\tTA0002", "Unix Shell\tTA0007"), goodExcluded, "its parent \"T1059\" is not"},
		{"an unknown row kind", goodEnterprise + "subtechnique\tT1\tx\tTA0002\n", goodExcluded, "unknown row kind"},
		{"a field with a space around it", edit("\tExecution", "\tExecution "), goodExcluded, "a space around a field"},
		{"an empty field", edit("\tExecution", "\t"), goodExcluded, "an empty field"},
		{"a CR", edit("Execution\n", "Execution\r\n"), goodExcluded, "a CR"},
		{"too few fields", edit("\tTA0002\n", "\n"), goodExcluded, "has 4 fields"},
		{"excluded: an unknown tactic", goodEnterprise, "TA0099\tr\n", "not a tactic of enterprise.tsv"},
		{"excluded: a tactic twice", goodEnterprise, goodExcluded + "TA0007\tr\n", "twice"},
		{"excluded: a reasonKey with a space inside", goodEnterprise, "TA0007\tsome reason\n", "does not match"},
		{"excluded: a reasonKey with an upper-case letter", goodEnterprise, "TA0007\tReason\n", "does not match"},
		{"excluded: no reasonKey", goodEnterprise, "TA0007\n", "has 2 fields"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.enterprise), []byte(c.excluded))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
}
