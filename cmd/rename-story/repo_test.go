package main

import (
	"bytes"
	"regexp"
	"strconv"
	"testing"
)

// minScanned is a floor on the number of files the check reads in the repository: far
// fewer means the scope rows or the root moved, and a check that reads a handful of files
// proves little (ADR-0057 V2: an empty extraction fails, and so does a near-empty one).
const minScanned = 300

// TestRepository_NoOldWordInTheCodePaths is ADR-0057 V2 and V3 on the repository: in the code
// paths (rename-map.tsv's scope rows) the old word is left nowhere, in no spelling and no
// path, outside the keep rows of the stop mechanisms; the map's path rows move nothing and
// its word rows rewrite nothing (running the tool again changes nothing); and every keep row
// still matches its literal (a stop mechanism that lost its old name fails here). The
// mutations of the check (one word added, a path, a stale keep, an empty scope) are the
// synthetic trees of TestCheck.
func TestRepository_NoOldWordInTheCodePaths(t *testing.T) {
	m := realMap(t)
	if len(m.keeps) == 0 {
		t.Fatal("rename-map.tsv has no keep row: the stop mechanisms of S4f name the old names, and each is a keep row")
	}
	var out, errb bytes.Buffer
	code := runCheck("../..", m, &out, &errb)
	if code != exitOK {
		t.Fatalf("rename-story --mode check on the repository: exit %d\n%s%s", code, out.String(), errb.String())
	}
	match := regexp.MustCompile(`(?m)^total\tscanned=([0-9]+)\tfailures=0$`).FindStringSubmatch(out.String())
	if match == nil {
		t.Fatalf("no total line in the check's output:\n%s", out.String())
	}
	if n, _ := strconv.Atoi(match[1]); n < minScanned {
		t.Fatalf("the check read %d file(s) in the repository, want at least %d: the scope rows or the root moved", n, minScanned)
	}
}
