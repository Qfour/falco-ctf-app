package edition_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"
)

// ADR-0056 E2 (e8) (amendment 34, A7-x PR 4f; the LOW of security's review of the diff of PR 710),
// fixed by reading the source of cmd/ and internal/: the part of (e8) that needs the questions
// (CheckClueGroups: an address column's groups, and (4) the answer's kind at 2 x attempts) is not in
// CheckBlocksAndClues, so every function that holds an edition to E2 must call both. Every non-test
// function that calls CheckBlocksAndClues calls CheckClueGroups in its own body too, but the ones
// named in cluegroupsExempt: blockSpreadOf, which reads the blocks for B7 after the gates of E2 (it
// refuses to run on a refused edition, and has no questions). An exemption that no longer calls
// CheckBlocksAndClues is reported (the list does not outlive its reason).
//
// The calls are matched by name (a selector's last name or an identifier): there is no type
// information in a parse, and no other function of these trees has either name.

// cluegroupsExempt are the functions that call CheckBlocksAndClues and need not call
// CheckClueGroups, with the reason.
var cluegroupsExempt = map[string]string{
	"blockSpreadOf": "B7 reads the blocks after E2's gates; it has no questions",
}

// cluegroupsMinCallers is the number of functions that hold an edition to E2 and must call both
// (render, readRows, checkEditions, RenderEvent): fewer means the scan sees less than it should.
const cluegroupsMinCallers = 4

// cluegroupsViolations judges the sources (path -> text).
func cluegroupsViolations(srcs map[string]string) []string {
	var out []string
	callers := 0
	exemptSeen := map[string]bool{}
	paths := make([]string, 0, len(srcs))
	for p := range srcs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		f, err := parser.ParseFile(token.NewFileSet(), p, srcs[p], 0)
		if err != nil {
			out = append(out, p+": does not parse: "+err.Error())
			continue
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			calls := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if x, ok := n.(*ast.CallExpr); ok {
					switch fun := x.Fun.(type) {
					case *ast.Ident:
						calls[fun.Name] = true
					case *ast.SelectorExpr:
						calls[fun.Sel.Name] = true
					}
				}
				return true
			})
			if !calls["CheckBlocksAndClues"] {
				continue
			}
			name := fd.Name.Name
			if _, ok := cluegroupsExempt[name]; ok {
				exemptSeen[name] = true
				continue
			}
			callers++
			if !calls["CheckClueGroups"] {
				out = append(out, p+": "+name+" calls CheckBlocksAndClues but not CheckClueGroups (E2 (e8)'s groups and (4) at 2 x attempts would not be asked)")
			}
		}
	}
	if callers < cluegroupsMinCallers {
		out = append(out, "the scan found "+strconv.Itoa(callers)+" function(s) that call CheckBlocksAndClues, want at least "+strconv.Itoa(cluegroupsMinCallers))
	}
	for name := range cluegroupsExempt {
		if !exemptSeen[name] {
			out = append(out, "the exemption "+name+" calls CheckBlocksAndClues nowhere: take it off the list")
		}
	}
	return out
}

func TestCheckBlocksAndCluesIsCalledBesideTheGroups(t *testing.T) {
	srcs := nonTestSources(t)
	for _, v := range cluegroupsViolations(srcs) {
		t.Error(v)
	}

	// The scan itself: copies of the real sources with one change each.
	cases := []struct{ name, path, old, repl string }{
		{"the renderer does not ask the groups", "internal/edition/render.go", "in.Spec.CheckClueGroups(", "in.Spec.CheckQuestions("},
		{"readRows does not ask the groups", "internal/edition/rowindex.go", "s.CheckClueGroups(cid, qs, template)", "s.CheckQuestions(cid, qs)"},
		{"edition check does not ask the groups", "internal/edition/checkevent.go", "spec.CheckClueGroups(cid, scope[cid], ed.template),", "spec.CheckQuestions(cid, scope[cid]),"},
		{"edition render does not ask the groups", "internal/edition/eventrender.go", "spec.CheckClueGroups(cid, scope[cid], ed.template),", "spec.CheckQuestions(cid, scope[cid]),"},
		{"the exemption no longer calls E2", "internal/edition/spreadblock.go", "spec.CheckBlocksAndClues(cid, template)", "error(nil)"},
	}
	for _, c := range cases {
		src, ok := srcs[c.path]
		if !ok {
			t.Fatalf("%s is not there", c.path)
		}
		mutated := make(map[string]string, len(srcs))
		for p, s := range srcs {
			mutated[p] = s
		}
		mutated[c.path] = replaceOnce(t, src, c.old, c.repl)
		if v := cluegroupsViolations(mutated); len(v) == 0 {
			t.Errorf("%s: no violation was reported", c.name)
		}
	}
	if v := cluegroupsViolations(map[string]string{"internal/edition/x.go": "package edition\n\nfunc other() {}\n"}); len(v) == 0 {
		t.Error("sources with no caller of CheckBlocksAndClues were not reported")
	}
	if v := cluegroupsViolations(map[string]string{"internal/edition/x.go": "package edition\n\nfunc ("}); len(v) == 0 {
		t.Error("a file that does not parse was not reported")
	}
}
