package edition_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// ADR-0056 amendment 36 (security-engineer's condition, 2026-12-01): the tool (4h) draws again only
// when E2 refuses a draw, never because of where the answer's word is, how it ranks among the
// others, or how it looks. Held by reading cluedraw.go: it names no answer (the index of the
// answer's clue line, `answer`, or a function of E2 that takes it, answerKindFault ...) and no rank,
// does not import sort, and calls no function of slices that sorts, searches a sorted slice or
// takes a minimum or a maximum. E2 itself (which reads the answer for (e8) (4) and the groups) is
// called, and its refusal is the one reason to draw again (clueDrawRedrawable).

const clueDrawFile = "internal/edition/cluedraw.go"

// clueDrawRankViolations judges the source of cluedraw.go; idents counts the identifiers it read.
func clueDrawRankViolations(src string) (out []string, idents int) {
	f, err := parser.ParseFile(token.NewFileSet(), clueDrawFile, src, 0)
	if err != nil {
		return []string{"does not parse: " + err.Error()}, 0
	}
	for _, imp := range f.Imports {
		if imp.Path.Value == `"sort"` {
			out = append(out, "imports sort")
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			idents++
			if strings.HasPrefix(x.Name, "answer") || strings.Contains(strings.ToLower(x.Name), "rank") {
				out = append(out, "names "+x.Name)
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "slices" {
				for _, p := range []string{"Sort", "IsSorted", "BinarySearch", "Min", "Max"} {
					if strings.HasPrefix(x.Sel.Name, p) {
						out = append(out, "calls slices."+x.Sel.Name)
					}
				}
			}
		}
		return true
	})
	return out, idents
}

func TestClueDrawHasNoPathThatLooksAtTheAnswerOrARank(t *testing.T) {
	src, ok := nonTestSources(t)[clueDrawFile]
	if !ok {
		t.Fatalf("%s is not among the sources", clueDrawFile)
	}
	if v, n := clueDrawRankViolations(src); len(v) != 0 || n < 500 {
		t.Fatalf("%s: %v (%d identifiers read)", clueDrawFile, v, n)
	}
	for name, mutated := range map[string]string{
		"the answer's clue line read": replaceOnce(t, src, "words, ok := clueColumnWords(bc, col)\n", "words, ok := clueColumnWords(bc, col)\n\t\t\t_ = bc.f.answer\n"),
		"the values sorted":           replaceOnce(t, src, "\t\tvals = append(vals, v)\n", "\t\tvals = append(vals, v)\n\t\tslices.Sort(vals)\n"),
		"sort imported":               replaceOnce(t, src, "\t\"slices\"\n", "\t\"slices\"\n\t\"sort\"\n"),
		"E2's (4) called on its own":  replaceOnce(t, src, "\tvar last error\n", "\tvar last error\n\t_ = answerKindFault(nil, 0)\n"),
		"a rank of the drawn values":  replaceOnce(t, src, "\tvar last error\n", "\tvar last error\n\trankOf := 0\n\t_ = rankOf\n"),
	} {
		if v, _ := clueDrawRankViolations(mutated); len(v) == 0 {
			t.Errorf("%s: no violation was reported", name)
		}
	}
}
