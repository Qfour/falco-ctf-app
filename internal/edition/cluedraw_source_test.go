package edition_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
)

// ADR-0056 amendment 36 (security-engineer's conditions, 2026-12-01 and 2026-12-02), held by
// reading the sources of the tool (4h): its core (cluedraw.go), its I/O (cluedrawio.go) and its
// two subcommands (cmd/scoreboard/editioncmd.go):
//
//   - no rank: the tool draws again only when E2 refuses a draw, never because of where the
//     answer's word is, how it ranks among the others, or how it looks. The core and the I/O name
//     no answer (the index of the answer's clue line, `answer`, or a function of E2 that takes it,
//     answerKindFault ...) and no rank, do not import sort, and call no function of slices that
//     sorts, searches a sorted slice or takes a minimum or a maximum. E2 itself (which reads the
//     answer for (e8) (4) and the groups) is called, and its refusal is the one reason to draw
//     again (clueDrawRedrawable);
//   - no salt out: the salt (and, in the I/O, the hex text, the digits and the buffer it is read
//     into) is used only where it is made, read, cleared, decoded or handed to the draw
//     (clueSecretUse's lists): never in a message, an error, a print or a value of another kind.
//     The core and the I/O print nothing (no os.Stdout, os.Stderr, fmt.Print*, log or log/slog),
//     and the subcommands print counts only (clueDrawPrintAllowed: the report's numbers and kinds,
//     and the error of their arguments).

const (
	clueDrawFile   = "internal/edition/cluedraw.go"
	clueDrawIOFile = "internal/edition/cluedrawio.go"
	clueCmdFile    = "cmd/scoreboard/editioncmd.go"
)

// clueDrawRankViolations judges the source of a file of the tool (path p); idents counts the
// identifiers it read.
func clueDrawRankViolations(p, src string) (out []string, idents int) {
	f, err := parser.ParseFile(token.NewFileSet(), p, src, 0)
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
	srcs := nonTestSources(t)
	for _, f := range []struct {
		p     string
		least int
	}{{clueDrawFile, 500}, {clueDrawIOFile, 200}} {
		src, ok := srcs[f.p]
		if !ok {
			t.Fatalf("%s is not among the sources", f.p)
		}
		if v, n := clueDrawRankViolations(f.p, src); len(v) != 0 || n < f.least {
			t.Errorf("%s: %v (%d identifiers read)", f.p, v, n)
		}
	}
	core, io := srcs[clueDrawFile], srcs[clueDrawIOFile]
	for _, m := range []struct{ name, p, src string }{
		{"the answer's clue line read", clueDrawFile, replaceOnce(t, core, "words, ok := clueColumnWords(bc, col)\n", "words, ok := clueColumnWords(bc, col)\n\t\t\t_ = bc.f.answer\n")},
		{"the values sorted", clueDrawFile, replaceOnce(t, core, "\t\tvals = append(vals, v)\n", "\t\tvals = append(vals, v)\n\t\tslices.Sort(vals)\n")},
		{"sort imported", clueDrawFile, replaceOnce(t, core, "\t\"slices\"\n", "\t\"slices\"\n\t\"sort\"\n")},
		{"E2's (4) called on its own", clueDrawFile, replaceOnce(t, core, "\tvar last error\n", "\tvar last error\n\t_ = answerKindFault(nil, 0)\n")},
		{"a rank of the drawn values", clueDrawFile, replaceOnce(t, core, "\tvar last error\n", "\tvar last error\n\trankOf := 0\n\t_ = rankOf\n")},
		{"the I/O reads the answer", clueDrawIOFile, replaceOnce(t, io, "\trep.Columns = drawn.columns\n", "\trep.Columns = drawn.columns\n\tanswerAt := 0\n\t_ = answerAt\n")},
		{"the I/O takes the largest draw", clueDrawIOFile, replaceOnce(t, io, "\trep.Draws = drawn.draws\n", "\trep.Draws = slices.Max([]int{drawn.draws})\n")},
	} {
		if v, _ := clueDrawRankViolations(m.p, m.src); len(v) == 0 {
			t.Errorf("%s: no violation was reported", m.name)
		}
	}
}

// clueSecretNames are, by file, the identifiers that hold the salt or a copy of it.
var clueSecretNames = map[string][]string{
	clueDrawFile:   {"salt"},
	clueDrawIOFile: {"salt", "text", "digits", "buf"},
	clueCmdFile:    {"salt"},
}

// clueSecretCallees are the calls a secret may be handed to (by the callee's name, pkg.Name for a
// package's function): made, read, encoded, decoded, cleared, measured, keyed or drawn with.
var clueSecretCallees = []string{
	"make", "len", "clear", "rand.Read", "hex.Encode", "hex.Decode", "io.ReadFull", "bytes.CutSuffix",
	"lowerHex", "writeFileAtomic", "hmac.New", "newClueStream", "drawClueEditions",
}

// clueSecretLiterals are the composite literals a secret may be a field of, and clueSecretReturns
// the functions that may return one.
var (
	clueSecretLiterals = []string{"clueStream"}
	clueSecretReturns  = []string{"readClueSalt"}
)

// clueCalleeName is the name of a call's function: the identifier, or pkg.Name of a selector on an
// identifier, or .Name of any other selector.
func clueCalleeName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if id, ok := f.X.(*ast.Ident); ok {
			return id.Name + "." + f.Sel.Name
		}
		return "." + f.Sel.Name
	}
	return ""
}

// clueSecretUse judges one use of a secret identifier (the last node of stack; fn the function it
// is in): "" when it is allowed, the reason otherwise. From the identifier up, an index, a slice, a
// selector, a parenthesis, an & or a * is looked through; then the first of these decides: a call
// (its function among clueSecretCallees), the left of an assignment, a declaration or a parameter,
// a field of a composite literal of clueSecretLiterals, a return in a function of
// clueSecretReturns. Anything else (a binary expression, a conversion, a call of another function,
// a return elsewhere, the right of an assignment) is a use that can carry the secret out.
func clueSecretUse(stack []ast.Node, fn string) string {
	for i := len(stack) - 2; i >= 0; i-- {
		child := stack[i+1]
		switch p := stack[i].(type) {
		case *ast.IndexExpr, *ast.SliceExpr, *ast.SelectorExpr, *ast.ParenExpr, *ast.StarExpr, *ast.KeyValueExpr:
			continue
		case *ast.UnaryExpr:
			if p.Op == token.AND {
				continue
			}
			return "used in a unary " + p.Op.String()
		case *ast.CallExpr:
			name := clueCalleeName(p.Fun)
			if child != p.Fun && slices.Contains(clueSecretCallees, name) {
				return ""
			}
			return "handed to " + name
		case *ast.AssignStmt:
			if slices.Contains(p.Lhs, child.(ast.Expr)) {
				return ""
			}
			return "assigned to another name"
		case *ast.ValueSpec:
			if id, ok := child.(*ast.Ident); ok && slices.Contains(p.Names, id) {
				return ""
			}
			return "assigned to another name"
		case *ast.Field:
			return ""
		case *ast.CompositeLit:
			if id, ok := p.Type.(*ast.Ident); ok && slices.Contains(clueSecretLiterals, id.Name) {
				return ""
			}
			return "a field of another literal"
		case *ast.ReturnStmt:
			if slices.Contains(clueSecretReturns, fn) {
				return ""
			}
			return "returned"
		case *ast.BinaryExpr:
			return "used in a binary expression"
		default:
			return "used where it is not made, read, cleared or drawn with"
		}
	}
	return "used at the top level"
}

// clueStreams are what the core and the I/O never use: a process's output streams and loggers.
var clueStreams = []string{"os.Stdout", "os.Stderr", "fmt.Print", "fmt.Printf", "fmt.Println", "log.", "slog."}

// clueDrawPrintAllowed are the identifiers an argument printed by the subcommands may hold (the
// writer aside): the report's counts and kinds, len, and an error's text.
var clueDrawPrintAllowed = []string{"rep", "c", "Draws", "Columns", "Block", "Word", "Kind", "Words", "Places", "len", "err", "Error"}

// clueDrawPrinters are the subcommands' functions whose prints are held to clueDrawPrintAllowed.
var clueDrawPrinters = []string{"runEditionClueSalt", "runEditionClueDraw"}

// clueSaltViolations judges the source of a file of the tool (path p): the uses of its secret
// identifiers, the streams of the core and the I/O, and the prints of the subcommands. secrets is
// how many uses of a secret it read, prints how many printed arguments.
func clueSaltViolations(p, src string) (out []string, secrets, prints int) {
	f, err := parser.ParseFile(token.NewFileSet(), p, src, 0)
	if err != nil {
		return []string{"does not parse: " + err.Error()}, 0, 0
	}
	if p != clueCmdFile {
		for _, imp := range f.Imports {
			if imp.Path.Value == `"log"` || imp.Path.Value == `"log/slog"` {
				out = append(out, p+": imports "+imp.Path.Value)
			}
		}
	}
	for _, d := range f.Decls {
		fn := ""
		if fd, ok := d.(*ast.FuncDecl); ok {
			fn = fd.Name.Name
		}
		var stack []ast.Node
		ast.Inspect(d, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			switch x := n.(type) {
			case *ast.Ident:
				if slices.Contains(clueSecretNames[p], x.Name) {
					secrets++
					if why := clueSecretUse(stack, fn); why != "" {
						out = append(out, p+": func "+fn+": "+x.Name+" "+why)
					}
				}
			case *ast.CallExpr:
				name := clueCalleeName(x.Fun)
				if p != clueCmdFile {
					for _, s := range clueStreams {
						if name == s || strings.HasSuffix(s, ".") && strings.HasPrefix(name, s) {
							out = append(out, p+": func "+fn+": calls "+name)
						}
					}
				}
				if p == clueCmdFile && slices.Contains(clueDrawPrinters, fn) && strings.HasPrefix(name, "fmt.Fprint") {
					for _, a := range x.Args[1:] {
						prints++
						ast.Inspect(a, func(m ast.Node) bool {
							if id, ok := m.(*ast.Ident); ok && !slices.Contains(clueDrawPrintAllowed, id.Name) {
								out = append(out, p+": func "+fn+": prints "+id.Name)
							}
							return true
						})
					}
				}
			case *ast.SelectorExpr:
				if name := clueCalleeName(x); p != clueCmdFile && (name == "os.Stdout" || name == "os.Stderr") {
					out = append(out, p+": func "+fn+": names "+name)
				}
			}
			return true
		})
	}
	return out, secrets, prints
}

func TestClueDrawNeverPutsTheSaltOut(t *testing.T) {
	srcs := nonTestSources(t)
	total, printed := 0, 0
	for _, p := range []string{clueDrawFile, clueDrawIOFile, clueCmdFile} {
		src, ok := srcs[p]
		if !ok {
			t.Fatalf("%s is not among the sources", p)
		}
		v, n, pr := clueSaltViolations(p, src)
		for _, s := range v {
			t.Error(s)
		}
		total, printed = total+n, printed+pr
	}
	// The positive side: the scan reads the salt's uses and the subcommands' prints.
	if total < 20 || printed < 8 {
		t.Fatalf("the scan read %d uses of a secret and %d printed arguments: it does not see the tool", total, printed)
	}
	core, io, cmd := srcs[clueDrawFile], srcs[clueDrawIOFile], srcs[clueCmdFile]
	for _, m := range []struct{ name, p, src string }{
		{"the salt in an error of the I/O", clueDrawIOFile, replaceOnce(t, io, `inputErr(what + "is not lower-case hex digits")`, `inputErr(what + string(digits))`)},
		{"the salt printed by the I/O", clueDrawIOFile, replaceOnce(t, io, "\tclear(salt)\n\trep.Draws", "\tfmt.Println(salt)\n\tclear(salt)\n\trep.Draws")},
		{"the salt kept in another name", clueDrawIOFile, replaceOnce(t, io, "\tclear(salt)\n\trep.Draws", "\tkept := salt\n\t_ = kept\n\tclear(salt)\n\trep.Draws")},
		{"the salt returned by the draw", clueDrawIOFile, replaceOnce(t, io, "\t\treturn rep, err\n\t}\n\tif err := writeTreeAtomic", "\t\treturn rep, errors.New(hex.EncodeToString(salt))\n\t}\n\tif err := writeTreeAtomic")},
		{"the salt in a message of the core", clueDrawFile, replaceOnce(t, core, `inputErr(fmt.Sprintf("the salt is shorter than %d bytes", minClueDrawSalt))`, `inputErr(fmt.Sprintf("the salt %x is short", salt))`)},
		{"a logger in the core", clueDrawFile, replaceOnce(t, core, "\tvar last error\n", "\tvar last error\n\tlog.Print(cid)\n")},
		{"the core writes to stderr", clueDrawFile, replaceOnce(t, core, "\tvar last error\n", "\tvar last error\n\t_ = os.Stderr\n")},
		{"the subcommand prints the salt's path", clueCmdFile, replaceOnce(t, cmd, "rep.Draws, len(rep.Columns))", `rep.Draws, w.values["--salt-file"])`)},
		{"the subcommand prints the input", clueCmdFile, replaceOnce(t, cmd, `fmt.Fprintln(stdout, "ok clue-salt")`, `fmt.Fprintln(stdout, "ok clue-salt", args)`)},
	} {
		if v, _, _ := clueSaltViolations(m.p, m.src); len(v) == 0 {
			t.Errorf("%s: no violation was reported", m.name)
		}
	}
}
