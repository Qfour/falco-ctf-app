package scoreboard_test

// ADR-0057 V-C9-5 (S7a): the single entry of the unranked lane, fixed by reading the
// sources (non-test .go files under cmd/ and internal/, testdata skipped).
//
//  1. The Store handle. scoring.OpenUnrankedStore / UnrankedStore / NewUnranked /
//     UnrankedDBFile are named outside package scoring only by cmd/scoreboard/unranked.go
//     (it opens the file and builds the lane); the type scoring.Unranked only by the files
//     that wire or route it (laneNameFiles). Inside package scoring, the names and the
//     selector `.st` (the lane's store field) are in unranked.go only. The literal
//     "unranked.db" is written once, there.
//  2. No handle leaves the lane. *UnrankedStore's exported methods are Close and
//     SolvedCount; *Unranked and *UnrankedStore have no exported field and no exported
//     method that returns a store, a Grader, an UnrankedStore or a store port.
//  3. The ranked readers do not hold the lane. In internal/scoreboard/api, the closure of
//     the ranked readers (state, buildState, computeLeaderboard, userMe, journey,
//     missionDetail, missionQuestions and every method or function they call, however
//     deep) never names the handler's lane fields (.unranked, .unrankedJourneys). The
//     functions that do name them are a closed list per package (laneFieldFuncs): the
//     routing helpers and the write routes. internal/scoreboard/metrics (the ranked
//     families) and internal/board import neither scoring nor store.
//  4. The lane is held under known names only. Rule 3 finds the lane by the names of its
//     fields, so in each file of laneTypeFiles a value of the lane's types (scoring.Unranked,
//     scoring.UnrankedStore, or a type of the file that embeds, aliases or points to one) is
//     held only under the names laneHolderNames lists: a struct field or package variable of
//     such a type, such a type itself, and a field a function stores a lane value in (an
//     assignment to x.<name> or a composite literal's <name>: key; laneKeyNames are allowed as
//     a key only). Matched by type, not by name, so a field of another name (lane2) or a
//     second store in WithUnranked is red. A lane value put in an interface-typed field by a
//     function's result, a method value, a closure, a positional literal or an argument to
//     another package is not followed.
//
// Every rule is also run on copies of the real sources with one violation each, which must
// be red.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	udScoringImport = "github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	udStoreImport   = "github.com/Qfour/falco-ctf-app/internal/store"
	udDefiner       = "internal/scoreboard/scoring/unranked.go"
	udScoringDir    = "internal/scoreboard/scoring/"
	udAPIDir        = "internal/scoreboard/api/"
)

// laneNameFiles: the files outside package scoring that may name each name of the lane's
// API (as scoring.<name>). A name of the lane not listed here may not be named at all.
var laneNameFiles = map[string][]string{
	"OpenUnrankedStore": {"cmd/scoreboard/unranked.go"},
	"UnrankedStore":     {"cmd/scoreboard/unranked.go"},
	"NewUnranked":       {"cmd/scoreboard/unranked.go"},
	"UnrankedDBFile":    {"cmd/scoreboard/unranked.go"},
	"Unranked":          laneTypeFiles,
	"UnrankedProgress":  {},
	// ingest.go (fix B-L2): an event whose lane closed after laneFor picked it goes to the
	// ranked lane, by this error.
	"ErrUnrankedClosed": {"internal/scoreboard/api/unranked.go", "internal/scoreboard/api/answer.go", "internal/scoreboard/ingest/ingest.go"},
}

// laneTypeFiles are the files that wire or route the lane (the type scoring.Unranked).
var laneTypeFiles = []string{
	"cmd/scoreboard/unranked.go",
	"internal/scoreboard/server.go",
	"internal/scoreboard/ingest/ingest.go",
	"internal/scoreboard/api/api.go",
	"internal/scoreboard/api/unranked.go",
}

// laneFields are the handler fields that hold the lane (api, ingest, scoreboard).
// unrankedRules (S7c) is the lane's rule excerpts.
var laneFields = []string{"unranked", "unrankedJourneys", "unrankedRules", "unrankedSweeper"}

// laneHolderNames: per file of laneTypeFiles (rule 4), the names under which it may hold a
// value of the lane's types. The handlers hold it under laneFields, the names rule 3 looks
// for; cmd (which opens the lane) in its own struct, whose fields are not a handler's. ingest
// embeds the lane in unrankedFires (laneFor's answer for an open lane).
var laneHolderNames = map[string][]string{
	"cmd/scoreboard/unranked.go":           {"lane", "store"},
	"internal/scoreboard/server.go":        laneFields,
	"internal/scoreboard/ingest/ingest.go": append(slices.Clone(laneFields), "unrankedFires"),
	"internal/scoreboard/api/api.go":       laneFields,
	"internal/scoreboard/api/unranked.go":  laneFields,
}

// laneKeyNames: per file, the names a lane value may have as a composite literal's key only
// (rule 4): laneRows hands the lane to the one detail projection as that projection's reads
// (S7c), detailSource{reads: ...}; an assignment to x.reads, or a field of the lane's type
// named reads, is not allowed by it.
var laneKeyNames = map[string][]string{"internal/scoreboard/api/unranked.go": {"reads"}}

// udHolder is a name a file holds a lane value under (rule 4); key when it is a composite
// literal's key.
type udHolder struct {
	name string
	key  bool
}

// laneFieldFuncs: per directory, the functions that may name a lane field. Exact for api
// (both ways: a listed function that no longer names one is stale), a ceiling elsewhere.
var laneFieldFuncs = map[string][]string{
	udAPIDir:                      apiLaneFuncs,
	"internal/scoreboard/ingest/": {"WithUnranked", "laneFor"},
	"internal/scoreboard/":        {"WithUnranked", "NewHandler", "UnrankedSweeper"},
}

// apiLaneFuncs are the api functions that name a lane field: the routing helpers of
// unranked.go, the write routes that use the lane directly, laneRows (S7b: the journey's
// rows of the lane; S7c: and the detail of an open lane's challenge) and setStepCheckOf
// (S7c: the step check's write, the same shape as recordHintView / resetDirtyOf).
var apiLaneFuncs = []string{
	"WithUnranked", "resolve", "journeyOf", "hintViewsOf", "recordHintView", "resetDirtyOf",
	"resetUnranked", "unrankedEvade", "claimedUnranked", "submitUnranked", "exfilUnranked",
	"submitAnswer", "reset", "laneRows", "setStepCheckOf",
}

// rankedReaders are the api functions that answer the ranking, state and progress, and
// GET /api/story's (the same body for every caller: it never holds a seat's lane).
// rankedJourney is the journey's ranked projection (S7b); rankedDetailSource the ranked
// lane's input of the one detail projection, missionDetail (S7c: laneRows hands it the
// lane's input instead, so missionDetail itself reads no catalog and no Store).
var rankedReaders = []string{"state", "buildState", "computeLeaderboard", "userMe", "journey", "rankedJourney", "rankedDetailSource", "missionDetail", "missionQuestions", "getStory"}

// readerLaneExits: a ranked reader that may reach the lane through the named functions only
// (they are not walked from it). journey (the route) adds the lane's rows, laneRows, to the
// ranked projection, rankedJourney, which is a reader of its own with no exit, so the lane
// cannot reach the ranked values through it.
var readerLaneExits = map[string][]string{"journey": {"laneRows"}}

// leakTypes are result types an exported method of the lane must not return.
var leakTypes = []string{"store.Store", "Grader", "UnrankedStore", "ScoreStore", "AnswerStore", "store.Snapshot"}

func udSources(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..")
	files := map[string]string{}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = string(b)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) < 100 {
		t.Fatalf("read only %d non-test .go files: the walk is not seeing the tree", len(files))
	}
	return files
}

// udFunc is what the scan knows of one function declaration: whether it names a lane
// field (.unranked, ...), and the methods it calls on its receiver and the package
// functions it calls bare.
type udFunc struct {
	fields  bool
	callees []string
}

// udFile is what the scan knows of one file: the lane names it names as scoring.<name>
// (qualified) and bare (package scoring only), whether it uses the selector .st, its
// "unranked.db" literals, its imports, its functions, and the exported methods and fields
// of Unranked / UnrankedStore it declares.
type udFile struct {
	qualified map[string]bool
	bare      map[string]bool
	stSel     bool
	literals  int
	imports   []string
	funcs     map[string]*udFunc
	methods   []udMethod
	exported  []string
	holders   []udHolder
}

type udMethod struct {
	recv, name string
	results    []string
}

func udExprString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return udExprString(x.X)
	case *ast.SelectorExpr:
		return udExprString(x.X) + "." + x.Sel.Name
	case *ast.ArrayType:
		return udExprString(x.Elt)
	case *ast.MapType:
		return udExprString(x.Key) + "," + udExprString(x.Value)
	}
	return ""
}

func udParse(t *testing.T, name, src string) udFile {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	out := udFile{qualified: map[string]bool{}, bare: map[string]bool{}, funcs: map[string]*udFunc{}}
	scoringLocal := ""
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		out.imports = append(out.imports, p)
		if p == udScoringImport {
			scoringLocal = "scoring"
			if imp.Name != nil {
				scoringLocal = imp.Name.Name
			}
		}
	}
	inScoring := strings.HasPrefix(name, udScoringDir) && !strings.Contains(strings.TrimPrefix(name, udScoringDir), "/")
	var cur *udFunc
	var recv string
	visit := func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING && x.Value == strconv.Quote("unranked.db") {
				out.literals++
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if scoringLocal != "" && id.Name == scoringLocal {
					if _, lane := laneNameFiles[x.Sel.Name]; lane {
						out.qualified[x.Sel.Name] = true
					}
				}
				if cur != nil && recv != "" && id.Name == recv {
					cur.callees = append(cur.callees, x.Sel.Name)
				}
			}
			if x.Sel.Name == "st" {
				out.stSel = true
			}
			if cur != nil && slices.Contains(laneFields, x.Sel.Name) {
				cur.fields = true
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && cur != nil {
				cur.callees = append(cur.callees, id.Name)
			}
		case *ast.Ident:
			if inScoring {
				if _, lane := laneNameFiles[x.Name]; lane {
					out.bare[x.Name] = true
				}
			}
		}
		return true
	}
	for _, d := range f.Decls {
		switch dd := d.(type) {
		case *ast.FuncDecl:
			cur, recv = &udFunc{}, ""
			if dd.Recv != nil && len(dd.Recv.List) == 1 {
				if len(dd.Recv.List[0].Names) == 1 {
					recv = dd.Recv.List[0].Names[0].Name
				}
				rt := udExprString(dd.Recv.List[0].Type)
				if (rt == "Unranked" || rt == "UnrankedStore") && dd.Name.IsExported() {
					m := udMethod{recv: rt, name: dd.Name.Name}
					if dd.Type.Results != nil {
						for _, r := range dd.Type.Results.List {
							m.results = append(m.results, udExprString(r.Type))
						}
					}
					out.methods = append(out.methods, m)
				}
			}
			if prev, ok := out.funcs[dd.Name.Name]; ok {
				cur = prev // a method and a function of the same name are one node
			}
			out.funcs[dd.Name.Name] = cur
			ast.Inspect(dd, visit)
			cur, recv = nil, ""
		case *ast.GenDecl:
			for _, s := range dd.Specs {
				if ts, ok := s.(*ast.TypeSpec); ok && (ts.Name.Name == "Unranked" || ts.Name.Name == "UnrankedStore") {
					if st, ok := ts.Type.(*ast.StructType); ok {
						for _, fl := range st.Fields.List {
							for _, n := range fl.Names {
								if n.IsExported() {
									out.exported = append(out.exported, ts.Name.Name+"."+n.Name)
								}
							}
						}
					}
				}
			}
			ast.Inspect(dd, visit)
		}
	}
	if scoringLocal != "" {
		out.holders = udHolders(f, scoringLocal)
	}
	return out
}

// udHolders lists the names under which a file that imports scoring (as scoringLocal) holds
// a value of the lane's types (rule 4): the named struct fields and the package variables
// whose type mentions scoring.Unranked, scoring.UnrankedStore or a lane type of the file (a
// struct of the file that embeds one, or any other type declaration whose type mentions one:
// an alias, a defined pointer; itself listed by its name), and the fields a function stores a
// lane value in (a composite literal's key marked so). A lane value is a parameter or local of
// such a type, a call of scoring.NewUnranked / OpenUnrankedStore, a lane field
// (x.<laneFields>), or a local assigned one of these.
func udHolders(f *ast.File, scoringLocal string) []udHolder {
	local := map[string]bool{}
	laneTyped := func(e ast.Expr) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == scoringLocal && (x.Sel.Name == "Unranked" || x.Sel.Name == "UnrankedStore") {
					found = true
				}
			case *ast.Ident:
				if local[x.Name] {
					found = true
				}
			}
			return !found
		})
		return found
	}
	var specs []*ast.TypeSpec
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok {
			for _, s := range gd.Specs {
				if ts, ok := s.(*ast.TypeSpec); ok {
					specs = append(specs, ts)
				}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, ts := range specs {
			if local[ts.Name.Name] {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				for _, fl := range st.Fields.List {
					if len(fl.Names) == 0 && laneTyped(fl.Type) {
						local[ts.Name.Name], changed = true, true
					}
				}
			} else if laneTyped(ts.Type) {
				local[ts.Name.Name], changed = true, true
			}
		}
	}
	var holders []udHolder
	for _, ts := range specs {
		if local[ts.Name.Name] {
			holders = append(holders, udHolder{name: ts.Name.Name})
		}
	}
	ctor := func(e ast.Expr) bool {
		c, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Name == scoringLocal && (sel.Sel.Name == "NewUnranked" || sel.Sel.Name == "OpenUnrankedStore")
	}
	for _, d := range f.Decls {
		switch dd := d.(type) {
		case *ast.GenDecl:
			if dd.Tok != token.VAR {
				continue
			}
			for _, s := range dd.Specs {
				vs := s.(*ast.ValueSpec)
				held := vs.Type != nil && laneTyped(vs.Type)
				for _, val := range vs.Values {
					held = held || ctor(val)
				}
				if held {
					for _, n := range vs.Names {
						holders = append(holders, udHolder{name: n.Name})
					}
				}
			}
		case *ast.FuncDecl:
			if dd.Body == nil {
				continue
			}
			vals := map[string]bool{}
			for _, fl := range dd.Type.Params.List {
				if laneTyped(fl.Type) {
					for _, n := range fl.Names {
						vals[n.Name] = true
					}
				}
			}
			laneValue := func(e ast.Expr) bool {
				switch x := e.(type) {
				case *ast.Ident:
					return vals[x.Name]
				case *ast.SelectorExpr:
					return slices.Contains(laneFields, x.Sel.Name)
				}
				return ctor(e)
			}
			ast.Inspect(dd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ValueSpec:
					if x.Type != nil && laneTyped(x.Type) {
						for _, nm := range x.Names {
							vals[nm.Name] = true
						}
					}
				case *ast.AssignStmt:
					if len(x.Rhs) == 1 && len(x.Lhs) > 1 && ctor(x.Rhs[0]) {
						if id, ok := x.Lhs[0].(*ast.Ident); ok {
							vals[id.Name] = true
						}
					}
					if len(x.Lhs) != len(x.Rhs) {
						break
					}
					for i, r := range x.Rhs {
						if !laneValue(r) {
							continue
						}
						switch l := x.Lhs[i].(type) {
						case *ast.Ident:
							vals[l.Name] = true
						case *ast.SelectorExpr:
							holders = append(holders, udHolder{name: l.Sel.Name})
						}
					}
				case *ast.KeyValueExpr:
					if k, ok := x.Key.(*ast.Ident); ok && laneValue(x.Value) {
						holders = append(holders, udHolder{name: k.Name, key: true})
					}
				}
				return true
			})
		}
	}
	for _, d := range f.Decls {
		ast.Inspect(d, func(n ast.Node) bool {
			if st, ok := n.(*ast.StructType); ok {
				for _, fl := range st.Fields.List {
					if laneTyped(fl.Type) {
						for _, nm := range fl.Names {
							holders = append(holders, udHolder{name: nm.Name})
						}
					}
				}
			}
			return true
		})
	}
	return holders
}

// udScan judges the files (slash path -> source) against the three rules of the header.
func udScan(t *testing.T, files map[string]string) []string {
	t.Helper()
	var v []string
	parsed := map[string]udFile{}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		parsed[p] = udParse(t, p, files[p])
	}
	// 1. the handle
	literals := 0
	for p, f := range parsed {
		literals += f.literals
		if f.literals > 0 && p != udDefiner {
			v = append(v, p+": writes the literal \"unranked.db\"; only "+udDefiner+" does (scoring.UnrankedDBFile)")
		}
		for name := range f.qualified {
			if !slices.Contains(laneNameFiles[name], p) {
				v = append(v, p+": names scoring."+name+"; laneNameFiles does not allow it there (V-C9-5)")
			}
		}
		if strings.HasPrefix(p, udScoringDir) && p != udDefiner {
			for name := range f.bare {
				v = append(v, p+": names "+name+" in package scoring; only "+udDefiner+" does")
			}
			if f.stSel {
				v = append(v, p+": uses the selector .st in package scoring (the lane's store field); only "+udDefiner+" does")
			}
		}
	}
	if literals != 1 {
		v = append(v, "the literal \"unranked.db\" is written "+strconv.Itoa(literals)+" time(s), want exactly 1 (in "+udDefiner+")")
	}
	// 2. no handle leaves the lane
	def, ok := parsed[udDefiner]
	if !ok {
		return append(v, udDefiner+" is not there")
	}
	var storeMethods []string
	for _, m := range def.methods {
		if m.recv == "UnrankedStore" {
			storeMethods = append(storeMethods, m.name)
		}
		for _, r := range m.results {
			for _, leak := range leakTypes {
				if r == leak || strings.HasSuffix(r, "."+leak) {
					v = append(v, udDefiner+": "+m.recv+"."+m.name+" returns "+r+": a handle to the lane's store or Grader leaves the lane")
				}
			}
		}
	}
	sort.Strings(storeMethods)
	if !slices.Equal(storeMethods, []string{"Close", "SolvedCount"}) {
		v = append(v, udDefiner+": UnrankedStore's exported methods are "+strings.Join(storeMethods, ", ")+", want Close and SolvedCount")
	}
	if len(def.methods) < 10 {
		v = append(v, udDefiner+": the scan found only "+strconv.Itoa(len(def.methods))+" exported methods of the lane: it is not seeing the file")
	}
	for _, e := range def.exported {
		v = append(v, udDefiner+": exported field "+e)
	}
	// 3. the ranked readers
	apiFuncs := map[string]*udFunc{}
	for p, f := range parsed {
		if strings.HasPrefix(p, udAPIDir) && !strings.Contains(strings.TrimPrefix(p, udAPIDir), "/") {
			for n, fn := range f.funcs {
				if prev, ok := apiFuncs[n]; ok {
					prev.fields = prev.fields || fn.fields
					prev.callees = append(prev.callees, fn.callees...)
					continue
				}
				c := *fn
				apiFuncs[n] = &c
			}
		}
	}
	for _, reader := range rankedReaders {
		if _, ok := apiFuncs[reader]; !ok {
			v = append(v, udAPIDir+": the ranked reader "+reader+" is not there: the closure check would pass on nothing")
			continue
		}
		seen := map[string]bool{}
		var walk func(n string, path []string)
		walk = func(n string, path []string) {
			fn, ok := apiFuncs[n]
			if !ok || seen[n] {
				return
			}
			seen[n] = true
			path = append(path, n)
			if fn.fields {
				v = append(v, udAPIDir+": the ranked reader's closure "+strings.Join(path, " -> ")+" names the lane (V-C9-5)")
			}
			for _, c := range fn.callees {
				if slices.Contains(readerLaneExits[reader], c) {
					continue
				}
				walk(c, path)
			}
		}
		walk(reader, nil)
	}
	for dir, allowed := range laneFieldFuncs {
		var got []string
		for p, f := range parsed {
			if !strings.HasPrefix(p, dir) || strings.Contains(strings.TrimPrefix(p, dir), "/") || !strings.HasSuffix(p, ".go") {
				continue
			}
			for n, fn := range f.funcs {
				if fn.fields {
					got = append(got, n)
				}
			}
		}
		sort.Strings(got)
		got = slices.Compact(got)
		for _, n := range got {
			if !slices.Contains(allowed, n) {
				v = append(v, dir+": "+n+" names a lane field; laneFieldFuncs does not allow it (V-C9-5)")
			}
		}
		if dir == udAPIDir {
			for _, n := range allowed {
				if !slices.Contains(got, n) {
					v = append(v, dir+": "+n+" is listed in laneFieldFuncs but names no lane field (stale list, or the scan is blind)")
				}
			}
		}
	}
	for p, f := range parsed {
		if strings.HasPrefix(p, "internal/scoreboard/metrics/") || strings.HasPrefix(p, "internal/board/") {
			for _, imp := range f.imports {
				if imp == udScoringImport || imp == udStoreImport {
					v = append(v, p+": imports "+imp+" (the ranked families and the board hold no scoring store)")
				}
			}
		}
	}
	// 4. the names the lane is held under
	if !slices.Equal(slices.Sorted(maps.Keys(laneHolderNames)), slices.Sorted(slices.Values(laneTypeFiles))) {
		v = append(v, "laneHolderNames does not list exactly the files of laneTypeFiles")
	}
	for _, p := range laneTypeFiles {
		f, ok := parsed[p]
		if !ok {
			v = append(v, p+": a file of laneTypeFiles is not there")
			continue
		}
		if len(f.holders) == 0 {
			v = append(v, p+": the scan found no holder of the lane in a file of laneTypeFiles: it is not seeing the file")
		}
		for _, h := range f.holders {
			if !slices.Contains(laneHolderNames[p], h.name) && !(h.key && slices.Contains(laneKeyNames[p], h.name)) {
				v = append(v, p+": holds a value of the lane's types as "+h.name+"; laneHolderNames does not allow it there (V-C9-5 rule 4: rule 3 finds the lane by its field names)")
			}
		}
	}
	return v
}

func TestUnrankedLane_SingleEntry(t *testing.T) {
	files := udSources(t)
	for _, v := range udScan(t, files) {
		t.Error(v)
	}

	mutate := func(path, old, repl string) map[string]string {
		t.Helper()
		src, ok := files[path]
		if !ok {
			t.Fatalf("%s is not there", path)
		}
		if strings.Count(src, old) != 1 {
			t.Fatalf("%s: %q occurs %d time(s), want 1", path, old, strings.Count(src, old))
		}
		out := maps.Clone(files)
		out[path] = strings.Replace(src, old, repl, 1)
		return out
	}
	add := func(path, src string) map[string]string {
		out := maps.Clone(files)
		out[path] = src
		return out
	}
	const api = udAPIDir + "api.go"
	cases := []struct {
		name  string
		files map[string]string
	}{
		{"the state reader names the lane", mutate(api,
			"func (h *Handler) state(w http.ResponseWriter, r *http.Request) {",
			"func (h *Handler) state(w http.ResponseWriter, r *http.Request) {\n\t_ = h.unranked")},
		{"a reader reaches the lane through a call", mutate(api,
			"func (h *Handler) missionDetail(src detailSource, user, cid, status, leadIn string, checkedSteps, openedHints []int) (map[string]any, error) {",
			"func (h *Handler) missionDetail(src detailSource, user, cid, status, leadIn string, checkedSteps, openedHints []int) (map[string]any, error) {\n\t_, _, _, _ = h.resolve(user, cid)")},
		{"the detail projection reads the lane's Store itself", mutate(api,
			"\texfilReceived := requireExfil && src.reads.HasExfilAny(user, cid)",
			"\texfilReceived := requireExfil && h.unranked.HasExfilAny(user, cid)")},
		{"the ranked detail source hands the lane's rule excerpts", mutate(api,
			"\trule, hasRule := h.falcoRules[cid]",
			"\trule, hasRule := h.unrankedRules[cid]")},
		{"the step check names the lane outside setStepCheckOf", mutate(api,
			"\tif err := h.setStepCheckOf(unranked, user, cid, idx, req.Checked, at); err != nil {",
			"\t_ = h.unranked\n\tif err := h.setStepCheckOf(unranked, user, cid, idx, req.Checked, at); err != nil {")},
		{"the journey's ranked projection names the lane", mutate(api,
			"func (h *Handler) rankedJourney(user, selectedMission string) (body map[string]any, missions []any, failed string, err error) {",
			"func (h *Handler) rankedJourney(user, selectedMission string) (body map[string]any, missions []any, failed string, err error) {\n\t_ = h.unranked")},
		{"the journey reaches the lane other than through laneRows", mutate(api,
			"\tbody[\"missions\"] = append(missions, lane...)",
			"\tbody[\"missions\"] = append(missions, lane...)\n\t_, _, _, _ = h.resolve(user, \"x\")")},
		{"the journey's ranked projection reaches laneRows", mutate(api,
			"\t\trow := h.story.rowOf(id)",
			"\t\trow := h.story.rowOf(id)\n\t\t_, _, _, _ = h.laneRows(user, \"\")")},
		{"GET /api/story names the lane", mutate(udAPIDir+"story.go",
			"\tif h.story == nil {",
			"\t_ = h.unranked\n\tif h.story == nil {")},
		{"the ingest handler names the lane outside laneFor", mutate("internal/scoreboard/ingest/ingest.go",
			"lane := h.laneFor(user)", "lane := h.laneFor(user)\n\t_ = h.unranked")},
		{"another package opens the lane's store", add("internal/scoreboard/view/x.go",
			"package view\n\nimport \""+udScoringImport+"\"\n\nfunc x() { _, _ = scoring.OpenUnrankedStore(\"x\") }\n")},
		{"another file of package scoring reaches the store field", add(udScoringDir+"x.go",
			"package scoring\n\nfunc (u *Unranked) peek() int { return u.st.SolvedCount() }\n")},
		{"the store handle is exported", mutate(udDefiner,
			"func (u *UnrankedStore) Close() error { return u.st.Close() }",
			"func (u *UnrankedStore) Close() error { return u.st.Close() }\n\nfunc (u *UnrankedStore) Raw() *store.Store { return u.st }")},
		{"the lane's Grader is exported", mutate(udDefiner,
			"func (u *Unranked) IDs() []string {",
			"func (u *Unranked) Inner() *Grader { return u.grader }\n\nfunc (u *Unranked) IDs() []string {")},
		{"the file name is written twice", add("cmd/scoreboard/x.go", "package main\n\nconst x = \"unranked.db\"\n")},
		{"the metrics package imports the store", add("internal/scoreboard/metrics/x.go",
			"package metrics\n\nimport _ \""+udStoreImport+"\"\n")},
	}
	for _, c := range cases {
		if v := udScan(t, c.files); len(v) == 0 {
			t.Errorf("%s: no violation was reported", c.name)
		}
	}

	// rule 4: each case is red for rule 4 itself (no other rule sees these).
	const rule4 = "laneHolderNames does not allow it there"
	holderCases := []struct {
		name  string
		files map[string]string
	}{
		{"a handler holds the lane in a field of another name", mutate(api,
			"\tunranked         *scoring.Unranked\n",
			"\tunranked         *scoring.Unranked\n\tlane2            *scoring.Unranked\n")},
		{"the api's WithUnranked also stores the lane in another field", mutate(udAPIDir+"unranked.go",
			"\th.unranked, h.unrankedJourneys, h.unrankedRules = u, journeys, rules\n",
			"\th.unranked, h.unrankedJourneys, h.unrankedRules = u, journeys, rules\n\th.spare = u\n")},
		{"the server's WithUnranked also stores the lane in another field", mutate("internal/scoreboard/server.go",
			"h.unranked, h.unrankedJourneys, h.unrankedRules = lane, journeys, rules }",
			"h.unranked, h.unrankedJourneys, h.unrankedRules = lane, journeys, rules; h.spare = lane }")},
		{"a package variable holds the lane", mutate("internal/scoreboard/ingest/ingest.go",
			"type unrankedFires struct{ *scoring.Unranked }\n",
			"type unrankedFires struct{ *scoring.Unranked }\n\nvar spare *scoring.Unranked\n")},
		{"an alias of the lane's type", mutate("internal/scoreboard/ingest/ingest.go",
			"type unrankedFires struct{ *scoring.Unranked }\n",
			"type unrankedFires struct{ *scoring.Unranked }\n\ntype laneAlias = scoring.Unranked\n")},
		{"a defined pointer to the lane's type", mutate("internal/scoreboard/ingest/ingest.go",
			"type unrankedFires struct{ *scoring.Unranked }\n",
			"type unrankedFires struct{ *scoring.Unranked }\n\ntype lanePtr *scoring.Unranked\n")},
		{"reads assigned the lane, not as a literal's key", mutate(udAPIDir+"unranked.go",
			"\th.unranked, h.unrankedJourneys, h.unrankedRules = u, journeys, rules\n",
			"\th.unranked, h.unrankedJourneys, h.unrankedRules = u, journeys, rules\n\th.reads = h.unranked\n")},
	}
	for _, c := range holderCases {
		v := udScan(t, c.files)
		if !slices.ContainsFunc(v, func(s string) bool { return strings.Contains(s, rule4) }) {
			t.Errorf("%s: not reported by rule 4: %q", c.name, v)
		}
	}
}
