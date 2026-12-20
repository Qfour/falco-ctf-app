package ingressparity

// ADR-0059 V7 (d) and addendum 2: the leaf package
// internal/scoreboard/publicface/ingresspaths, the e2e harness's only source of
// the public Ingress's paths and of the split.
//   - (d-1) its table equals the (path, pathType) set of the rendered public
//     Ingress scoreboard/scoreboard-public (journeyHost render). S5 added the two
//     together ({/static/ Prefix}); from S5 neither may be empty.
//   - (d-2) its function answers like this package's Ingress matcher (Overlaps:
//     prefixMatches and Exact equality, on the cleaned path) on the render, and on
//     the S6b-shaped fixture {/ Exact, /static/ Prefix}.
//   - its shape: imports within {path, strings}, one table, one function, no
//     func init, no method, no package variable that calls a function.
// FAILS without helm.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface/ingresspaths"
)

const publicIngressID = "scoreboard/scoreboard-public"

type publicRouter func([]ingresspaths.IngressPath, string) bool

// renderedPublic renders the app host (journeyHost set) and returns the public
// Ingress's paths, none when it is not rendered.
func renderedPublic(t *testing.T) []IngressEntry {
	t.Helper()
	v12MustHelm(t)
	ings, err := RenderAppHost()
	if err != nil {
		t.Fatal(err)
	}
	// An absent public Ingress proves something only in the render that would
	// draw it (journeyHost set, D6): the participant Ingress shows that it is.
	journey := 0
	var paths []IngressEntry
	for _, ing := range ings {
		switch ing.ID() {
		case "scoreboard/scoreboard-journey":
			journey++
		case publicIngressID:
			paths = append(paths, ing.Paths...)
		}
	}
	if journey != 1 {
		t.Fatalf("the render has %d scoreboard-journey Ingresses, want 1: it is not the journeyHost render", journey)
	}
	return paths
}

// publicPathsDiff (d-1) compares the table with the rendered paths as multisets
// of (pathType, path).
func publicPathsDiff(table []ingresspaths.IngressPath, rendered []IngressEntry) []string {
	var want, got []string
	for _, e := range table {
		want = append(want, e.PathType+" "+e.Path)
	}
	for _, e := range rendered {
		got = append(got, e.PathType+" "+e.Path)
	}
	sort.Strings(want)
	sort.Strings(got)
	if fmt.Sprint(want) != fmt.Sprint(got) {
		return []string{fmt.Sprintf("ingresspaths.Paths %q != the rendered %s %q", want, publicIngressID, got)}
	}
	return nil
}

// ingressToPublic is the reference for (d-2): does an entry of the Ingress match
// the (already cleaned) request path c, by Overlaps with c as an Exact entry
// (prefixMatches for Prefix, equality for Exact).
func ingressToPublic(entries []IngressEntry, c string) bool {
	for _, e := range entries {
		if Overlaps(e, IngressEntry{c, "Exact"}) {
			return true
		}
	}
	return false
}

var probePaths = []string{"/static", "/static/", "/staticx", "/static/a/b", "/", "/portal", "/api/state", "/login", "/admin", "/static/../api/state"}

// routingDiff is (d-2), for every row of both sides and every probe path p. Both
// sides get the same input, c = path.Clean("/"+p) (the cleaning stands for
// ingress-nginx's URI normalization, a hypothesis that V13 and V14 (a) check),
// and route(table, c) must equal the reference on rendered. route must also
// judge the cleaned path itself, route(table, p) == route(table, c): the harness
// hands it the raw path, so a function that does not clean is red too.
func routingDiff(table []ingresspaths.IngressPath, route publicRouter, rendered []IngressEntry) []string {
	probes := slices.Clone(probePaths)
	for _, e := range table {
		probes = append(probes, e.Path)
	}
	for _, e := range rendered {
		probes = append(probes, e.Path)
	}
	var v []string
	for _, p := range probes {
		c := path.Clean("/" + p)
		if got, want := route(table, c), ingressToPublic(rendered, c); got != want {
			v = append(v, fmt.Sprintf("%s: the table's function says public=%v, the Ingress matcher %v", c, got, want))
		}
		if raw, clean := route(table, p), route(table, c); raw != clean {
			v = append(v, fmt.Sprintf("%s: the function answers %v, but %v for its cleaned form %s", p, raw, clean, c))
		}
	}
	return v
}

func withPortal(table []ingresspaths.IngressPath) []ingresspaths.IngressPath {
	return append(slices.Clone(table), ingresspaths.IngressPath{Path: "/portal", PathType: "Exact"})
}

var (
	fixtureTable   = []ingresspaths.IngressPath{{Path: "/", PathType: "Exact"}, {Path: "/static/", PathType: "Prefix"}}
	fixtureIngress = []IngressEntry{{"/", "Exact"}, {"/static/", "Prefix"}}
)

func TestV7d1_PublicTableIsTheRendersCopy(t *testing.T) {
	rendered := renderedPublic(t)
	// From S5 the public Ingress exists (journeyHost render) and so does the
	// table: "both empty" no longer passes (V7 (d), like V3 (f)).
	if len(rendered) == 0 || len(ingresspaths.Paths) == 0 {
		t.Fatalf("the rendered %s has %d paths and ingresspaths.Paths %d: from ADR-0059 S5 neither is empty", publicIngressID, len(rendered), len(ingresspaths.Paths))
	}
	if v := publicPathsDiff(ingresspaths.Paths, rendered); len(v) > 0 {
		t.Error(v)
	}
	static := []ingresspaths.IngressPath{{Path: "/static/", PathType: "Prefix"}}
	if v := publicPathsDiff(static, []IngressEntry{{"/static/", "Prefix"}}); len(v) > 0 {
		t.Errorf("an equal table and render: %v", v)
	}
	for _, c := range []struct {
		name     string
		table    []ingresspaths.IngressPath
		rendered []IngressEntry
	}{
		{"/portal added to the table", withPortal(ingresspaths.Paths), rendered},
		{"a rendered path the table lacks", nil, []IngressEntry{{"/static/", "Prefix"}}},
		{"a pathType that differs", []ingresspaths.IngressPath{{Path: "/static/", PathType: "Exact"}}, []IngressEntry{{"/static/", "Prefix"}}},
		{"a rendered path twice", static, []IngressEntry{{"/static/", "Prefix"}, {"/static/", "Prefix"}}},
	} {
		if len(publicPathsDiff(c.table, c.rendered)) == 0 {
			t.Errorf("planted %q: not flagged", c.name)
		}
	}
}

func TestV7d2_TheSplitAgreesWithTheIngressMatcher(t *testing.T) {
	if v := routingDiff(ingresspaths.Paths, ingresspaths.RoutesToPublic, renderedPublic(t)); len(v) > 0 {
		t.Errorf("the real table and render: %v", v)
	}
	if v := routingDiff(fixtureTable, ingresspaths.RoutesToPublic, fixtureIngress); len(v) > 0 {
		t.Errorf("the S6b fixture: %v", v)
	}
	// Both sides agreeing is not enough if both are wrong: pin the fixture's answers.
	for p, want := range map[string]bool{"/": true, "/static": true, "/static/a/b": true, "/staticx": false, "/portal": false, "/static/../api/state": false} {
		if ingresspaths.RoutesToPublic(fixtureTable, p) != want {
			t.Errorf("fixture: %s public = %v, want %v", p, !want, want)
		}
	}
	planted := []struct {
		name     string
		table    []ingresspaths.IngressPath
		route    publicRouter
		rendered []IngressEntry
	}{
		{"/portal added to the real table", withPortal(ingresspaths.Paths), ingresspaths.RoutesToPublic, nil},
		{"everything to the public face", fixtureTable, func([]ingresspaths.IngressPath, string) bool { return true }, fixtureIngress},
		{"the table ignored", fixtureTable, func([]ingresspaths.IngressPath, string) bool { return false }, fixtureIngress},
		{"Prefix as a string prefix", fixtureTable, func(_ []ingresspaths.IngressPath, p string) bool {
			return p == "/" || strings.HasPrefix(path.Clean(p), "/static")
		}, fixtureIngress},
		{"the path not cleaned", fixtureTable, func(_ []ingresspaths.IngressPath, p string) bool {
			return p == "/" || p == "/static" || strings.HasPrefix(p, "/static/")
		}, fixtureIngress},
	}
	for _, c := range planted {
		if len(routingDiff(c.table, c.route, c.rendered)) == 0 {
			t.Errorf("planted %q: not flagged", c.name)
		}
	}
}

// leafShapeViolations: the non-test files (name -> source) import only path and
// strings (no alias, dot or blank), declare no method and no func init, have no
// package variable whose value calls a function, and hold exactly one variable
// (the table) and one function.
func leafShapeViolations(files map[string]string) []string {
	var v []string
	vars, funcs := 0, 0
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f, err := parser.ParseFile(token.NewFileSet(), name, files[name], 0)
		if err != nil {
			v = append(v, name+": does not parse")
			continue
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if imp.Name != nil || (p != "path" && p != "strings") {
				v = append(v, name+": imports "+imp.Path.Value+" (only path and strings, unnamed)")
			}
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				switch {
				case d.Recv != nil:
					v = append(v, name+": method "+d.Name.Name)
				case d.Name.Name == "init":
					v = append(v, name+": func init")
				default:
					funcs++
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, s := range d.Specs {
					vars += len(s.(*ast.ValueSpec).Names)
				}
				ast.Inspect(d, func(n ast.Node) bool {
					if _, ok := n.(*ast.CallExpr); ok {
						v = append(v, name+": a package variable calls a function")
						return false
					}
					return true
				})
			}
		}
	}
	if vars != 1 || funcs != 1 {
		v = append(v, fmt.Sprintf("%d package variables and %d functions, want one table and one function", vars, funcs))
	}
	return v
}

func TestPublicPathsLeafShape(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "internal", "scoreboard", "publicface", "ingresspaths")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			b, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				t.Fatal(err)
			}
			files[n] = string(b)
		}
	}
	if len(files) == 0 {
		t.Fatal("no non-test file in the leaf package: checking nothing proves nothing")
	}
	if v := leafShapeViolations(files); len(v) > 0 {
		t.Errorf("ingresspaths: %v", v)
	}
	const good = "package ingresspaths\n\nimport \"strings\"\n\ntype IngressPath struct{ Path, PathType string }\n\nvar Paths = []IngressPath{}\n\nfunc RoutesToPublic(t []IngressPath, p string) bool { return len(t) > 0 && strings.HasPrefix(p, \"/\") }\n"
	if v := leafShapeViolations(map[string]string{"x.go": good}); len(v) > 0 {
		t.Fatalf("the well-formed fixture: %v", v)
	}
	for _, c := range []struct{ name, src, want string }{
		{"os imported", strings.Replace(good, "import \"strings\"", "import (\n\t\"os\"\n\t\"strings\"\n)\n\nvar _ = os.Args", 1), "imports \"os\""},
		{"strings aliased", strings.Replace(good, "import \"strings\"", "import s \"strings\"", 1), "imports \"strings\""},
		{"func init", good + "\nfunc init() {}\n", "func init"},
		{"a method", good + "\nfunc (IngressPath) M() {}\n", "method M"},
		{"a variable that calls", strings.Replace(good, "[]IngressPath{}", "append([]IngressPath{}, IngressPath{})", 1), "calls a function"},
		{"a second function", good + "\nfunc Other() {}\n", "want one table and one function"},
	} {
		if v := leafShapeViolations(map[string]string{"x.go": c.src}); !strings.Contains(fmt.Sprint(v), c.want) {
			t.Errorf("planted %q: %v, want a violation with %q", c.name, v, c.want)
		}
	}
}
