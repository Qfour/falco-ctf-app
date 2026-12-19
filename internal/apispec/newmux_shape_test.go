package apispec

// ADR-0059 addendum 1 (3) (V3 (g)): rule (g-1) and the planted cases for
// (g-1)〜(g-3) and for the per-binary mux-building set. Each case feeds the
// same detector the real-tree test runs.

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// apispecDotImports returns each dot import of internal/apispec in the
// non-test .go files under root (skipping .git and nested modules), rule
// (g-1), and how many files it parsed.
func apispecDotImports(t *testing.T, root string) (sites []string, scanned int) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		if d.IsDir() {
			if _, serr := os.Stat(filepath.Join(path, "go.mod")); d.Name() == ".git" || serr == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		scanned++
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == apispecImportPath && imp.Name != nil && imp.Name.Name == "." {
				rel, _ := filepath.Rel(root, path)
				sites = append(sites, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return sites, scanned
}

// writeFixtureTree writes files (slash paths) under a new temp dir.
func writeFixtureTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, src := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestNoDotImportOfApispec(t *testing.T) {
	sites, scanned := apispecDotImports(t, repoRoot(t))
	if scanned == 0 || len(sites) > 0 {
		t.Fatalf("parsed %d non-test files (must be > 0); dot imports of internal/apispec hide apispec.NewMux from V3 (g): %v", scanned, sites)
	}
	dot := "package x\n\nimport . \"" + apispecImportPath + "\"\n\nvar _ = NewMux\n"
	sites, scanned = apispecDotImports(t, writeFixtureTree(t, map[string]string{
		"internal/x/x.go":      dot,
		"internal/x/x_test.go": dot,
		"internal/y/y.go":      "package y\n\nimport as \"" + apispecImportPath + "\"\n\nvar _ = as.Route{}\n",
	}))
	if scanned != 2 || len(sites) != 1 || sites[0] != "internal/x/x.go" {
		t.Fatalf("planted: want only internal/x/x.go flagged out of 2 non-test files, got %v of %d", sites, scanned)
	}
}

// shapedCall is a func f<suffix> holding the one accepted form.
func shapedCall(suffix string) string {
	return "func f" + suffix + "() { h.mux, h.routes = apispec.NewMux(nil) }\n"
}

func TestNewMuxShape_Planted(t *testing.T) {
	std := "import \"" + apispecImportPath + "\"\n\n"
	alias := "import as \"" + apispecImportPath + "\"\n\n"
	cases := []struct{ name, src, wantMsg string }{
		{"two targets", std + shapedCall(""), ""},
		{"define through an alias", alias + "func f() { m, r := as.NewMux(nil); _, _ = m, r }\n", ""},
		{"value reference", std + "var f = apispec.NewMux\n", "(g-2"},
		{"value reference through an alias", alias + "func f() { g := as.NewMux; m, r := g(nil); _, _ = m, r }\n", "(g-2"},
		{"inside return", std + "func f() (any, any) { return apispec.NewMux(nil) }\n", "(g-2"},
		{"inside an argument", std + "func f() { use(apispec.NewMux(nil)) }\n", "(g-2"},
		{"blank target", std + "func f() { m, _ := apispec.NewMux(nil); _ = m }\n", "(g-2"},
		{"bare call", std + "func f() { apispec.NewMux(nil) }\n", "(g-2"},
		{"var declaration", std + "var m, r = apispec.NewMux(nil)\n", "(g-2"},
		{"two references in one package", std + shapedCall("A") + shapedCall("B"), "(g-3)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeFixtureTree(t, map[string]string{"f.go": "package fixture\n\n" + c.src})
			refs, v := newMuxPackageViolations(t, dir)
			if len(refs) == 0 || (c.wantMsg == "") != (len(v) == 0) || !strings.Contains(strings.Join(v, "\n"), c.wantMsg) {
				t.Fatalf("want a violation containing %q (none if empty), got refs %v, violations %v", c.wantMsg, refs, v)
			}
		})
	}
}

// TestParityCoverage_Planted is ADR-0059 V3 (g)'s planted case: a binary
// with two mux-building packages, one without the parity tests, is red; so
// are a set that differs from the pin and an empty set.
func TestParityCoverage_Planted(t *testing.T) {
	mainOf := func(pkgs ...string) string {
		src := "package main\n\nimport (\n"
		for _, p := range pkgs {
			src += "\t_ \"" + modulePrefix + "internal/" + p + "\"\n"
		}
		return src + ")\n\nfunc main() {}\n"
	}
	std := "\n\nimport \"" + apispecImportPath + "\"\n\n" + shapedCall("")
	parity := "package a\n\nimport \"testing\"\n\n"
	for _, fn := range requiredParityTestFuncs {
		parity += "func " + fn + "(t *testing.T) {}\n"
	}
	root := writeFixtureTree(t, map[string]string{
		"cmd/two/main.go":           mainOf("a", "b"),
		"cmd/one/main.go":           mainOf("a"),
		"cmd/none/main.go":          mainOf("c"),
		"internal/a/a.go":           "package a" + std,
		"internal/a/parity_test.go": parity,
		"internal/b/b.go":           "package b" + std,
		"internal/c/c.go":           "package c\n",
		"internal/apispec/route.go": "package apispec\n\nfunc NewMux(r []int) (int, []int) { return 0, r }\n",
	})
	cases := []struct {
		cmd     string
		want    []string
		wantMsg string
	}{
		{"one", []string{"internal/a"}, ""},
		{"two", []string{"internal/a", "internal/b"}, "internal/b has no " + requiredParityTestFuncs[0]},
		{"two", []string{"internal/a"}, "pinned [internal/a]"},
		{"none", nil, "no package in the closure references apispec.NewMux"},
	}
	for _, c := range cases {
		v := parityCoverageViolations(t, root, c.cmd, c.want)
		if (c.wantMsg == "") != (len(v) == 0) || !strings.Contains(strings.Join(v, "\n"), c.wantMsg) {
			t.Errorf("cmd/%s pinned %v: want a violation containing %q (none if empty), got %v", c.cmd, c.want, c.wantMsg, v)
		}
	}
}
