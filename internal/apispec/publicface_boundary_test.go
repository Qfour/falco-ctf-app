package apispec

// ADR-0059 V3 (a)(b), read as 追補 1 (2)(4)(5): the public mode's package
// boundary. (a) the module packages of the import closure are the allowlist (exact
// path), and `go list -deps` of the closure holds none of D1's denied packages;
// (b) the closure's module packages import only the closed tables, use only the
// allowed os / syscall / net identifiers, none of the file-opening entry points,
// no dot import, no non-Go source, and read only the allowed env keys by literal.
// The tables are publicface_boundary_tables_test.go. Every function this check
// judges with is in these two files (security review of the T3 floor), so a
// helper in another test file cannot weaken it. Only non-test files are judged;
// build tags are ignored (a tagged file counts).

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	pfModule     = "github.com/Qfour/falco-ctf-app/"
	pfPublicFace = pfModule + "internal/scoreboard/publicface"
	pfServerutil = pfModule + "internal/serverutil"
)

func pfRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	for dir := filepath.Dir(file); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		if dir == filepath.Dir(dir) {
			t.Fatalf("no go.mod above %s", file)
		}
	}
}

func pfUnder(path, prefix string) bool { return path == prefix || strings.HasPrefix(path, prefix+"/") }

func pfUnderAny(path string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return pfUnder(path, p) })
}

// pfStdlib: a standard-library path has no '.' in its first element.
func pfStdlib(path string) bool { return !strings.Contains(strings.SplitN(path, "/", 2)[0], ".") }

type pfResult struct {
	closure    []string        // module packages reached, sorted
	violations []string        // file:line: what
	envKeys    map[string]bool // literal keys read
	files      int             // non-test .go files judged
}

// pfScan walks the module-internal import closure of roots (in the tree at root),
// judging every non-test .go file of every package that has a directory. A
// package without one is a member of the closure all the same.
func pfScan(t *testing.T, root string, roots []string) pfResult {
	t.Helper()
	res := pfResult{envKeys: map[string]bool{}}
	seen := map[string]bool{}
	for queue := slices.Clone(roots); len(queue) > 0; queue = queue[1:] {
		pkg := queue[0]
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		res.closure = append(res.closure, pkg)
		if !slices.Contains(publicFaceModuleAllowlist, pkg) {
			res.violations = append(res.violations, "closure: "+pkg+" is not in the D1 allowlist (V3 (a))")
		}
		dir := filepath.Join(root, strings.TrimPrefix(pkg, pfModule))
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name, rel := e.Name(), filepath.ToSlash(filepath.Join(strings.TrimPrefix(pkg, pfModule), e.Name()))
			if e.IsDir() {
				continue
			}
			if slices.Contains(publicFaceNonGoSources, strings.ToLower(filepath.Ext(name))) {
				res.violations = append(res.violations, rel+": a non-Go source the AST check cannot read (b-5)")
			}
			if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
				res.files++
				queue = append(queue, pfScanFile(t, filepath.Join(dir, name), rel, pkg == pfServerutil, &res)...)
			}
		}
	}
	sort.Strings(res.closure)
	return res
}

// pfScanFile judges one file and returns its module-internal imports.
func pfScanFile(t *testing.T, path, rel string, inServerutil bool, res *pfResult) (modImports []string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	report := func(pos token.Pos, what string) {
		res.violations = append(res.violations, rel+":"+strconv.Itoa(fset.Position(pos).Line)+": "+what)
	}
	names := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		switch {
		case name == ".":
			report(imp.Pos(), "dot import of "+strconv.Quote(p)+" (b-4, g-1)")
		case strings.HasPrefix(p, pfModule):
			modImports = append(modImports, p)
		case pfStdlib(p) && !slices.Contains(publicFaceStdlibImports, p),
			!pfStdlib(p) && !slices.Contains(publicFaceThirdPartyImports, p):
			report(imp.Pos(), "import "+strconv.Quote(p)+" is not in the closed table (b-1)")
		}
		if name != "." && name != "_" {
			names[name] = p
		}
	}
	envFn := func(fun ast.Expr) bool {
		switch x := fun.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			return ok && id.Obj == nil && names[id.Name] == pfServerutil && (x.Sel.Name == "Env" || x.Sel.Name == "EnvInt")
		case *ast.Ident:
			return inServerutil && (x.Name == "Env" || x.Name == "EnvInt")
		}
		return false
	}
	literalKey := func(call *ast.CallExpr) (string, bool) {
		if len(call.Args) == 0 {
			return "", false
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(lit.Value)
		return s, err == nil
	}
	// osGetenv: fun is os.Getenv / os.LookupEnv.
	osGetenv := func(fun ast.Expr) bool {
		sel, ok := fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Getenv" && sel.Sel.Name != "LookupEnv") {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Obj == nil && names[id.Name] == "os"
	}
	// inGetterBody (5): the innermost enclosing function is serverutil's
	// top-level func Env or EnvInt itself (not a function literal, not another
	// function, not a package variable's initializer). Only there may os.Getenv /
	// os.LookupEnv take a key that is not a literal: the key is the getter's
	// parameter, whose literal the caller's call holds.
	var stack []ast.Node
	inGetterBody := func() bool {
		for i := len(stack) - 1; i >= 0; i-- {
			switch fn := stack[i].(type) {
			case *ast.FuncLit:
				return false
			case *ast.FuncDecl:
				return fn.Recv == nil && (fn.Name.Name == "Env" || fn.Name.Name == "EnvInt")
			}
		}
		return false
	}
	called := map[ast.Node]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		var parent ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.CallExpr:
			if envFn(x.Fun) {
				called[x.Fun] = true
				if k, ok := literalKey(x); ok {
					res.envKeys[k] = true
				} else {
					report(x.Pos(), types.ExprString(x.Fun)+" with a key that is not a string literal (5)")
				}
			} else if inServerutil && osGetenv(x.Fun) {
				called[x.Fun] = true
				if k, ok := literalKey(x); ok {
					res.envKeys[k] = true // a literal read by serverutil itself is a key too
				} else if !inGetterBody() {
					report(x.Pos(), types.ExprString(x.Fun)+" with a key that is not a literal outside the body of serverutil's Env / EnvInt (5)")
				}
			}
		case *ast.Ident:
			// serverutil's own Env / EnvInt used as a value (var Get = Env).
			if inServerutil && (x.Name == "Env" || x.Name == "EnvInt") && !called[x] {
				if p, ok := parent.(*ast.SelectorExpr); ok && p.Sel == x {
					break
				}
				if p, ok := parent.(*ast.FuncDecl); ok && p.Name == x {
					break
				}
				report(x.Pos(), x.Name+" is used as a value, so its key is not a literal (5)")
			}
		case *ast.SelectorExpr:
			what := types.ExprString(x)
			if slices.Contains(publicFaceBannedSelectors, x.Sel.Name) {
				report(x.Pos(), what+" opens a file or reads one by path (b-3)")
			}
			id, ok := x.X.(*ast.Ident)
			if !ok || id.Obj != nil {
				return true
			}
			sel := x.Sel.Name
			switch names[id.Name] {
			case "os":
				if !slices.Contains(publicFaceOSIdents, sel) {
					report(x.Pos(), what+" is outside the os allowlist (D1)")
				} else if (sel == "Getenv" || sel == "LookupEnv") && !inServerutil {
					report(x.Pos(), what+" outside internal/serverutil (D1: env is read through serverutil.Env)")
				} else if (sel == "Getenv" || sel == "LookupEnv") && !called[x] {
					report(x.Pos(), what+" is used as a value, so its key is not a literal (5)")
				}
			case "syscall":
				if !slices.Contains(publicFaceSyscallIdents, sel) {
					report(x.Pos(), what+" is outside the syscall allowlist (b-2)")
				}
			case "net":
				if !slices.Contains(publicFaceNetIdents, sel) {
					report(x.Pos(), what+" is outside the net allowlist (b-2)")
				}
			case "net/http":
				if slices.Contains(publicFaceBannedHTTP, sel) {
					report(x.Pos(), what+" serves files (D1, b-3)")
				}
			case "io/fs":
				if slices.Contains(publicFaceBannedFS, sel) {
					report(x.Pos(), what+" is an io/fs package function (追補 1 (4))")
				}
			case pfServerutil:
				if (sel == "Env" || sel == "EnvInt") && !called[x] {
					report(x.Pos(), what+" is used as a value, so its key is not a literal (5)")
				}
			}
		}
		return true
	})
	return modImports
}

// pfEnvViolations (5): from S6a the keys equal publicFaceEnvKeys (until S6a
// they were a subset that held LISTEN_ADDR).
func pfEnvViolations(keys map[string]bool) []string {
	var out []string
	for k := range keys {
		if !slices.Contains(publicFaceEnvKeys, k) {
			out = append(out, "env key "+strconv.Quote(k)+" is outside the allowed set (5)")
		}
	}
	for _, k := range publicFaceEnvKeys {
		if !keys[k] {
			out = append(out, "env key "+strconv.Quote(k)+" is never read (5)")
		}
	}
	sort.Strings(out)
	return out
}

// pfGoListDenied runs `go list -deps` on pkgs in the module at dir and returns
// the denied packages of the graph (D1) and the module packages outside the
// allowlist, after asserting the graph was read.
func pfGoListDenied(t *testing.T, dir string, pkgs []string) []string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("go is not on PATH, so the dependency graph cannot be read: %v", err)
	}
	cmd := exec.Command("go", append([]string{"list", "-deps", "-f", "{{.ImportPath}}"}, pkgs...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps %v: %v\n%s", pkgs, err, stderr.String())
	}
	graph := strings.Fields(string(out))
	if !slices.Contains(graph, "net/http") || !slices.Contains(graph, pkgs[0]) {
		t.Fatalf("go list -deps %v has no net/http or no %s (%d packages): the graph was not read", pkgs, pkgs[0], len(graph))
	}
	var bad []string
	for _, p := range graph {
		if pfUnderAny(p, publicFaceClosureDenied) || (strings.HasPrefix(p, pfModule) && !slices.Contains(publicFaceModuleAllowlist, p)) {
			bad = append(bad, p)
		}
	}
	return bad
}

// pfRoots: the scan starts from publicface and, so that the tables' initial
// values are checked before the later stages wire them in, from every other
// allowlisted package too. Each must exist with a non-test .go file.
func pfRoots(t *testing.T, root string) []string {
	t.Helper()
	for _, pkg := range publicFaceModuleAllowlist {
		dir := filepath.Join(root, strings.TrimPrefix(pkg, pfModule))
		if m, _ := filepath.Glob(filepath.Join(dir, "*.go")); len(m) == 0 {
			t.Fatalf("allowlisted package %s has no .go file at %s: the scan would start from nothing", pkg, dir)
		}
	}
	return slices.Clone(publicFaceModuleAllowlist)
}

func TestPublicFaceBoundary_RealTree(t *testing.T) {
	root := pfRepoRoot(t)
	res := pfScan(t, root, pfRoots(t, root))
	for _, v := range append(res.violations, pfEnvViolations(res.envKeys)...) {
		t.Error(v)
	}
	if len(res.closure) < len(publicFaceModuleAllowlist) || res.files < len(publicFaceModuleAllowlist) {
		t.Fatalf("closure %v, %d files: the scan saw less than the allowlist", res.closure, res.files)
	}
	// The closure of publicface alone is the V3 (a) closure proper.
	if own := pfScan(t, root, []string{pfPublicFace}); !slices.Contains(own.closure, pfModule+"internal/apispec") {
		t.Errorf("publicface's closure %v has no internal/apispec: its mux is not built by apispec.NewMux", own.closure)
	}
	if bad := pfGoListDenied(t, root, pfRoots(t, root)); len(bad) > 0 {
		t.Errorf("go list -deps of the closure holds %v (D1)", bad)
	}
}

// The tables themselves: none is empty, and no row is one that must never be.
func TestPublicFaceBoundary_TablesHoldNoForbiddenRow(t *testing.T) {
	for name, tbl := range map[string][]string{
		"module": publicFaceModuleAllowlist, "stdlib": publicFaceStdlibImports, "third-party": publicFaceThirdPartyImports,
		"never": publicFaceNeverImport, "denied": publicFaceClosureDenied, "os": publicFaceOSIdents,
		"syscall": publicFaceSyscallIdents, "net": publicFaceNetIdents, "selectors": publicFaceBannedSelectors,
		"http": publicFaceBannedHTTP, "fs": publicFaceBannedFS, "env": publicFaceEnvKeys, "non-go": publicFaceNonGoSources,
	} {
		if len(tbl) == 0 {
			t.Errorf("table %s is empty", name)
		}
	}
	for _, p := range append(slices.Clone(publicFaceStdlibImports), publicFaceThirdPartyImports...) {
		if pfUnderAny(p, publicFaceNeverImport) || pfUnderAny(p, publicFaceClosureDenied) {
			t.Errorf("import table row %q must never be one (b-1)", p)
		}
	}
	for _, id := range publicFaceNetIdents {
		if slices.ContainsFunc(publicFaceNetNever, func(s string) bool { return strings.Contains(id, s) }) ||
			strings.HasPrefix(id, "Resolve") || strings.HasSuffix(id, "TCP") || strings.HasSuffix(id, "UDP") {
			t.Errorf("net allowlist row %q dials, listens or opens a file (b-2)", id)
		}
	}
	// D10 / V3 (b): the env set is exactly LISTEN_ADDR and D3's two.
	if got := strings.Join(slices.Sorted(slices.Values(publicFaceEnvKeys)), ","); got != "LISTEN_ADDR,PUBLIC_EVENT_ENDS_AT,PUBLIC_EVENT_STARTS_AT" {
		t.Errorf("env key table = %s, want LISTEN_ADDR and D3's two", got)
	}
}

// pfPlant writes files (path relative to the module root) into a fresh tree and
// returns the violations of a scan started from publicface there.
func pfPlant(t *testing.T, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	for rel, src := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res := pfScan(t, root, []string{pfPublicFace})
	if res.files == 0 {
		t.Fatal("the planted package was not scanned")
	}
	return append(res.violations, pfEnvViolations(res.envKeys)...)
}

// pfSrc is a publicface file that reads the three env keys, with extra imports and body.
func pfSrc(imports, body string) map[string]string {
	return pfSrcReading([]string{"LISTEN_ADDR", "PUBLIC_EVENT_STARTS_AT", "PUBLIC_EVENT_ENDS_AT"}, imports, body)
}

// pfSrcReading is pfSrc reading only the given env keys.
func pfSrcReading(keys []string, imports, body string) map[string]string {
	reads := ""
	for _, k := range keys {
		reads += "var _ = serverutil.Env(" + strconv.Quote(k) + ", \"\")\n"
	}
	return map[string]string{"internal/scoreboard/publicface/p.go": "package publicface\n\nimport (\n" + imports +
		"\n\t\"" + pfServerutil + "\"\n)\n\n" + reads + "\n" + body + "\n"}
}

// pfServerutilSrc is pfSrc's publicface file plus a planted serverutil file
// (reached through publicface's import, so it is judged as serverutil).
func pfServerutilSrc(body string) map[string]string {
	files := pfSrc("", "")
	files["internal/serverutil/s.go"] = "package serverutil\n\n" + body + "\n"
	return files
}

func TestPublicFaceBoundary_CatchesPlantedViolations(t *testing.T) {
	sv := "\t" + strconv.Quote(pfModule+"internal/scoreboard/assets") + "\n"
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"internal/catalog", pfSrc("\t_ \""+pfModule+"internal/catalog\"", ""), "internal/catalog is not in the D1 allowlist"},
		{"internal/board", pfSrc("\t_ \""+pfModule+"internal/board\"", ""), "internal/board is not in the D1 allowlist"},
		{"internal/apispec/specparity", pfSrc("\t_ \""+pfModule+"internal/apispec/specparity\"", ""), "specparity is not in the D1 allowlist"},
		{"database/sql", pfSrc("\t_ \"database/sql\"", ""), `"database/sql" is not in the closed table`},
		{"path/filepath", pfSrc("\t_ \"path/filepath\"", ""), `"path/filepath" is not in the closed table`},
		{"io/ioutil", pfSrc("\t_ \"io/ioutil\"", ""), `"io/ioutil" is not in the closed table`},
		{"crypto/tls", pfSrc("\t_ \"crypto/tls\"", ""), `"crypto/tls" is not in the closed table`},
		{"os.ReadFile", pfSrc("\t\"os\"", "var _, _ = os.ReadFile(\"a\")"), "os.ReadFile is outside the os allowlist"},
		{"os.OpenFile", pfSrc("\t\"os\"", "var _, _ = os.OpenFile(\"a\", 0, 0)"), "os.OpenFile is outside the os allowlist"},
		{"os.Getenv outside serverutil", pfSrc("\t\"os\"", "var _ = os.Getenv(\"LISTEN_ADDR\")"), "os.Getenv outside internal/serverutil"},
		{"syscall.Open", pfSrc("\t\"syscall\"", "var _, _ = syscall.Open(\"/x\", 0, 0)"), "syscall.Open is outside the syscall allowlist"},
		{"net.Dial unix", pfSrc("\t\"net\"", "var _, _ = net.Dial(\"unix\", \"/x\")"), "net.Dial is outside the net allowlist"},
		{"net.FileConn", pfSrc("\t\"net\"\n\t\"os\"", "func f(x *os.File) { net.FileConn(x) }"), "net.FileConn is outside the net allowlist"},
		{"http.Dir", pfSrc("\t\"net/http\"", "var _ = http.Dir(\".\")"), "http.Dir serves files"},
		{"http.ServeFileFS", pfSrc("\t\"net/http\"", "var _ = http.ServeFileFS"), "http.ServeFileFS serves files"},
		{"template.ParseFiles", pfSrc("\t\"html/template\"", "var _, _ = template.ParseFiles(\"x\")"), "template.ParseFiles opens a file"},
		{"srv.ListenAndServeTLS", pfSrc("\t\"net/http\"", "func f(srv *http.Server) { srv.ListenAndServeTLS(\"a\", \"b\") }"), "srv.ListenAndServeTLS opens a file"},
		{"http.ServeTLS", pfSrc("\t\"net/http\"", "func f(l L, h http.Handler) { http.ServeTLS(l, h, \"a\", \"b\") }"), "http.ServeTLS opens a file"},
		{"r.FormValue", pfSrc("\t\"net/http\"", "func f(r *http.Request) { r.FormValue(\"x\") }"), "r.FormValue opens a file"},
		{"time.LoadLocation", pfSrc("\t\"time\"", "var _, _ = time.LoadLocation(\"Asia/Tokyo\")"), "time.LoadLocation opens a file"},
		{"fs.ReadFile", pfSrc("\t\"io/fs\"", "func f(x fs.FS) { fs.ReadFile(x, \"a\") }"), "fs.ReadFile is an io/fs package function"},
		{"aliased fsx.ReadDir", pfSrc("\tfsx \"io/fs\"", "func f(x fsx.FS) { fsx.ReadDir(x, \".\") }"), "fsx.ReadDir is an io/fs package function"},
		{"io/fs dot import", pfSrc("\t. \"io/fs\"", "func f(x FS) { ReadFile(x, \"a\") }"), `dot import of "io/fs"`},
		{"apispec dot import", pfSrc("\t. \""+pfModule+"internal/apispec\"", "var _ = NewMux"), "dot import of"},
		{"an assembly file", map[string]string{"internal/scoreboard/publicface/p.go": pfSrc("", "")["internal/scoreboard/publicface/p.go"], "internal/scoreboard/publicface/sys_amd64.s": "TEXT ·f(SB),0,$0\n"}, "a non-Go source"},
		// (5): (i) LISTEN_ADDR missing, (ii) a key that is not a literal, (iii) {LISTEN_ADDR} only
		// (green until S6a, red from S6a), one of D3's two missing, a key outside the set, a value reference.
		{"(i) no LISTEN_ADDR", map[string]string{"internal/scoreboard/publicface/p.go": "package publicface\n"}, `"LISTEN_ADDR" is never read`},
		{"(i) no LISTEN_ADDR, D3's two read", pfSrcReading([]string{"PUBLIC_EVENT_STARTS_AT", "PUBLIC_EVENT_ENDS_AT"}, "", ""), `"LISTEN_ADDR" is never read`},
		{"(iii) LISTEN_ADDR only", pfSrcReading([]string{"LISTEN_ADDR"}, "", ""), `"PUBLIC_EVENT_STARTS_AT" is never read`},
		{"(iii) LISTEN_ADDR only, the end too", pfSrcReading([]string{"LISTEN_ADDR"}, "", ""), `"PUBLIC_EVENT_ENDS_AT" is never read`},
		{"no PUBLIC_EVENT_ENDS_AT", pfSrcReading([]string{"LISTEN_ADDR", "PUBLIC_EVENT_STARTS_AT"}, "", ""), `"PUBLIC_EVENT_ENDS_AT" is never read`},
		{"no PUBLIC_EVENT_STARTS_AT", pfSrcReading([]string{"LISTEN_ADDR", "PUBLIC_EVENT_ENDS_AT"}, "", ""), `"PUBLIC_EVENT_STARTS_AT" is never read`},
		{"(ii) a key that is not a literal", pfSrc("", "var k = \"X\"\n\nvar _ = serverutil.Env(k, \"\")"), "with a key that is not a string literal"},
		{"a key outside the set", pfSrc("", "var _ = serverutil.EnvInt(\"FLAGS_FILE\", 0)"), `"FLAGS_FILE" is outside the allowed set`},
		{"Env as a value", pfSrc("", "var get = serverutil.Env"), "is used as a value"},
		{"a key read through an alias", pfSrc("\tsu \""+pfServerutil+"\"", "var _ = su.Env(\"ADMIN_EMAILS\", \"\")"), `"ADMIN_EMAILS" is outside the allowed set`},
		// (5) inside serverutil, judged by property, not by a getter's name: a
		// key that is not a literal is read only in the body of func Env / EnvInt.
		{"a new getter in serverutil", pfServerutilSrc("import \"os\"\n\nfunc EnvBool(key string) bool { return os.Getenv(key) == \"1\" }"), "os.Getenv with a key that is not a literal outside the body"},
		{"a function literal in serverutil", pfServerutilSrc("import \"os\"\n\nvar get = func(k string) string { return os.Getenv(k) }"), "os.Getenv with a key that is not a literal outside the body"},
		{"a function literal inside Env", pfServerutilSrc("import \"os\"\n\nfunc Env(key, fallback string) string {\n\tf := func() string { return os.LookupEnv(key) }\n\treturn f()\n}"), "os.LookupEnv with a key that is not a literal outside the body"},
		{"Env aliased in serverutil", pfServerutilSrc("var Get = Env\n\nfunc Env(key, fallback string) string { return fallback }"), "Env is used as a value"},
		{"os.Getenv as a value in serverutil", pfServerutilSrc("import \"os\"\n\nvar get = os.Getenv"), "os.Getenv is used as a value"},
		// green: serverutil's Env and EnvInt as they are written today.
		{"green: serverutil's Env and EnvInt", pfServerutilSrc("import (\n\t\"os\"\n\t\"strconv\"\n\t\"strings\"\n)\n\n" +
			"func Env(key, fallback string) string {\n\tif v := os.Getenv(key); v != \"\" {\n\t\treturn v\n\t}\n\treturn fallback\n}\n\n" +
			"func EnvInt(key string, fallback int) int {\n\tv := os.Getenv(key)\n\tif v == \"\" {\n\t\treturn fallback\n\t}\n\tn, err := strconv.Atoi(strings.TrimSpace(v))\n\tif err != nil {\n\t\treturn fallback\n\t}\n\treturn n\n}"), ""},
		// The planted closure reaches a real package: its own file is judged too.
		{"through a second package", map[string]string{
			"internal/scoreboard/publicface/p.go": pfSrc(sv, "")["internal/scoreboard/publicface/p.go"],
			"internal/scoreboard/assets/a.go":     "package assets\n\nimport \"os\"\n\nvar _ = os.Environ()\n",
		}, "os.Environ is outside the os allowlist"},
		// green: a method of an embed.FS value, os.Stdout, and the three keys read.
		{"green: embed.FS ReadFile, os.Stdout, the three keys", pfSrc("\t\"embed\"\n\t\"os\"", "var static embed.FS\n\nvar _, _ = static.ReadFile(\"a\")\n\nvar _ = os.Stdout"), ""},
	}
	for _, n := range publicFaceNeverImport {
		cases = append(cases, struct {
			name  string
			files map[string]string
			want  string
		}{"never: " + n, pfSrc("\t_ "+strconv.Quote(n), ""), strconv.Quote(n) + " is not in the closed table"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := pfPlant(t, c.files)
			if c.want == "" {
				if len(v) != 0 {
					t.Fatalf("a clean package was flagged: %v", v)
				}
				return
			}
			if !slices.ContainsFunc(v, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("planted %s not flagged with %q; violations = %v", c.name, c.want, v)
			}
		})
	}
}

// D1's closure-wide ban through the real toolchain: a planted publicface in a copy
// of this module that imports database/sql or os/exec is flagged; one that does not is not.
func TestPublicFaceBoundary_GoListCatchesDeniedPackages(t *testing.T) {
	root := pfRepoRoot(t)
	for name, c := range map[string]struct {
		imports string
		want    []string
	}{
		"database/sql": {"_ \"database/sql\"", []string{"database/sql"}},
		"os/exec":      {"_ \"os/exec\"", []string{"os/exec"}},
		"clean":        {"_ \"net/http\"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{"internal/scoreboard/publicface/p.go": "package publicface\n\nimport " + c.imports + "\n"}
			for _, f := range []string{"go.mod", "go.sum"} {
				b, err := os.ReadFile(filepath.Join(root, f))
				if err != nil {
					t.Fatal(err)
				}
				files[f] = string(b)
			}
			for rel, src := range files {
				p := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			bad := pfGoListDenied(t, dir, []string{pfPublicFace, "net/http"})
			if len(c.want) == 0 && len(bad) != 0 {
				t.Fatalf("a clean package was flagged: %v", bad)
			}
			for _, w := range c.want {
				if !slices.Contains(bad, w) {
					t.Fatalf("planted %s not flagged; denied = %v", w, bad)
				}
			}
		})
	}
}
