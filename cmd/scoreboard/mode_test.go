package main

// ADR-0059 D1 / V3 (d): the arguments choose the mode in one function (modeOf), fixed here by a
// table (and planted implementations that must be red against it), by the process itself (the
// built binary), and by reading the sources: publicface is reached from main's switch and from
// nowhere else, and nothing of package main runs before that switch. The shape of the switch is
// editioncmd_source_test.go's mainModeSwitchViolations.

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// modeRows is V3 (d)'s table: the arguments after the program name, the mode, and whether a
// reason is printed (exactly for the refusals).
var modeRows = []struct {
	args []string
	want mode
}{
	{nil, modeServer},
	{[]string{}, modeServer},
	{[]string{"edition"}, modeEdition},
	{[]string{"edition", "check", "--story", "x"}, modeEdition},
	{[]string{"edition", "serve-public"}, modeEdition},
	{[]string{"serve-public"}, modePublic},
	{[]string{"serve-public", "x"}, modeRefused},
	{[]string{"serve-public", ""}, modeRefused},
	{[]string{"serve-public", "serve-public"}, modeRefused},
	{[]string{"bogus"}, modeRefused},
	{[]string{""}, modeRefused},
	{[]string{"--help"}, modeRefused},
	{[]string{"Edition"}, modeRefused},
	{[]string{"serve-public=1"}, modeRefused},
	{[]string{"serve_public"}, modeRefused},
	{[]string{" edition"}, modeRefused},
	{[]string{strings.Repeat("a", 4096)}, modeRefused},
}

// modeTableViolations runs a mode function over modeRows: the mode, and a reason on stderr for a
// refusal and only for it.
func modeTableViolations(of func([]string, io.Writer) mode) []string {
	var out []string
	for _, r := range modeRows {
		var stderr bytes.Buffer
		got := of(r.args, &stderr)
		if got != r.want {
			out = append(out, shownArgs(r.args)+": mode "+modeName(got)+", want "+modeName(r.want))
		}
		if refused := r.want == modeRefused; refused != (stderr.Len() > 0) {
			out = append(out, shownArgs(r.args)+": stderr "+strings.TrimSpace(stderr.String())+" (a reason is printed for a refusal and only for it)")
		}
		if stderr.Len() > 200 {
			out = append(out, shownArgs(r.args)+": the reason is not cut short")
		}
	}
	return out
}

func shownArgs(args []string) string {
	if len(args) > 0 && len(args[0]) > 40 {
		return "[a long word]"
	}
	return "[" + strings.Join(args, " ") + "]"
}

func modeName(m mode) string {
	return map[mode]string{modeRefused: "refused", modeServer: "server", modeEdition: "edition", modePublic: "public"}[m]
}

func TestModeOf_TheTableOfV3d(t *testing.T) {
	for _, v := range modeTableViolations(modeOf) {
		t.Error(v)
	}
	if exitBadArgs != 2 {
		t.Errorf("exitBadArgs = %d, want 2 (ADR-0059 D1)", exitBadArgs)
	}
	// The table itself: implementations that each get one thing wrong are red.
	planted := map[string]func([]string, io.Writer) mode{
		"an unknown first word starts the server": func(a []string, w io.Writer) mode {
			if m := modeOf(a, io.Discard); m != modeRefused || len(a) == 0 || a[0] == "serve-public" {
				return modeOf(a, w)
			}
			return modeServer
		},
		"serve-public takes what follows it": func(a []string, w io.Writer) mode {
			if len(a) > 0 && a[0] == "serve-public" {
				return modePublic
			}
			return modeOf(a, w)
		},
		"a silent refusal": func(a []string, _ io.Writer) mode { return modeOf(a, io.Discard) },
		"no argument refused": func(a []string, w io.Writer) mode {
			if len(a) == 0 {
				return modeRefused
			}
			return modeOf(a, w)
		},
		"a prefix taken for the word": func(a []string, w io.Writer) mode {
			if len(a) == 1 && strings.HasPrefix(a[0], "serve-public") {
				return modePublic
			}
			return modeOf(a, w)
		},
	}
	for _, name := range slices.Sorted(maps.Keys(planted)) {
		if len(modeTableViolations(planted[name])) == 0 {
			t.Errorf("%s: the table did not see it", name)
		}
	}
}

const publicfaceImport = "github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface"

// publicfaceImporters lists the non-test files of cmd/ and internal/ (slash path -> source) that
// import package publicface; the package's own files (its directory exactly, not the ones below
// it such as the ingresspaths leaf) are not looked at.
func publicfaceImporters(files map[string]string) []string {
	var out []string
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if rest, ok := strings.CutPrefix(p, "internal/scoreboard/publicface/"); ok && !strings.Contains(rest, "/") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, files[p], parser.ImportsOnly)
		if err != nil {
			out = append(out, p+" (does not parse)")
			continue
		}
		for _, imp := range f.Imports {
			if imp.Path.Value == `"`+publicfaceImport+`"` {
				out = append(out, p)
			}
		}
	}
	return out
}

// The public mode is reached from main.go and from nothing else: no other file of the binary
// (the server's own packages included) imports publicface, so the server's path does not depend
// on it (main.go names it once, in its case of the switch: mainModeSwitchViolations).
func TestOnlyMainReachesThePublicMode(t *testing.T) {
	files := readNonTest(t)
	if got := publicfaceImporters(files); !slices.Equal(got, []string{cmdMainFile}) {
		t.Errorf("publicface is imported by %v, want [%s] only", got, cmdMainFile)
	}
	imp := "package x\n\nimport \"" + publicfaceImport + "\"\n"
	for _, path := range []string{"internal/scoreboard/x.go", "cmd/scoreboard/x.go", "internal/scoreboard/api/x.go", "internal/scoreboard/publicface/ingresspaths/x.go"} {
		planted := maps.Clone(files)
		planted[path] = imp
		if got := publicfaceImporters(planted); slices.Equal(got, []string{cmdMainFile}) {
			t.Errorf("%s importing publicface was not seen", path)
		}
	}
}

// packageInitViolations lists what of package main (its non-test files under cmd/scoreboard/)
// would run before main's switch: a func init, or a package-level var whose value calls a
// function.
func packageInitViolations(files map[string]string) []string {
	var out []string
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasPrefix(p, "cmd/scoreboard/") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, files[p], 0)
		if err != nil {
			out = append(out, p+": does not parse")
			continue
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == "init" {
					out = append(out, p+": func init runs before main's switch")
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				ast.Inspect(d, func(n ast.Node) bool {
					if _, ok := n.(*ast.CallExpr); ok {
						out = append(out, p+": a package-level var calls a function before main's switch")
						return false
					}
					return true
				})
			}
		}
	}
	return out
}

// Nothing of package main runs before main's switch (ADR-0059 V3 (d)): the public mode's path
// reads no env, flag, catalog or store of the server's. (The other packages' initialization is
// addendum 1 (7)'s accepted residue.)
func TestNothingOfMainRunsBeforeTheModeSwitch(t *testing.T) {
	files := readNonTest(t)
	for _, v := range packageInitViolations(files) {
		t.Error(v)
	}
	for _, src := range []string{
		"package main\n\nfunc init() {}\n",
		"package main\n\nimport \"os\"\n\nvar db = os.Getenv(\"SCOREBOARD_DB\")\n",
		"package main\n\nvar (\n\ta = []string{\"x\"}\n\tb = load()\n)\n",
		"package main\n\nvar c = func() int { return 1 }()\n",
	} {
		planted := maps.Clone(files)
		planted["cmd/scoreboard/x.go"] = src
		if len(packageInitViolations(planted)) == 0 {
			t.Errorf("not seen: %q", src)
		}
	}
	clean := map[string]string{"cmd/scoreboard/x.go": "package main\n\nvar names = []string{\"a\"}\n\nfunc f() { _ = names }\n"}
	if v := packageInitViolations(clean); len(v) != 0 {
		t.Errorf("a var of literals was flagged: %v", v)
	}
}

// exitCode is the exit status of a process that ran (Run's or Wait's error), or -1 when it did
// not run to an exit.
func exitCode(err error) int {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitCode()
	}
	return -1
}

// The built binary: arguments that name no mode exit 2 with a reason and start nothing; the
// public mode listens on LISTEN_ADDR with no other env, serves its page at /, answers 404 with
// no-store to every path outside its routes (all of the others below), opens no store, and exits
// 0 on SIGTERM. (No argument is the server, which
// internal/e2e/harness's TestRealBinary_BehindTheProxy starts.)
func TestBinary_TheModesAtTheProcessBoundary(t *testing.T) {
	bin, addr := buildScoreboard(t)
	data := t.TempDir()
	env := []string{"LISTEN_ADDR=" + addr, "SCOREBOARD_DB=" + filepath.Join(data, "scoreboard.db")}

	for _, args := range [][]string{{"bogus"}, {"serve-public", "extra"}, {"--help"}, {""}} {
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(bin, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = env, &stdout, &stderr
		if code := exitCode(cmd.Run()); code != 2 || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "scoreboard: ") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q (want 2, nothing, a reason)", args, code, stdout.String(), stderr.String())
		}
	}

	stdout, stop := startServePublic(t, bin, addr, env)
	// GET / is the public page (ADR-0059 S6b-3), with D9's no-cache.
	root, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	root.Body.Close()
	if root.StatusCode != http.StatusOK || root.Header.Get("Cache-Control") != "no-cache" || root.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("serve-public GET / = %d, Cache-Control %q; want the page (200, no-cache, a CSP)", root.StatusCode, root.Header.Get("Cache-Control"))
	}
	for _, path := range []string{"/nope", "/api/state", "/static/x", "/healthz", "/metrics", "/admin", "/login", "/portal"} {
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("serve-public GET %s = %d, Cache-Control %q; want 404 and no-store", path, resp.StatusCode, resp.Header.Get("Cache-Control"))
		}
	}
	if code := stop(); code != 0 {
		t.Errorf("serve-public exited %d after SIGTERM, want 0\n%s", code, stdout.String())
	}
	if log := stdout.String(); !strings.Contains(log, `"msg":"public face listening"`) || strings.Contains(log, "catalog") || strings.Contains(log, "store") || strings.Contains(log, "ERROR") {
		t.Errorf("serve-public's log is not the public mode's alone, or it logged an error with no schedule set:\n%s", log)
	}
	if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
		t.Errorf("a mode other than the server's wrote under SCOREBOARD_DB's dir: %v %v", entries, err)
	}
}

// ADR-0059 D3 / V11 at the process boundary: a schedule that is not valid does not stop the
// public mode. It listens and answers, logs one ERROR `public event schedule invalid` holding
// neither value, and exits 0 on SIGTERM.
func TestBinary_AnInvalidScheduleIsFailSoft(t *testing.T) {
	bin, addr := buildScoreboard(t)
	const starts, ends = "2031-07-04T18:00:00+05:30", "2031-07-04T10:00:00+05:30" // the end before the start
	stdout, stop := startServePublic(t, bin, addr, []string{"LISTEN_ADDR=" + addr, "PUBLIC_EVENT_STARTS_AT=" + starts, "PUBLIC_EVENT_ENDS_AT=" + ends})
	resp, err := http.Get("http://" + addr + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("serve-public GET /nope = %d with an invalid schedule, want 404", resp.StatusCode)
	}
	if code := stop(); code != 0 {
		t.Errorf("serve-public exited %d after SIGTERM, want 0\n%s", code, stdout.String())
	}
	log := stdout.String()
	if strings.Count(log, `"level":"ERROR"`) != 1 || strings.Count(log, `"msg":"public event schedule invalid"`) != 1 || !strings.Contains(log, `"msg":"public face listening"`) {
		t.Errorf("want one ERROR `public event schedule invalid` and the public face listening:\n%s", log)
	}
	if strings.Contains(log, "2031-07-04") || strings.Contains(log, ":00+05:30") {
		t.Errorf("the log holds a schedule value:\n%s", log)
	}
}

// buildScoreboard builds this binary and returns it with a free local address.
func buildScoreboard(t *testing.T) (bin, addr string) {
	t.Helper()
	bin = filepath.Join(t.TempDir(), "scoreboard")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	ln.Close()
	return bin, addr
}

// startServePublic starts `bin serve-public` with env alone, waits until it listens on addr,
// and returns its combined output and a stop that sends SIGTERM and returns the exit code.
func startServePublic(t *testing.T, bin, addr string, env []string) (*bytes.Buffer, func() int) {
	t.Helper()
	var stdout bytes.Buffer
	cmd := exec.Command(bin, "serve-public")
	cmd.Env, cmd.Stdout, cmd.Stderr = env, &stdout, &stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- exitCode(cmd.Wait()) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		select {
		case code := <-done:
			t.Fatalf("serve-public exited %d before it listened on %s\n%s", code, addr, stdout.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve-public did not listen on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &stdout, func() int {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-done:
			return code
		case <-time.After(15 * time.Second):
			t.Fatal("serve-public did not stop on SIGTERM")
			return -1
		}
	}
}
