package main

// ADR-0055 C7 / V7: a story whose scope holds a detect challenge does not start with the detect
// runner off. detectRunnerRequirementError is a pure function (tested as a table below); where
// main calls it, and that its accepted values are the ones main's switch builds a runner for,
// are fixed by reading main.go (the way editioncmd_source_test.go fixes the subcommand). No
// subprocess test: no challenge of the repository is a detect one yet, so a real boot would
// need a synthetic tree and ATT&CK table for one exit code.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

var (
	detectCard = catalog.Challenge{ID: "60-detect", Type: catalog.TypeDetect}
	evadeCard  = catalog.Challenge{ID: "01-evade", Type: catalog.TypeEvade, ExpectedFlag: "FALCO{dev-a}"}
)

// scoredWithStory is a Scored with a pinned story id whose seat holds a detect challenge iff detect.
func scoredWithStory(id string, detect bool) catalog.Scored {
	seat := catalog.Catalog{evadeCard.ID: evadeCard}
	if detect {
		seat[detectCard.ID] = detectCard
	}
	return catalog.Scored{
		Story:       &catalog.Story{ID: id, Requirements: catalog.StoryRequirements{Detect: detect}},
		SeatCatalog: seat,
	}
}

// scoredNoStory is a Scored with no story pinned (STORY_FILE unset): the seat is every challenge.
func scoredNoStory(detect bool) catalog.Scored {
	seat := catalog.Catalog{evadeCard.ID: evadeCard}
	if detect {
		seat[detectCard.ID] = detectCard
	}
	return catalog.Scored{SeatCatalog: seat}
}

func envOf(set bool, v string) func(key, fallback string) string {
	return func(key, fallback string) string {
		if key != "DETECT_RUNNER" {
			return fallback
		}
		if !set || v == "" { // serverutil.Env: unset and empty both give the fallback
			return fallback
		}
		return v
	}
}

func TestDetectRunnerRequirementError(t *testing.T) {
	tests := []struct {
		name   string
		scored catalog.Scored
		set    bool
		value  string
		refuse bool
	}{
		{"detect story, DETECT_RUNNER=off: refused", scoredWithStory("ir-x", true), true, "off", true},
		{"detect story, DETECT_RUNNER unset (the fallback): refused", scoredWithStory("ir-x", true), false, "", true},
		{"detect story, DETECT_RUNNER empty (the fallback): refused", scoredWithStory("ir-x", true), true, "", true},
		{"detect story, DETECT_RUNNER=bogus (a typo is off): refused", scoredWithStory("ir-x", true), true, "bogus", true},
		{"detect story, DETECT_RUNNER=K8S (case differs from the switch): refused", scoredWithStory("ir-x", true), true, "K8S", true},
		{"detect story, DETECT_RUNNER=local: accepted", scoredWithStory("ir-x", true), true, "local", false},
		{"detect story, DETECT_RUNNER=k8s: accepted", scoredWithStory("ir-x", true), true, "k8s", false},
		{"no detect in the story, DETECT_RUNNER=off: accepted", scoredWithStory("ir-x", false), true, "off", false},
		{"no detect in the story, unset: accepted", scoredWithStory("ir-x", false), false, "", false},
		{"no story, every challenge incl. a detect one, DETECT_RUNNER=off: refused", scoredNoStory(true), true, "off", true},
		{"no story, a detect challenge, unset: refused", scoredNoStory(true), false, "", true},
		{"no story, a detect challenge, DETECT_RUNNER=bogus: refused", scoredNoStory(true), true, "bogus", true},
		{"no story, a detect challenge, DETECT_RUNNER=local: accepted", scoredNoStory(true), true, "local", false},
		{"no story, a detect challenge, DETECT_RUNNER=k8s: accepted", scoredNoStory(true), true, "k8s", false},
		{"no story, no detect challenge, DETECT_RUNNER=off: accepted", scoredNoStory(false), true, "off", false},
		{"no story, no detect challenge, unset: accepted", scoredNoStory(false), false, "", false},
		{"an empty Scored (no seat), DETECT_RUNNER=off: accepted", catalog.Scored{}, true, "off", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := detectRunnerRequirementError(tc.scored, envOf(tc.set, tc.value))
			if tc.refuse != (err != nil) {
				t.Fatalf("refuse = %v, want %v (err = %v)", err != nil, tc.refuse, err)
			}
		})
	}
}

func TestDetectRunnerRequirementError_NamesTheCause(t *testing.T) {
	err := detectRunnerRequirementError(scoredWithStory("nimbus-ir", true), envOf(true, "bogus"))
	if err == nil {
		t.Fatal("a detect story with DETECT_RUNNER=bogus was accepted")
	}
	for _, want := range []string{`"nimbus-ir"`, `DETECT_RUNNER is "bogus"`, "ADR-0055 C7", "set k8s (event) or local (dev)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	// No story: the text says so instead of naming an id.
	err = detectRunnerRequirementError(scoredNoStory(true), envOf(true, "off"))
	if err == nil || !strings.Contains(err.Error(), "story <none> (all challenges)") || !strings.Contains(err.Error(), `DETECT_RUNNER is "off"`) {
		t.Errorf("a no-story refusal should read `story <none> (all challenges)`: %v", err)
	}
	// The fallback is what an unset variable shows.
	err = detectRunnerRequirementError(scoredWithStory("nimbus-ir", true), envOf(false, ""))
	if err == nil || !strings.Contains(err.Error(), `DETECT_RUNNER is "off"`) {
		t.Errorf("an unset DETECT_RUNNER should be reported as \"off\": %v", err)
	}
}

// callsFunc reports whether n holds a call of the function (or method) named name.
func callsFunc(n ast.Node, name string) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		c, ok := x.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch f := c.Fun.(type) {
		case *ast.Ident:
			found = found || f.Name == name
		case *ast.SelectorExpr:
			found = found || f.Sel.Name == name
		}
		return true
	})
	return found
}

// isErrNotNil reports whether e is `err != nil`.
func isErrNotNil(e ast.Expr) bool {
	b, ok := e.(*ast.BinaryExpr)
	if !ok || b.Op != token.NEQ {
		return false
	}
	x, ok1 := b.X.(*ast.Ident)
	y, ok2 := b.Y.(*ast.Ident)
	return ok1 && ok2 && x.Name == "err" && y.Name == "nil"
}

// endsWithExit1 reports whether the block's last statement is os.Exit(1).
func endsWithExit1(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	es, ok := b.List[len(b.List)-1].(*ast.ExprStmt)
	if !ok {
		return false
	}
	c, ok := es.X.(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Exit" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	lit, ok2 := c.Args[0].(*ast.BasicLit)
	return ok && ok2 && pkg.Name == "os" && lit.Value == "1"
}

func mainBody(t *testing.T) *ast.BlockStmt {
	t.Helper()
	fset := token.NewFileSet()
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(fset, "main.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "main" {
			return fd.Body
		}
	}
	t.Fatal("main.go has no func main")
	return nil
}

// The call sits right after scoredFromEnv's err branch, refuses with os.Exit(1), and comes
// before anything the server opens (LoadHintInputs is the first reader after the catalog).
func TestMain_DetectRunnerRequirementIsCheckedRightAfterTheCatalogLoads(t *testing.T) {
	body := mainBody(t)
	load, errIf, check, hints := -1, -1, -1, -1
	for i, st := range body.List {
		switch {
		case load < 0 && callsFunc(st, "scoredFromEnv"):
			load = i
		case load >= 0 && errIf < 0:
			if is, ok := st.(*ast.IfStmt); ok && isErrNotNil(is.Cond) {
				errIf = i
			}
		}
		if check < 0 && callsFunc(st, "detectRunnerRequirementError") {
			check = i
		}
		if hints < 0 && callsFunc(st, "LoadHintInputs") {
			hints = i
		}
	}
	if load < 0 || errIf < 0 || check < 0 || hints < 0 {
		t.Fatalf("main.go: scoredFromEnv=%d err branch=%d detectRunnerRequirementError=%d LoadHintInputs=%d (each must be found)", load, errIf, check, hints)
	}
	if check != errIf+1 {
		t.Errorf("main.go: detectRunnerRequirementError is statement %d, want %d (directly after scoredFromEnv's err branch, statement %d)", check, errIf+1, errIf)
	}
	if hints <= check {
		t.Errorf("main.go: LoadHintInputs (statement %d) is not after detectRunnerRequirementError (statement %d)", hints, check)
	}
	is, ok := body.List[check].(*ast.IfStmt)
	if !ok || !endsWithExit1(is.Body) {
		t.Errorf("main.go: detectRunnerRequirementError's branch must be an if whose body ends with os.Exit(1)")
	}
}

// The values the check accepts are the cases of main's DETECT_RUNNER switch that build a
// runner, and only those: a case added there (or removed) without the check being told fails
// here, in both directions.
func TestMain_DetectRunnerSwitchHasExactlyTheAcceptedCases(t *testing.T) {
	body := mainBody(t)
	var cases []string
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil || !callsFunc(sw.Tag, "Env") {
			return true
		}
		call, ok := sw.Tag.(*ast.CallExpr)
		if !ok || len(call.Args) < 1 {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); !ok || lit.Value != strconv.Quote("DETECT_RUNNER") {
			return true
		}
		found = true
		for _, st := range sw.Body.List {
			for _, e := range st.(*ast.CaseClause).List {
				if lit, ok := e.(*ast.BasicLit); ok {
					v, _ := strconv.Unquote(lit.Value)
					cases = append(cases, v)
				}
			}
		}
		return true
	})
	if !found {
		t.Fatal(`main.go: no switch on serverutil.Env("DETECT_RUNNER", ...) found`)
	}
	slices.Sort(cases)
	if want := []string{"k8s", "local"}; !slices.Equal(cases, want) {
		t.Errorf("main.go: DETECT_RUNNER switch cases = %q, want %q (the values detectRunnerRequirementError accepts)", cases, want)
	}
}
