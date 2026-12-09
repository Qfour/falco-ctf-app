package scoring_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// ADR-0058 addendum 2 V5a (PR E2a): the Tally on a real Store, the clock fixed.
// F is 18:00Z; a Standing is written "solved score completed".

const (
	tlF      = "2026-12-10T18:00:00Z"
	tlFPlus1 = "2026-12-10T18:00:00.000000001Z"
)

var tlFTime = time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

// tlOp is one record of alice, in order: idx 0 a solve of cid, else hint idx.
type tlOp struct {
	cid string
	idx int
	at  string
}

func tlS(cid, at string) tlOp               { return tlOp{cid, 0, at} }
func tlH(cid string, i int, at string) tlOp { return tlOp{cid, i, at} }
func tlAt(hm string) string                 { return "2026-12-10T" + hm + ":00Z" }

type tlFix struct {
	st  *store.Store
	g   *scoring.Grader
	now time.Time
}

func newTL(t *testing.T, ops ...tlOp) *tlFix {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	x := &tlFix{st: st, now: time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)}
	cat := catalog.Catalog{"01-a": {ID: "01-a", Type: "trigger"}, "02-b": {ID: "02-b", Type: "trigger"}, "03-c": {ID: "03-c", Type: "trigger"}}
	x.g = scoring.New(cat, st, func() time.Time { return x.now }).WithPoints(hcPolicy())
	x.do(t, ops...)
	return x
}

func (x *tlFix) do(t *testing.T, ops ...tlOp) {
	t.Helper()
	for _, o := range ops {
		var err error
		if o.idx == 0 {
			_, err = x.st.MarkSolved("alice", o.cid, o.at)
		} else {
			_, err = x.st.RecordHintView("alice", o.cid, o.idx, o.at)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// freeze sets F to the text f ("" clears it).
func (x *tlFix) freeze(t *testing.T, f string) {
	t.Helper()
	var p *time.Time
	if f != "" {
		v, err := time.Parse(time.RFC3339Nano, f)
		if err != nil {
			t.Fatal(err)
		}
		p = &v
	}
	if _, _, err := x.st.SetFreeze(p, "admin@ctf.local", x.now); err != nil {
		t.Fatal(err)
	}
}

func tlString(s scoring.Standing) string {
	return fmt.Sprintf("%d %d %s", s.Solved, s.Score, s.Completed.String())
}

// V5a 1-4, 10 and the boundaries: each record set under F and with F cleared.
func TestTally_V5a_StandingCutsTheThreeKeysWithOneF(t *testing.T) {
	for _, c := range []struct {
		name          string
		ops           []tlOp
		withF, withou string
	}{
		{"1 a solve 1ns after F is in none of the three", []tlOp{tlS("01-a", tlAt("17:00")), tlS("02-b", tlFPlus1)},
			"1 100 " + tlAt("17:00"), "2 200 " + tlFPlus1},
		{"boundary: a solve at F counts", []tlOp{tlS("01-a", tlAt("17:00")), tlS("02-b", "2026-12-11T03:00:00+09:00")},
			"2 200 2026-12-11T03:00:00+09:00", "2 200 2026-12-11T03:00:00+09:00"},
		{"2 Completed is the last solve at or before F", []tlOp{tlS("01-a", tlAt("16:00")), tlS("02-b", tlAt("17:00")), tlS("03-c", tlAt("19:00"))},
			"2 200 " + tlAt("17:00"), "3 300 " + tlAt("19:00")},
		{"3 an unparsed solve time counts without F only", []tlOp{tlS("01-a", "garbage"), tlS("02-b", tlAt("17:00"))},
			"1 100 " + tlAt("17:00"), "2 200 garbage"},
		{"4 a hint after F is not counted, one before F is billed", []tlOp{tlS("02-b", tlAt("16:00")), tlH("01-a", 1, tlAt("17:00")), tlH("01-a", 2, tlAt("19:00"))},
			"1 90 " + tlAt("16:00"), "1 60 " + tlAt("16:00")},
		{"boundary: a hint at F is billed", []tlOp{tlS("02-b", tlAt("16:00")), tlH("01-a", 1, tlF)},
			"1 90 " + tlAt("16:00"), "1 90 " + tlAt("16:00")},
		{"boundary: a hint 1ns after F is not counted", []tlOp{tlS("02-b", tlAt("16:00")), tlH("01-a", 1, tlFPlus1)},
			"1 100 " + tlAt("16:00"), "1 90 " + tlAt("16:00")},
		{"a hint after a counted solve is free", []tlOp{tlS("01-a", tlAt("16:00")), tlH("01-a", 1, tlAt("17:00"))},
			"1 100 " + tlAt("16:00"), "1 100 " + tlAt("16:00")},
		{"a hint before a solve after F is billed, the solve not counted", []tlOp{tlH("01-a", 1, tlAt("17:00")), tlS("01-a", tlAt("19:00"))},
			"0 0 ", "1 90 " + tlAt("19:00")},
		{"the same instant: the larger text, whatever the map order", []tlOp{tlS("01-a", tlAt("17:00")), tlS("02-b", "2026-12-11T02:00:00+09:00"), tlS("03-c", "2026-12-10T17:00:00.0Z")},
			"3 300 2026-12-11T02:00:00+09:00", "3 300 2026-12-11T02:00:00+09:00"},
		{"a challenge outside the catalog counts nothing", []tlOp{tlS("01-a", tlAt("16:00")), tlS("99-gone", tlAt("17:00")), tlH("99-gone", 1, tlAt("17:00"))},
			"1 100 " + tlAt("16:00"), "1 100 " + tlAt("16:00")},
	} {
		x := newTL(t, c.ops...)
		x.freeze(t, tlF)
		for i := 0; i < 8; i++ { // each Tally walks the solves in a new map order
			if got := tlString(x.g.Tally().Standing("alice")); got != c.withF {
				t.Errorf("%s: with F = %q, want %q", c.name, got, c.withF)
			}
		}
		x.freeze(t, "")
		for i := 0; i < 7; i++ {
			if got := tlString(x.g.Tally().Standing("alice")); got != c.withou {
				t.Errorf("%s: F cleared = %q, want %q", c.name, got, c.withou)
			}
		}
		tl := x.g.Tally()
		st := tl.Standing("alice")
		if got := tlString(st); got != c.withou {
			t.Errorf("%s: F cleared = %q, want %q", c.name, got, c.withou)
		}
		// 10: without F, the Score is E1's UserScore over the same count.
		if us := x.g.UserScore("alice", st.Solved); us != st.Score {
			t.Errorf("%s: no F: Standing.Score %d, UserScore %d", c.name, st.Score, us)
		}
		if _, ok := tl.Deadline(); ok {
			t.Errorf("%s: F cleared, the Tally has a deadline", c.name)
		}
	}
	if got := tlString(newTL(t).g.Tally().Standing("nobody")); got != "0 0 " {
		t.Errorf("no record: %q", got)
	}
}

// V5a 5 (clear, move later, move earlier) and 6 (a future F is no F until the clock passes it).
func TestTally_V5a_5_6_FMovesAndTheFutureF(t *testing.T) {
	x := newTL(t, tlS("01-a", tlAt("16:00")), tlS("02-b", tlAt("19:00")), tlH("03-c", 1, tlAt("17:00")), tlH("03-c", 2, tlAt("19:30")))
	for _, c := range []struct{ f, want string }{
		{tlF, "1 90 " + tlAt("16:00")}, {"", "2 160 " + tlAt("19:00")},
		{tlAt("20:00"), "2 160 " + tlAt("19:00")}, {tlAt("19:00"), "2 190 " + tlAt("19:00")}, {tlF, "1 90 " + tlAt("16:00")},
	} {
		x.freeze(t, c.f)
		if got := tlString(x.g.Tally().Standing("alice")); got != c.want {
			t.Errorf("F %q: %q, want %q", c.f, got, c.want)
		}
	}

	y := newTL(t, tlS("01-a", tlAt("10:00")), tlH("02-b", 1, tlAt("11:00")))
	y.now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	none, cost := tlString(y.g.Tally().Standing("alice")), y.g.Tally().RevealCost("alice", "02-b", 2)
	y.freeze(t, tlF)
	if got, c := tlString(y.g.Tally().Standing("alice")), y.g.Tally().RevealCost("alice", "02-b", 2); got != none || c != cost || cost != 30 {
		t.Errorf("a future F: %q price %d, want %q price %d (as no F)", got, c, none, cost)
	}
	y.now = time.Date(2026, 12, 10, 19, 0, 0, 0, time.UTC)
	y.do(t, tlS("03-c", tlAt("18:30")), tlH("02-b", 2, tlAt("19:00")))
	if got, c := tlString(y.g.Tally().Standing("alice")), y.g.Tally().RevealCost("alice", "02-b", 3); got != "1 90 "+tlAt("10:00") || c != 0 {
		t.Errorf("the clock past F: %q price %d, want the 18:30 solve and the 19:00 hint not counted, price 0", got, c)
	}
}

// V5a 7: a Tally keeps its F; the next one takes the new F.
func TestTally_V5a_7_ATallyIsACopy(t *testing.T) {
	x := newTL(t, tlS("01-a", tlAt("16:00")), tlS("02-b", tlAt("19:00")))
	x.freeze(t, tlF)
	old := x.g.Tally()
	x.freeze(t, "")
	x.do(t, tlS("99-gone", tlAt("17:00")))
	f, ok := old.Deadline()
	if got := tlString(old.Standing("alice")); got != "1 100 "+tlAt("16:00") || !ok || !f.Equal(tlFTime) || old.RevealCost("alice", "03-c", 1) != 0 {
		t.Errorf("the old Tally moved: %q deadline (%v, %v) price %d", got, f, ok, old.RevealCost("alice", "03-c", 1))
	}
	if len(old.Records().Solved) != 2 {
		t.Errorf("the old Tally's records moved: %v", old.Records().Solved)
	}
	next := x.g.Tally()
	if _, ok := next.Deadline(); ok || tlString(next.Standing("alice")) != "2 200 "+tlAt("19:00") || next.RevealCost("alice", "03-c", 1) != 10 {
		t.Errorf("the next Tally: %q", tlString(next.Standing("alice")))
	}
}

// V5a 8: the displayed price is 0 once now is after F, the schedule's value up to F,
// and 0 for a hint of a solved challenge (addendum 1).
func TestTally_V5a_8_RevealCost(t *testing.T) {
	x := newTL(t, tlS("02-b", tlAt("16:00")))
	x.freeze(t, tlF)
	for _, c := range []struct {
		now  string
		cid  string
		idx  int
		want int
	}{
		{tlAt("17:00"), "01-a", 2, 30}, {tlF, "01-a", 2, 30}, {tlFPlus1, "01-a", 2, 0}, {tlAt("20:00"), "01-a", 1, 0},
		{tlAt("17:00"), "02-b", 1, 0}, {tlAt("17:00"), "01-a", 0, 0},
	} {
		x.now, _ = time.Parse(time.RFC3339Nano, c.now)
		if got := x.g.Tally().RevealCost("alice", c.cid, c.idx); got != c.want {
			t.Errorf("now %s, %s hint %d: %d, want %d", c.now, c.cid, c.idx, got, c.want)
		}
	}
	x.freeze(t, "")
	x.now = time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	if got := x.g.Tally().RevealCost("alice", "01-a", 2); got != 30 {
		t.Errorf("no F, now 20:00: %d, want 30", got)
	}
}

// V5a 11: a Tally that Grader.Tally did not issue answers nothing (it panics).
func TestTally_V5a_11_AZeroTallyPanics(t *testing.T) {
	var zero scoring.Tally
	for name, call := range map[string]func(scoring.Tally){
		"Standing":   func(tl scoring.Tally) { tl.Standing("alice") },
		"RevealCost": func(tl scoring.Tally) { tl.RevealCost("alice", "01-a", 1) },
		"Deadline":   func(tl scoring.Tally) { tl.Deadline() },
		"Records":    func(tl scoring.Tally) { tl.Records() },
	} {
		for kind, tl := range map[string]scoring.Tally{"zero value": zero, "composite literal": scoring.Tally{}, "new": *new(scoring.Tally)} {
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("%s on a %s returned instead of panicking", name, kind)
					}
				}()
				call(tl)
			}()
		}
	}
}

// The lane's mark (no deadline) is set in Unranked.Attach and nowhere else in the
// package, so scoring.New (the ranked Grader of internal/scoreboard/server.go)
// never carries it. TestUnranked_V5a_9 checks both Graders' Tallies on Stores with F.
func TestTally_NoDeadlineIsSetOnlyInAttach(t *testing.T) {
	sets := func(srcs map[string]string) (where []string, reads int) {
		fset := token.NewFileSet()
		for name, src := range srcs {
			f, err := parser.ParseFile(fset, name, src, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range f.Decls {
				fn := "(package level)"
				if fd, ok := d.(*ast.FuncDecl); ok {
					fn = fd.Name.Name
				}
				ast.Inspect(d, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.AssignStmt:
						for _, l := range n.Lhs {
							if lastName(l) == "noDeadline" {
								where = append(where, fn)
							}
						}
					case *ast.KeyValueExpr:
						if isIdent(n.Key, "noDeadline") {
							where = append(where, fn)
						}
					case *ast.SelectorExpr:
						if n.Sel.Name == "noDeadline" {
							reads++
						}
					}
					return true
				})
			}
		}
		return where, reads
	}
	srcs := packageSources(t)
	if where, reads := sets(srcs); len(where) != 1 || where[0] != "Attach" || reads < 2 {
		t.Fatalf("noDeadline is set in %v (%d references in %d files), want once, in Attach", where, reads, len(srcs))
	}
	for name, src := range map[string]string{
		"set in New":     "package scoring\nfunc New() *Grader { g := &Grader{}; g.noDeadline = true; return g }",
		"a literal in X": "package scoring\nfunc X() Grader { return Grader{noDeadline: true} }",
		"a package var":  "package scoring\nvar lane = Grader{noDeadline: true}",
	} {
		if where, _ := sets(map[string]string{"a.go": src}); len(where) != 1 || where[0] == "Attach" {
			t.Errorf("%s: found %v", name, where)
		}
	}
}
