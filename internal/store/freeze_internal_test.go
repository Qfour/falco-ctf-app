package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// ADR-0058 D6 (PR E1): migration 5, the deadline log, Reset, and the Cutoff rule.

const freezeAdmin = "admin@ctf.local"

// setAt1 is a fixed setAt (stored as "2026-12-10T09:59:00Z").
var setAt1 = time.Date(2026, 12, 10, 18, 59, 0, 0, time.FixedZone("JST", 9*3600))

func reopen(t *testing.T, s *Store, path string) *Store {
	t.Helper()
	if s != nil {
		_ = s.Close()
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	return s2
}

func freezeRows(t *testing.T, s *Store) (n int) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT count(*) FROM freeze_log`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func wantFreeze(t *testing.T, s *Store, f *time.Time) {
	t.Helper()
	got, ok := s.Freeze().At()
	if f == nil && ok || f != nil && (!ok || !got.Equal(*f)) {
		t.Fatalf("Freeze = (%v, %v), want %v", got, ok, f)
	}
}

func TestMigrate_FreezeLogColumnSetIsPinned(t *testing.T) {
	s := reopen(t, nil, filepath.Join(t.TempDir(), "scoreboard.db"))
	var got string
	if err := s.db.QueryRow(`SELECT group_concat(name || ':' || type || ':' || "notnull" || ':' || pk, ' ')
		FROM (SELECT * FROM pragma_table_info('freeze_log') ORDER BY cid)`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "id:INTEGER:0:1 set_at:TEXT:1:0 freeze_at:TEXT:0:0 set_by:TEXT:1:0"; got != want {
		t.Fatalf("freeze_log columns = %q, want %q", got, want)
	}
	if _, err := s.db.Exec(`INSERT INTO freeze_log (set_at, freeze_at, set_by) VALUES ('t', NULL, '')`); err == nil {
		t.Fatal("a row with an empty set_by was stored, want the CHECK to refuse it")
	}
}

// A database from before migration 5 gains the empty log (no deadline); rolled back to 4 and
// re-upgraded, the table and its rows stay (the CHANGELOG rollback note).
func TestMigrate_OlderDBGainsFreezeLog(t *testing.T) {
	path := v3DB(t, `INSERT INTO solved VALUES ('alice', '01-c', '2026-12-10T10:00:00Z');`)
	s := reopen(t, nil, path)
	if got := userVersion(t, s.db); got != 5 {
		t.Fatalf("user_version = %d, want 5", got)
	}
	wantFreeze(t, s, nil)
	if !s.IsSolved("alice", "01-c") {
		t.Fatal("the v3 solve is gone")
	}
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if _, _, err := s.SetFreeze(&f, freezeAdmin, setAt1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`PRAGMA user_version = 4`); err != nil {
		t.Fatal(err)
	}
	wantFreeze(t, reopen(t, s, path), &f)
}

func TestFreeze_SetClearReopenAndTheLastRowWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s := reopen(t, nil, path)
	wantFreeze(t, s, nil)

	// Not UTC, with nanoseconds: stored as RFC3339Nano UTC, the same instant.
	f1 := time.Date(2026, 12, 10, 19, 0, 0, 500, time.FixedZone("JST", 9*3600))
	if _, _, err := s.SetFreeze(&f1, freezeAdmin, setAt1); err != nil {
		t.Fatal(err)
	}
	wantFreeze(t, s, &f1)
	var text, by, setAt string
	if err := s.db.QueryRow(`SELECT freeze_at, set_by, set_at FROM freeze_log`).Scan(&text, &by, &setAt); err != nil {
		t.Fatal(err)
	}
	if text != "2026-12-10T10:00:00.0000005Z" || by != freezeAdmin || setAt != "2026-12-10T09:59:00Z" {
		t.Fatalf("row = (%q, %q, %q)", text, by, setAt)
	}
	s = reopen(t, s, path)
	wantFreeze(t, s, &f1)

	if _, _, err := s.SetFreeze(nil, freezeAdmin, setAt1); err != nil {
		t.Fatal(err)
	}
	wantFreeze(t, s, nil)
	s = reopen(t, s, path)
	wantFreeze(t, s, nil)

	f2 := f1.Add(time.Hour)
	if _, _, err := s.SetFreeze(&f2, "admin2@ctf.local", setAt1); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, s, path)
	wantFreeze(t, s, &f2)
	if n := freezeRows(t, s); n != 3 {
		t.Fatalf("freeze_log rows = %d, want 3 (append-only)", n)
	}
}

// A refused or failed SetFreeze leaves the deadline in effect as it was and
// returns it; an input refusal is ErrInvalidFreeze, a failed write is not.
func TestSetFreeze_RefusalsKeepTheDeadline(t *testing.T) {
	s := reopen(t, nil, filepath.Join(t.TempDir(), "scoreboard.db"))
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if _, _, err := s.SetFreeze(&f, freezeAdmin, setAt1); err != nil {
		t.Fatal(err)
	}
	// Year 10000 formats to text RFC3339 cannot read: written, it would stop the next Open.
	far := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	var zero time.Time
	for _, c := range []struct {
		name  string
		f     *time.Time
		by    string
		setAt time.Time
	}{
		{"an empty identity", nil, "", setAt1},
		{"an empty identity with the value in effect", &f, "", setAt1},
		{"a deadline that does not read back", &far, freezeAdmin, setAt1},
		{"a zero deadline (non-nil)", &zero, freezeAdmin, setAt1},
		{"a zero setAt", nil, freezeAdmin, zero},
		{"a setAt that does not read back", nil, freezeAdmin, far},
	} {
		cut, changed, err := s.SetFreeze(c.f, c.by, c.setAt)
		if !errors.Is(err, ErrInvalidFreeze) || changed {
			t.Errorf("%s: err %v changed %v, want ErrInvalidFreeze and no change", c.name, err, changed)
		}
		if got, ok := cut.At(); !ok || !got.Equal(f) {
			t.Errorf("%s: returned (%v, %v), want the deadline in effect", c.name, got, ok)
		}
	}
	if _, err := s.db.Exec(`CREATE TRIGGER no_insert BEFORE INSERT ON freeze_log BEGIN SELECT RAISE(ABORT, 'x'); END;`); err != nil {
		t.Fatal(err)
	}
	cut, changed, err := s.SetFreeze(nil, freezeAdmin, setAt1)
	if err == nil || changed || errors.Is(err, ErrInvalidFreeze) {
		t.Errorf("a failed write: err %v changed %v, want a non-input error", err, changed)
	}
	if got, ok := cut.At(); !ok || !got.Equal(f) {
		t.Errorf("a failed write: returned (%v, %v), want the deadline in effect", got, ok)
	}
	wantFreeze(t, s, &f)
	if n := freezeRows(t, s); n != 1 {
		t.Fatalf("freeze_log rows = %d, want 1", n)
	}
}

// The value in effect again (the same instant in another zone, or none and
// none) appends no row and reports changed false; a different one appends.
func TestSetFreeze_TheSameValueAppendsNoRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s := reopen(t, nil, path)
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	same := f.In(time.FixedZone("JST", 9*3600))
	later := f.Add(time.Nanosecond)
	for i, c := range []struct {
		f       *time.Time
		changed bool
		rows    int
	}{
		{nil, false, 0}, {&f, true, 1}, {&same, false, 1}, {&f, false, 1},
		{&later, true, 2}, {nil, true, 3}, {nil, false, 3},
	} {
		cut, changed, err := s.SetFreeze(c.f, freezeAdmin, setAt1)
		got, ok := cut.At()
		if err != nil || changed != c.changed || (c.f == nil) == ok || ok && !got.Equal(*c.f) {
			t.Fatalf("step %d: (%v, %v) changed %v err %v, want %v changed %v", i, got, ok, changed, err, c.f, c.changed)
		}
		if n := freezeRows(t, s); n != c.rows {
			t.Fatalf("step %d: freeze_log rows = %d, want %d", i, n, c.rows)
		}
		wantFreeze(t, s, c.f)
	}
	wantFreeze(t, reopen(t, s, path), nil)
}

// Snapshot's HintRecords and Freeze are the store's own: per user, the records
// HintViewRecords returns, in its order (after_solve 0 and 1, an unparsed time);
// no key for a user without a hint; Freeze as Freeze() before and after a set
// and after a clear.
func TestSnapshot_HintRecordsAndFreezeAreTheStoresOwn(t *testing.T) {
	s := reopen(t, nil, filepath.Join(t.TempDir(), "scoreboard.db"))
	for _, op := range []struct {
		user, cid string
		idx       int
		at        string
	}{
		{"alice", "02-b", 2, "2026-12-10T09:00:00Z"},
		{"alice", "01-a", 0, "2026-12-10T10:00:00Z"}, // idx 0: the solve
		{"alice", "01-a", 3, "garbage"},
		{"alice", "01-a", 1, "2026-12-10T10:00:01Z"},
		{"alice", "00-z", 1, "2026-12-10T08:00:00Z"},
		{"alice", "02-b", 1, "2026-12-10T09:30:00Z"},
		{"bob", "01-a", 1, "not-a-time"},
		{"bob", "00-z", 2, "2026-12-10T11:00:00Z"},
		{"carol", "01-a", 0, "2026-12-10T12:00:00Z"},
	} {
		var err error
		if op.idx == 0 {
			_, err = s.MarkSolved(op.user, op.cid, op.at)
		} else {
			_, err = s.RecordHintView(op.user, op.cid, op.idx, op.at)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	text := func(hs []HintView) (out []string) {
		for _, h := range hs {
			out = append(out, fmt.Sprintf("%s|%s|%d|%q|%v|%d", h.User, h.Challenge, h.HintIdx, h.At.String(), h.At.Valid(), h.AfterSolve))
		}
		return out
	}
	for i := 0; i < 5; i++ { // each Snapshot walks the records in a new map order
		snap := s.Snapshot()
		for _, u := range []string{"alice", "bob"} {
			got, want := text(snap.HintRecords[u]), text(s.HintViewRecords(u))
			if !slices.Equal(got, want) {
				t.Fatalf("%s: Snapshot().HintRecords = %v, HintViewRecords = %v", u, got, want)
			}
		}
		kinds := map[string]bool{}
		for _, h := range snap.HintRecords["alice"] {
			kinds[fmt.Sprint("after_solve ", h.AfterSolve)] = true
			kinds[fmt.Sprint("parsed ", h.At.Valid())] = true
		}
		if len(snap.HintRecords["alice"]) != 5 || len(kinds) != 4 {
			t.Fatalf("alice's records %v: want 5 with after_solve 0 and 1, parsed and unparsed times", kinds)
		}
		if _, ok := snap.HintRecords["carol"]; ok || len(snap.HintRecords) != 2 || s.HintViewRecords("carol") != nil {
			t.Fatalf("a user without a hint has a key: %v", snap.HintRecords)
		}
	}
	same := func(step string) {
		t.Helper()
		sf, sok := s.Snapshot().Freeze.At()
		ff, fok := s.Freeze().At()
		if sok != fok || !sf.Equal(ff) {
			t.Fatalf("%s: Snapshot().Freeze = (%v, %v), Freeze() = (%v, %v)", step, sf, sok, ff, fok)
		}
	}
	same("no deadline")
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		step string
		f    *time.Time
	}{{"set", &f}, {"moved", new(time.Time)}, {"cleared", nil}} {
		if c.step == "moved" {
			*c.f = f.Add(time.Hour)
		}
		if _, _, err := s.SetFreeze(c.f, freezeAdmin, setAt1); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Freeze().At(); ok != (c.f != nil) {
			t.Fatalf("%s: Freeze() has a deadline %v", c.step, ok)
		}
		same(c.step)
	}
}

// Reset clears the log with the solves, in one transaction.
func TestReset_ClearsTheFreezeLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s := reopen(t, nil, path)
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if _, _, err := s.SetFreeze(&f, freezeAdmin, setAt1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	wantFreeze(t, s, nil)
	s = reopen(t, s, path)
	wantFreeze(t, s, nil)
	if n := freezeRows(t, s); n != 0 {
		t.Fatalf("freeze_log rows after Reset = %d, want 0", n)
	}

	// The log's delete fails: nothing is cleared, the solve and F stay.
	if _, _, err := s.SetFreeze(&f, freezeAdmin, setAt1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkSolved("alice", "01-c", "2026-12-10T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER no_delete BEFORE DELETE ON freeze_log BEGIN SELECT RAISE(ABORT, 'x'); END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reset(); err == nil {
		t.Fatal("Reset reported success with the log's delete failing")
	}
	wantFreeze(t, s, &f)
	s = reopen(t, s, path)
	if wantFreeze(t, s, &f); !s.IsSolved("alice", "01-c") {
		t.Fatal("a failed Reset cleared the solve")
	}
}

// Only the last row is read; a deadline in effect that does not parse refuses
// the Open instead of reading as none (which would count every late record).
func TestOpen_TheDeadlineInEffectMustParse(t *testing.T) {
	good := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, rows string
		ok         bool
		want       *time.Time
	}{
		{"last row does not parse", `(1, 't', '2026-12-10T18:00:00Z', 'a'), (2, 't', '18:00', 'a')`, false, nil},
		{"last row empty text", `(1, 't', '', 'a')`, false, nil},
		{"an earlier row does not parse", `(1, 't', 'garbage', 'a'), (2, 't', '2026-12-10T18:00:00Z', 'a')`, true, &good},
		{"cleared after a bad row", `(1, 't', 'garbage', 'a'), (2, 't', NULL, 'a')`, true, nil},
		{"the highest id wins, not the insert order", `(9, 't', '2026-12-10T18:00:00Z', 'a'), (3, 't', NULL, 'a')`, true, &good},
	} {
		path := filepath.Join(t.TempDir(), "scoreboard.db")
		s := reopen(t, nil, path)
		if _, err := s.db.Exec(`INSERT INTO freeze_log (id, set_at, freeze_at, set_by) VALUES ` + c.rows); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		s2, err := Open(path)
		if !c.ok {
			if err == nil || !strings.Contains(err.Error(), "freeze_at") {
				t.Errorf("%s: Open err = %v, want a refusal naming freeze_at", c.name, err)
			}
			if s2 != nil {
				_ = s2.Close()
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		wantFreeze(t, s2, c.want)
		_ = s2.Close()
	}
}

func TestCutoff(t *testing.T) {
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	solve := func(s string) SolveTime { return ParseSolveTime(s) }
	hint := func(s string) HintTime { return ParseHintTime(s) }
	var none Cutoff
	cut := NewCutoff(f)
	for _, c := range []struct {
		name string
		got  bool
		want bool
	}{
		{"no F: a solve counts", none.CountsSolve(solve("2099-01-01T00:00:00Z")), true},
		{"no F: an unparsed solve counts", none.CountsSolve(solve("garbage")), true},
		{"no F: a hint counts", none.CountsHint(hint("2099-01-01T00:00:00Z")), true},
		{"solve before F", cut.CountsSolve(solve("2026-12-10T17:59:59.999999999Z")), true},
		{"solve at F", cut.CountsSolve(solve("2026-12-11T03:00:00+09:00")), true},
		{"solve 1ns after F", cut.CountsSolve(solve("2026-12-10T18:00:00.000000001Z")), false},
		{"unparsed solve with F (later than every time)", cut.CountsSolve(solve("garbage")), false},
		{"empty solve with F", cut.CountsSolve(solve("")), false},
		{"hint at F", cut.CountsHint(hint("2026-12-10T18:00:00Z")), true},
		{"hint 1ns after F", cut.CountsHint(hint("2026-12-10T18:00:00.000000001Z")), false},
		{"unparsed hint with F (counts: billed side)", cut.CountsHint(hint("garbage")), true},
		{"empty hint with F", cut.CountsHint(hint("")), true},
	} {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if _, ok := none.At(); ok {
		t.Error("the zero Cutoff has a deadline")
	}
}

// HintViewIfOpened is the record RecordHintView writes, and it writes nothing.
func TestHintViewIfOpened_IsWhatRecordHintViewWrites(t *testing.T) {
	s := reopen(t, nil, filepath.Join(t.TempDir(), "scoreboard.db"))
	for i, solveFirst := range []bool{false, true} {
		user := []string{"bob", "alice"}[i]
		if solveFirst {
			if _, err := s.MarkSolved(user, "01-c", "2026-12-10T10:00:00Z"); err != nil {
				t.Fatal(err)
			}
		}
		h, solve, solved := s.HintViewIfOpened(user, "01-c", 2, "2026-12-10T10:00:01Z")
		if len(s.HintViewRecords(user)) != 0 {
			t.Fatal("HintViewIfOpened wrote a record")
		}
		if want := int64(i); h.AfterSolve != want || solved != solveFirst || h.HintIdx != 2 || h.At.String() != "2026-12-10T10:00:01Z" {
			t.Fatalf("%s: HintViewIfOpened = %+v solved %v, want after_solve %d", user, h, solved, want)
		}
		if solveFirst && solve.String() != "2026-12-10T10:00:00Z" {
			t.Fatalf("%s: solve = %q", user, solve.String())
		}
		if _, err := s.RecordHintView(user, "01-c", 2, "2026-12-10T10:00:01Z"); err != nil {
			t.Fatal(err)
		}
		if r := s.HintViewRecords(user); len(r) != 1 || r[0].AfterSolve != h.AfterSolve {
			t.Fatalf("%s: written %+v, shown after_solve %d", user, r, h.AfterSolve)
		}
	}
}
