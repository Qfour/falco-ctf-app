package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ADR-0058 D6 (PR E1): migration 5, the deadline log, Reset, and the Cutoff rule.

const freezeAdmin = "admin@ctf.local"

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
	if err := s.SetFreeze(&f, freezeAdmin, "t1"); err != nil {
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
	if err := s.SetFreeze(&f1, freezeAdmin, "2026-12-10T09:59:00Z"); err != nil {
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

	if err := s.SetFreeze(nil, freezeAdmin, "t2"); err != nil {
		t.Fatal(err)
	}
	wantFreeze(t, s, nil)
	s = reopen(t, s, path)
	wantFreeze(t, s, nil)

	f2 := f1.Add(time.Hour)
	if err := s.SetFreeze(&f2, "admin2@ctf.local", "t3"); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, s, path)
	wantFreeze(t, s, &f2)
	if n := freezeRows(t, s); n != 3 {
		t.Fatalf("freeze_log rows = %d, want 3 (append-only)", n)
	}
}

// A refused or failed SetFreeze leaves the deadline in effect as it was.
func TestSetFreeze_RefusalsKeepTheDeadline(t *testing.T) {
	s := reopen(t, nil, filepath.Join(t.TempDir(), "scoreboard.db"))
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := s.SetFreeze(&f, freezeAdmin, "t"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFreeze(nil, "", "t"); err == nil {
		t.Error("an empty identity was accepted")
	}
	// Year 10000 formats to text RFC3339 cannot read: written, it would stop the next Open.
	far := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.SetFreeze(&far, freezeAdmin, "t"); err == nil {
		t.Error("a deadline that does not read back was accepted")
	}
	if _, err := s.db.Exec(`CREATE TRIGGER no_insert BEFORE INSERT ON freeze_log BEGIN SELECT RAISE(ABORT, 'x'); END;`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFreeze(nil, freezeAdmin, "t"); err == nil {
		t.Error("a failed write reported success")
	}
	wantFreeze(t, s, &f)
	if n := freezeRows(t, s); n != 1 {
		t.Fatalf("freeze_log rows = %d, want 1", n)
	}
}

// Reset clears the log with the solves, in one transaction.
func TestReset_ClearsTheFreezeLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s := reopen(t, nil, path)
	f := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := s.SetFreeze(&f, freezeAdmin, "t"); err != nil {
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
	if err := s.SetFreeze(&f, freezeAdmin, "t"); err != nil {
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
