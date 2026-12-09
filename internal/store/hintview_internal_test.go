package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// ADR-0058 addendum 1 V8 / V11: migration 4 and the load of hint_views.

// v3DB is a database as a binary without migration 4 leaves it, plus seed.
func v3DB(t *testing.T, seed string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := migrate(db, migrations[:3]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return path
}

func TestMigrate_HintViewsColumnSetIsPinned(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var got string
	if err := s.db.QueryRow(`SELECT group_concat(name || ':' || type || ':' || "notnull" || ':' || coalesce(dflt_value, '') || ':' || pk, ' ')
		FROM (SELECT * FROM pragma_table_info('hint_views') ORDER BY cid)`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "user:TEXT:1::1 challenge:TEXT:1::2 hint_idx:INTEGER:1::3 at:TEXT:1::0 after_solve:INTEGER:1:0:0"; got != want {
		t.Fatalf("hint_views columns = %q, want %q (after_solve defaults to 0 = billed)", got, want)
	}
}

// V11 (store side): a v3 row opened after the solve is read as 0 (no backfill).
func TestMigrate_V3HintViewsStayBilled(t *testing.T) {
	s, err := Open(v3DB(t, `INSERT INTO solved VALUES ('alice', '01-c', '2026-09-03T10:00:00Z');
		INSERT INTO hint_views VALUES ('alice', '01-c', 1, '2026-09-03T09:00:00Z'), ('alice', '01-c', 2, '2026-09-03T11:00:00Z');`))
	if err != nil {
		t.Fatalf("Open on a v3 db: %v", err)
	}
	defer func() { _ = s.Close() }()
	if got := userVersion(t, s.db); got != 4 || latestSchemaVersion(migrations) != 4 {
		t.Fatalf("user_version = %d, want 4 (the latest)", got)
	}
	r := s.HintViewRecords("alice")
	if len(r) != 2 || r[0].AfterSolve != 0 || r[1].AfterSolve != 0 || r[1].At.String() != "2026-09-03T11:00:00Z" {
		t.Fatalf("v3 rows after the upgrade = %+v, want both after_solve 0, `at` kept", r)
	}
}

// A database stamped v4 without the column, or with another definition of it,
// refuses to open rather than reading every hint as some default.
func TestOpen_FailsWhenAfterSolveUnreadable(t *testing.T) {
	for name, seed := range map[string]string{
		"missing (load)":       `PRAGMA user_version = 4;`,
		"wrong type (migrate)": `ALTER TABLE hint_views ADD COLUMN after_solve TEXT NOT NULL DEFAULT '1';`,
		// The free side's default: a row written without the column would read 1.
		"default 1 (migrate)": `ALTER TABLE hint_views ADD COLUMN after_solve INTEGER NOT NULL DEFAULT 1;`,
		// No NOT NULL: a row could hold NULL.
		"nullable (migrate)": `ALTER TABLE hint_views ADD COLUMN after_solve INTEGER DEFAULT 0;`,
	} {
		if s, err := Open(v3DB(t, seed)); err == nil || !strings.Contains(err.Error(), "after_solve") {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("%s: Open err = %v, want a refusal naming after_solve", name, err)
		}
	}
}

// The CHANGELOG upgrade note: an older binary refuses a v4 database; after the
// recovery (user_version = 3) the rows it writes are 0, and a re-upgrade keeps
// the column and every value.
func TestMigrate_RollbackFromV4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkSolved("alice", "01-c", "2026-12-10T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordHintView("alice", "01-c", 1, "2026-12-10T10:00:01Z"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate(db, migrations[:3]); err == nil || !strings.Contains(err.Error(), "newer than this binary supports") {
		t.Fatalf("old binary on a v4 db: err = %v, want the downgrade refusal", err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(db, migrations[:3]); err != nil {
		t.Fatalf("old binary after the recovery: %v", err)
	}
	// The old binary's own write (it knows no after_solve column).
	if _, err := db.Exec(`INSERT INTO hint_views (user, challenge, hint_idx, at) VALUES ('alice', '01-c', 2, '2026-12-10T10:00:02Z')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("re-upgrade: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if r := s2.HintViewRecords("alice"); len(r) != 2 || r[0].AfterSolve != 1 || r[1].AfterSolve != 0 {
		t.Fatalf("after the re-upgrade = %+v, want hint 1 = 1 (kept), hint 2 = 0 (old binary)", r)
	}
}

// V8: the start-up count of after_solve = 1 rows whose time is not strictly
// after the solve's; 0 and other values are not counted and stay as stored.
func TestLoad_CountsAfterSolveRowsOutOfOrder(t *testing.T) {
	s, err := Open(v3DB(t, `INSERT INTO solved VALUES ('u', 'ok', '2026-12-10T10:00:00Z'), ('u', 'eq', '2026-12-10T10:00:00Z'),
		  ('u', 'rev', '2026-12-10T10:00:00Z'), ('u', 'hbad', '2026-12-10T10:00:00Z'), ('u', 'sbad', 'garbage'),
		  ('u', 'zero', '2026-12-10T10:00:00Z'), ('u', 'two', '2026-12-10T10:00:00Z');
		ALTER TABLE hint_views ADD COLUMN after_solve INTEGER NOT NULL DEFAULT 0;
		INSERT INTO hint_views VALUES ('u', 'ok', 1, '2026-12-10T10:00:00.5Z', 1), ('u', 'eq', 1, '2026-12-10T19:00:00+09:00', 1),
		  ('u', 'rev', 1, '2026-12-10T09:59:59Z', 1), ('u', 'hbad', 1, 'garbage', 1), ('u', 'sbad', 1, '2026-12-10T10:00:01Z', 1),
		  ('u', 'nosolve', 1, '2026-12-10T10:00:01Z', 1), ('u', 'zero', 1, '2026-12-10T09:00:00Z', 0), ('u', 'two', 1, '2026-12-10T09:00:00Z', 2);`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if got := s.HintAfterSolveUnordered(); got != 5 {
		t.Fatalf("unordered = %d, want 5 (eq, rev, hbad, sbad, nosolve)", got)
	}
	var got []int64
	for _, h := range s.HintViewRecords("u") {
		got = append(got, h.AfterSolve)
	}
	// sorted by challenge: eq hbad nosolve ok rev sbad two zero
	if want := []int64{1, 1, 1, 1, 1, 1, 2, 0}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stored after_solve = %v, want %v (unchanged)", got, want)
	}
}
