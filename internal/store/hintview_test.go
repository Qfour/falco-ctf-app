package store_test

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/store"
)

// ADR-0058 addendum 1 V8: after_solve is 1 exactly when (user, challenge)
// already has a `solved` row, the first value stays, and a restart keeps it.

// afterSolveOf maps user's hints "challenge/idx" -> stored after_solve.
func afterSolveOf(s *store.Store, user string) string {
	out := map[string]int64{}
	for _, h := range s.HintViewRecords(user) {
		out[fmt.Sprintf("%s/%d", h.Challenge, h.HintIdx)] = h.AfterSolve
	}
	return fmt.Sprint(out)
}

func TestRecordHintView_AfterSolve(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hint := func(s *store.Store, user, cid string, idx int, at string) bool {
		t.Helper()
		newly, err := s.RecordHintView(user, cid, idx, at)
		must(err)
		return newly
	}
	hint(s, "alice", "01-c", 1, "2026-12-10T10:00:00Z") // before the solve: 0
	_, err = s.MarkSolved("alice", "01-c", "2026-12-10T10:00:01Z")
	must(err)
	if hint(s, "alice", "01-c", 1, "2026-12-10T10:00:02Z") { // re-open: stays 0
		t.Fatal("re-open after the solve reported newly")
	}
	hint(s, "alice", "01-c", 2, "2026-12-10T10:00:03Z") // after the solve: 1
	// Not "solved": another user's solve, another challenge, and every record
	// short of a `solved` row (receipt, proof, taint, step check, answers).
	_, err = s.MarkSolved("bob", "02-c", "2026-12-10T10:00:00Z")
	must(err)
	hint(s, "alice", "02-c", 1, "2026-12-10T10:00:04Z")
	hint(s, "carol", "01-c", 1, "2026-12-10T10:00:04Z")
	must(s.RecordExfil("dave", "01-c", "FALCO{dev-x}", "t"))
	must(s.RecordExpectedRuleFire("dave", "01-c", "Rule A", "t"))
	must(s.MarkDirty("dave", "01-c", "Rule B", "t"))
	must(s.SetStepCheck("dave", "01-c", 0, true, "t"))
	_, _, err = s.TryAnswerAttempt("dave", "01-c", "q1", 3)
	must(err)
	must(s.MarkAnswerCorrect("dave", "01-c", "q1"))
	hint(s, "dave", "01-c", 1, "2026-12-10T10:00:05Z")

	want := map[string]string{"alice": "map[01-c/1:0 01-c/2:1 02-c/1:0]", "carol": "map[01-c/1:0]", "dave": "map[01-c/1:0]"}
	check := func(label string, s *store.Store) {
		t.Helper()
		for user, w := range want {
			if got := afterSolveOf(s, user); got != w {
				t.Errorf("%s: %s after_solve = %s, want %s", label, user, got, w)
			}
		}
		if r := s.HintViewRecords("alice"); len(r) != 3 || r[0].User != "alice" || r[0].At.String() != "2026-12-10T10:00:00Z" {
			t.Errorf("%s: alice records = %+v, want 3 sorted, first `at` kept", label, r)
		}
		if n := s.HintAfterSolveUnordered(); n != 0 {
			t.Errorf("%s: unordered = %d, want 0", label, n)
		}
	}
	check("live", s)
	must(s.Close())
	s2, err := store.Open(path)
	must(err)
	defer s2.Close()
	check("after restart", s2)
	hint(s2, "alice", "01-c", 1, "2026-12-10T11:00:00Z")
	check("re-open after restart", s2)
	// After the admin reset the solve is gone: a new reveal is 0.
	_, err = s2.Reset()
	must(err)
	hint(s2, "alice", "01-c", 2, "2026-12-10T12:00:00Z")
	if got := afterSolveOf(s2, "alice"); got != "map[01-c/2:0]" {
		t.Errorf("after Reset: %s, want map[01-c/2:0]", got)
	}
}

// Each pair races a solve against a reveal. A solve seen before the reveal
// forces 1, a solve not seen after it forces 0. `make test` does not run with
// -race; running this with -race by hand (go test -race ./internal/store) is
// recommended when touching the lock around MarkSolved / RecordHintView.
func TestRecordHintView_ConcurrentWithMarkSolved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const n = 200
	pre, post := make([]bool, n), make([]bool, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		user := fmt.Sprintf("user%d", i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if _, err := s.MarkSolved(user, "01-c", "2026-12-10T10:00:00Z"); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			pre[i] = s.IsSolved(user, "01-c")
			if _, err := s.RecordHintView(user, "01-c", 1, "2026-12-10T10:00:00Z"); err != nil {
				t.Error(err)
			}
			post[i] = s.IsSolved(user, "01-c")
		}()
	}
	close(start)
	wg.Wait()
	got := make([]string, n)
	for i := range n {
		got[i] = afterSolveOf(s, fmt.Sprintf("user%d", i))
		if (pre[i] && got[i] != "map[01-c/1:1]") || (!post[i] && got[i] != "map[01-c/1:0]") ||
			(got[i] != "map[01-c/1:0]" && got[i] != "map[01-c/1:1]") {
			t.Errorf("user%d: %s with solved before=%v after=%v", i, got[i], pre[i], post[i])
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	for i := range n {
		if g := afterSolveOf(s2, fmt.Sprintf("user%d", i)); g != got[i] {
			t.Errorf("user%d after restart: %s, want %s", i, g, got[i])
		}
	}
}
