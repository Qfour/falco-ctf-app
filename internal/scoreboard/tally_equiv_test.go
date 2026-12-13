package scoreboard_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/identity"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

// ADR-0058 addendum 2 V5a 10 (PR E2a): with no deadline, Tally.Standing gives what
// the api's leaderboard (/api/state: solved, score, earliest) and Me (score,
// solved_count) give today, on the 9/3 golden input stream (hints billed and free,
// taint, reset, sweep, restart) in both compositions. A Grader built as
// internal/scoreboard/server.go builds the ranked one (scoring.New + WithOrder,
// the default points) reads the handler's Store. E2b removes the api's own
// computation; this test is the check before that.
func TestTally_V5a_10_StandingIsTheLeaderboardWithoutF(t *testing.T) {
	for _, id := range g93Compositions {
		t.Run(id, func(t *testing.T) {
			files := g93FilesOf(id)
			dir := filepath.Join(g93RepoRoot, "challenges")
			scored, err := catalog.LoadScored(dir, files.composition, "")
			if err != nil {
				t.Fatal(err)
			}
			shown, err := catalog.LoadHintInputs(dir, files.composition, scored.Catalog)
			if err != nil {
				t.Fatal(err)
			}
			f := &g93Fixture{t: t, dbPath: filepath.Join(t.TempDir(), "scoreboard.db"),
				clock: time.Date(2026, 9, 3, 1, 0, 0, 0, time.UTC), scored: scored, shown: shown}
			f.open()
			t.Cleanup(func() { f.st.Close() })
			var users []string
			seen := map[string]bool{}
			for _, o := range g93Stream() {
				if o.user != "" && identity.ValidSeat(o.user) && !seen[o.user] {
					seen[o.user] = true
					users = append(users, o.user)
				}
			}
			for i, o := range g93Stream() {
				f.run(i+1, o, users)
			}

			tally := scoring.New(scored.Catalog, f.st, f.now).WithOrder(scored.Order).Tally()
			if _, ok := tally.Deadline(); ok {
				t.Fatal("the stream sets no deadline")
			}
			lb := f.state().Leaderboard
			billed := 0
			for _, e := range lb {
				st := tally.Standing(e.User)
				earliest := "9999"
				if st.Solved > 0 {
					earliest = st.Completed.String()
				}
				if st.Solved != e.Solved || st.Score != e.Score || earliest != e.Earliest {
					t.Errorf("%s: Standing (%d, %d, %q), leaderboard (%d, %d, %q)", e.User, st.Solved, st.Score, earliest, e.Solved, e.Score, e.Earliest)
				}
				if st.Score != st.Solved*scoring.DefaultPointsPerSolve {
					billed++
				}
			}
			for u, p := range f.participants(users) {
				if st := tally.Standing(u); st.Score != p.Me.Score || st.Solved != p.Me.SolvedCount {
					t.Errorf("%s: Standing (%d, %d), me (score %d, solved_count %d)", u, st.Score, st.Solved, p.Me.Score, p.Me.SolvedCount)
				}
			}
			// fail closed: an empty board or one without a billed hint proves little
			if len(lb) < 5 || billed == 0 {
				t.Fatalf("%d leaderboard rows, %d with a billed hint: the stream did not run", len(lb), billed)
			}
		})
	}
}
