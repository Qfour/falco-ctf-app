package scoreboard_test

// ADR-0058 addendum 1 D7′ through the real handler: a hint of a challenge the
// participant has solved costs nothing, every other hint costs the schedule.
//
//   - V9: the `detail.hints.penalty` shown before an open equals what the open
//     takes from the score, in GET journey and in GET me, for: solved (trigger,
//     evade by the Sweeper, investigate), not solved, NoHintPenalty, the evade
//     before the sweep / dirty / without the proof, the investigate partly right
//     / out of attempts. The unranked lane: TestHintAfterSolve_V10. The cases
//     around the deadline F come with it (PR E2).
//   - V10: hints of the unranked lane move neither the ranked score nor the rank.
//   - V11: a v3 database (no after_solve column) with a hint opened after the
//     solve gives the score and rank the old binary gave (billed).

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

const (
	hfTrigger = "01-tr"
	hfEvade   = "02-ev"
	hfTwo     = "03-two" // investigate: who, host
	hfOne     = "04-one" // investigate: who (3 attempts)
	hfTut     = "05-tut" // NoHintPenalty
	hfFlag    = "FALCO{dev-hf-ev}"
)

var hfYAML = map[string]string{
	hfTrigger: "type: trigger\nexpectedRules: [r-tr]\n",
	hfEvade: "type: evade\nexpectedFlag: " + hfFlag + "\nforbiddenRules: [r-bad]\nexpectedRules: [r-proof]\n" +
		"requireExfil: true\nrequireExpectedRuleFire: true\n",
	hfTwo: ansTwoYAML,
	hfOne: ansOneYAML,
	hfTut: "type: trigger\nexpectedRules: [r-tut]\nnoHintPenalty: true\n",
}

var hfSeats = []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"}

type hfFixture struct {
	*lnFixture // send / fire / exfil / hint / answer, clock moves 1 s per request
}

func newHFFixture(t *testing.T) *hfFixture {
	t.Helper()
	dir := t.TempDir()
	for id, y := range hfYAML {
		if err := os.MkdirAll(filepath.Join(dir, id), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id, "falco-rule.yaml"), []byte(y), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := catalog.Load(dir)
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	journeys := catalog.Journeys{}
	for id := range hfYAML {
		journeys[id] = catalog.Journey{ChallengeID: id, Title: id, Hints: catalog.JourneyHints{{Text: "a"}, {Text: "b"}, {Text: "c"}}}
	}
	var b strings.Builder
	b.WriteString("# falco-ctf answers v1 run=" + ansRun + "\n")
	for _, seat := range hfSeats {
		for _, q := range [][2]string{{hfTwo, "who"}, {hfTwo, "host"}, {hfOne, "who"}} {
			b.WriteString(strings.Join([]string{seat, q[0], q[1], ansValue(seat, q[0]+"-"+q[1])}, "\t") + "\n")
		}
	}
	tbl, err := edition.Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	judge, err := edition.NewJudge(tbl)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "scoreboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clock := newTestClock()
	srv := scoreboard.NewHandler(cat, st, slog.New(slog.NewJSONHandler(io.Discard, nil)),
		scoreboard.WithNow(clock.now),
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{fixtureAdminEmail}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}),
		scoreboard.WithJourneys(journeys),
		scoreboard.WithOrder([]string{hfTrigger, hfEvade, hfTwo, hfOne, hfTut}),
		scoreboard.WithEditionJudge(judge),
	)
	return &hfFixture{&lnFixture{t: t, clock: clock, st: st, srv: srv}}
}

// getJSON is a self-scoped GET (or an admin's) decoded as an object.
func (f *lnFixture) getJSON(target, email string) map[string]any {
	f.t.Helper()
	w := f.send("GET", target, email, nil)
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET %s: %d %s", target, w.Code, w.Body)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		f.t.Fatal(err)
	}
	return m
}

// sweep is one pass of the production Sweeper; like send, the clock then moves
// one second (a solve and a read at the same instant price the next hint at the
// schedule: the same instant is not "after", HintCost).
func (f *lnFixture) sweep() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.srv.Sweeper().Run(ctx)
	f.clock.advance(time.Second)
}

func hfInt(t *testing.T, v any, what string) int {
	t.Helper()
	n, ok := v.(float64)
	if !ok {
		t.Fatalf("%s = %v (%T), want a number", what, v, v)
	}
	return int(n)
}

// open opens hint idx of cid for user and returns the penalty the journey showed
// just before. It fails unless the journey's score and me's score each moved by
// exactly that much (V9), and unless idx was the hint the journey priced.
func (f *hfFixture) open(user, cid string, idx int) int {
	f.t.Helper()
	jPath := "/api/users/" + user + "/journey?mission=" + cid
	mePath := "/api/users/" + user + "/me"
	j := f.getJSON(jPath, lnSelf(user))
	hints := j["detail"].(map[string]any)["hints"].(map[string]any)
	if next := hfInt(f.t, hints["nextIndex"], "nextIndex"); next != idx {
		f.t.Fatalf("%s %s: nextIndex = %d, want %d", user, cid, next, idx)
	}
	shown := hfInt(f.t, hints["penalty"], "hints.penalty")
	jBefore := hfInt(f.t, j["score"], "journey score")
	meBefore := hfInt(f.t, f.getJSON(mePath, lnSelf(user))["score"], "me score")
	if jBefore < 50 {
		f.t.Fatalf("%s: score %d before the open is too low to see a penalty (the clamp at 0)", user, jBefore)
	}
	if w := f.hint(user, cid, idx); w.Code != http.StatusOK {
		f.t.Fatalf("hint %s %s %d: %d %s", user, cid, idx, w.Code, w.Body)
	}
	jAfter := hfInt(f.t, f.getJSON(jPath, lnSelf(user))["score"], "journey score")
	meAfter := hfInt(f.t, f.getJSON(mePath, lnSelf(user))["score"], "me score")
	if jBefore-jAfter != shown || meBefore-meAfter != shown {
		f.t.Errorf("%s %s hint %d: shown %d, journey score %d -> %d, me score %d -> %d",
			user, cid, idx, shown, jBefore, jAfter, meBefore, meAfter)
	}
	return shown
}

func (f *hfFixture) openAll(user, cid string, n int) []int {
	var out []int
	for i := 1; i <= n; i++ {
		out = append(out, f.open(user, cid, i))
	}
	return out
}

func (f *hfFixture) solved(user, cid string) bool { return f.st.IsSolved(user, cid) }

func TestHintAfterSolve_V9(t *testing.T) {
	f := newHFFixture(t)
	for _, u := range hfSeats {
		f.fire(u, "r-tr") // every seat solves the trigger: 100 points to spend
	}
	answer := func(user, cid, qid, value string) {
		t.Helper()
		w := f.send("POST", "/api/users/"+user+"/challenges/"+cid+"/questions/"+qid+"/answer", lnSelf(user), map[string]string{"answer": value})
		if w.Code != http.StatusOK {
			t.Fatalf("answer %s %s %s: %d %s", user, cid, qid, w.Code, w.Body)
		}
	}
	billed, free := "[10 30 50]", "[0 0 0]"
	cases := []struct {
		name, user, cid string
		setup           func()
		wantSolved      bool
		want            string
	}{
		{"not solved (evade untouched)", "u1", hfEvade, func() {}, false, billed},
		{"trigger solved", "u2", hfTrigger, func() {}, true, free},
		{"NoHintPenalty, not solved", "u2", hfTut, func() {}, false, free},
		{"evade: proof and receipt, before the sweep", "u3", hfEvade, func() {
			f.fire("u3", "r-proof")
			f.exfil("u3", hfEvade, hfFlag)
		}, false, "[10]"},
		{"evade: dirty, after a sweep", "u4", hfEvade, func() {
			f.fire("u4", "r-proof")
			f.exfil("u4", hfEvade, hfFlag)
			f.fire("u4", "r-bad")
			f.sweep()
		}, false, billed},
		{"evade: receipt without the proof, after a sweep", "u5", hfEvade, func() {
			f.exfil("u5", hfEvade, hfFlag)
			f.sweep()
		}, false, "[10 30]"},
		{"evade solved by the Sweeper", "u6", hfEvade, func() {
			f.fire("u6", "r-proof")
			f.exfil("u6", hfEvade, hfFlag)
			f.sweep()
		}, true, free},
		{"investigate: one of two questions right", "u7", hfTwo, func() {
			answer("u7", hfTwo, "who", ansValue("u7", hfTwo+"-who"))
		}, false, billed},
		{"investigate: out of attempts", "u8", hfOne, func() {
			for range 3 {
				answer("u8", hfOne, "who", "wrong")
			}
		}, false, "[10 30]"},
		{"investigate solved", "u7", hfOne, func() {
			answer("u7", hfOne, "who", ansValue("u7", hfOne+"-who"))
		}, true, free},
	}
	for _, c := range cases {
		c.setup()
		if got := f.solved(c.user, c.cid); got != c.wantSolved {
			t.Fatalf("%s: solved = %v, want %v (the fixture does not set up the case)", c.name, got, c.wantSolved)
		}
		n := strings.Count(c.want, " ") + 1
		if got := fmt.Sprint(f.openAll(c.user, c.cid, n)); got != c.want {
			t.Errorf("%s: shown penalties %s, want %s", c.name, got, c.want)
		}
	}
	// The reveal opened before the solve stays billed after it: u7 opened all three
	// 03-two hints unsolved; solving it now refunds nothing.
	before := hfInt(t, f.getJSON("/api/users/u7/me", lnSelf("u7"))["score"], "me score")
	answer("u7", hfTwo, "host", ansValue("u7", hfTwo+"-host"))
	if !f.solved("u7", hfTwo) {
		t.Fatal("u7 did not solve 03-two")
	}
	if after := hfInt(t, f.getJSON("/api/users/u7/me", lnSelf("u7"))["score"], "me score"); after != before+100 {
		t.Errorf("solving after the reveals: score %d -> %d, want +100 (the 90 stays deducted)", before, after)
	}
}

// V10: the unranked lane's hints (cost 0 there) move neither the ranked score nor
// the rank.
func TestHintAfterSolve_V10(t *testing.T) {
	f := newLnFixture(t, t.TempDir(), newTestClock())
	f.finishRanked(lnAlice)
	f.fire("bob", lnRuleRanked)
	rankedOf := func() string {
		me := f.getJSON("/api/users/"+lnAlice+"/me", lnSelf(lnAlice))
		st := f.getJSON("/api/state", fixtureAdminEmail)
		b, err := json.Marshal(st["leaderboard"])
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(me["score"], " ", me["rank"], " ", string(b))
	}
	before := rankedOf()
	for idx := 1; idx <= 2; idx++ {
		j := f.getJSON("/api/users/"+lnAlice+"/journey?mission="+lnUT, lnSelf(lnAlice))
		if p := hfInt(t, j["detail"].(map[string]any)["hints"].(map[string]any)["penalty"], "lane penalty"); p != 0 {
			t.Errorf("lane hint %d shows penalty %d, want 0", idx, p)
		}
		if w := f.hint(lnAlice, lnUT, idx); w.Code != http.StatusOK {
			t.Fatalf("lane hint %d: %d %s", idx, w.Code, w.Body)
		}
	}
	if len(f.lane.HintViews(lnAlice)[lnUT]) != 2 || len(f.st.HintViews(lnAlice)) != 0 {
		t.Fatalf("the lane's hints were not recorded in the lane's Store only")
	}
	if after := rankedOf(); after != before {
		t.Errorf("the lane's hints moved the ranked score / rank:\n before %s\n after  %s", before, after)
	}
}

// V11: a v3 database. The old binary's rows have no after_solve; one was opened
// after its solve. The new binary reads it as billed: the score and the rank are
// the old binary's. (If it were free, alice's 110 would be 200 and she would
// overtake bob's 190.)
func TestHintAfterSolve_V11_V3RowsStayBilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The v3 schema (no after_solve) and rows the old binary wrote.
	for _, q := range []string{
		`ALTER TABLE hint_views DROP COLUMN after_solve`,
		`PRAGMA user_version = 3`,
		`INSERT INTO solved (user, challenge, at) VALUES
			('alice', '01-recon', '2026-09-03T01:00:00Z'), ('alice', '02-evade', '2026-09-03T01:00:10Z'),
			('bob', '01-recon', '2026-09-03T01:00:20Z'), ('bob', '02-evade', '2026-09-03T01:00:30Z')`,
		`INSERT INTO hint_views (user, challenge, hint_idx, at) VALUES
			('alice', '01-recon', 1, '2026-09-03T01:05:00Z'), ('alice', '01-recon', 2, '2026-09-03T01:05:01Z'),
			('alice', '01-recon', 3, '2026-09-03T01:05:02Z'), ('bob', '01-recon', 1, '2026-09-03T00:59:00Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := store.Open(path)
	if err != nil {
		t.Fatalf("the new binary on a v3 db: %v", err)
	}
	t.Cleanup(func() { st2.Close() })
	for _, h := range st2.HintViewRecords("alice") {
		if h.AfterSolve != 0 {
			t.Fatalf("v3 row %+v: after_solve %d, want 0 (no backfill)", h, h.AfterSolve)
		}
	}
	f := &lnFixture{t: t, clock: newTestClock(), st: st2}
	f.srv = scoreboard.NewHandler(catalog.Catalog{
		"01-recon": {ID: "01-recon", Type: "trigger", ExpectedRules: []string{"Recon Rule"}},
		"02-evade": {ID: "02-evade", Type: "evade", ForbiddenRules: []string{"Recon Rule"}, ExpectedFlag: "FALCO{ok}"},
	}, st2, slog.New(slog.NewJSONHandler(io.Discard, nil)),
		scoreboard.WithNow(f.clock.now),
		scoreboard.WithExpectedEmailDomain(fixtureEmailDomain),
		scoreboard.WithAdminEmails([]string{fixtureAdminEmail}),
		scoreboard.WithAllowedOrigins([]string{fixtureOrigin}),
		scoreboard.WithOrder([]string{"01-recon", "02-evade"}),
	)
	want := map[string][2]int{"alice": {110, 2}, "bob": {190, 1}} // 200 - 90 / 200 - 10
	for u, w := range want {
		me := f.getJSON("/api/users/"+u+"/me", lnSelf(u))
		if s, r := hfInt(t, me["score"], "score"), hfInt(t, me["rank"], "rank"); s != w[0] || r != w[1] {
			t.Errorf("%s: score %d rank %d, want score %d rank %d (the old binary's)", u, s, r, w[0], w[1])
		}
	}
}
