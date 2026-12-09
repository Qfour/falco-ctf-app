package scoreboard_test

// ADR-0057 V-C9-1 (S7a, design C9 (e)): "after playing unranked", on the 9/3 stories.
//
// Neither 9/3 story has an unranked lane, so each runs here as a SYNTHETIC story: the same
// ranked lane (the composition's challenges, in its order) plus an unranked lane of real
// challenges outside it (g93Unranked). The same input stream as the 9/3 golden
// (g93Stream, through the same fixture: real handler, real Stores, the restart) runs on
// it, and then alice, who has solved every ranked challenge, plays the lane (hints, the
// lane's rules, a rule a ranked challenge forbids, submit / exfil / reset-dirty on the
// lane, both sweepers, a restart).
//
//   - The ranked part must equal the 9/3 golden EXACTLY: the order, every step of the
//     stream, the participants and the state sections of testdata/compat-0903/<id>.golden.json
//     (the scope digest and the generated values are the real story's and are not
//     compared: the synthetic story is not generated). The stream already touches the
//     lane while it is closed (erin's submit and Falco event of 12-cover-tracks), and those
//     steps must answer as they do in the golden, where 12 is outside the scope.
//     The existing file is NEVER changed for this test: a difference here is a broken
//     invariant of the lane, not a golden to refresh.
//   - The lane's part is its own file, testdata/compat-0903/<id>.unranked.golden.json, in the
//     same discipline as the 9/3 golden: the test never writes it; when it is missing or
//     differs, the actual value is logged on one line (`GOLDEN-JSON <id>.unranked <json>`)
//     and the test fails. A human puts the value in the file after checking it.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/catalogtest"
	"github.com/Qfour/falco-ctf-app/internal/identity"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

// g93Unranked is the synthetic story's unranked lane: real challenges outside both 9/3
// stories (12-cover-tracks is the one the stream already names, as outside the scope).
var g93Unranked = []string{"11-cloud-cred-hunt", "12-cover-tracks", "13-archive-loot"}

// g93Player is the participant who plays the lane: she solves every ranked challenge in
// the stream, in both compositions.
const g93Player = "alice"

// g93Tail is what g93Player does on the lane after the stream.
func g93Tail() []g93Op {
	const (
		c03 = "03-stealth-read"
		c11 = "11-cloud-cred-hunt"
		c12 = "12-cover-tracks"
		c13 = "13-archive-loot"
		u   = g93Player
	)
	return []g93Op{
		{kind: "hint", user: u, cid: c12, i: 1},
		{kind: "hint", user: u, cid: c12, i: 1}, // already open
		{kind: "hint", user: u, cid: c12, i: 3}, // hint 2 is not open
		{kind: "fire", user: u, cid: c12, list: "expected", i: 0},
		{kind: "fire", user: u, cid: c12, list: "expected", i: 0},  // a second solve of a trigger
		{kind: "fire", user: u, cid: c03, list: "forbidden", i: 0}, // a ranked evade's forbidden rule
		{kind: "submit", user: u, cid: c12, flag: "correct"},       // a trigger of the lane: no flag
		{kind: "exfil", user: u, cid: c12, flag: "correct"},
		{kind: "reset", user: u, cid: c12}, // reset-dirty on a trigger of the open lane
		{kind: "fire", user: u, cid: c11, list: "expected", i: 0},
		{kind: "hint", user: u, cid: c13, i: 1},
		{kind: "sweep"},
	}
}

// g93TailStep is one step of the tail: the step as the stream's, and the lane's solves.
type g93TailStep struct {
	g93StepResult
	UnrankedSolves int `json:"unrankedSolves"`
}

// g93LaneSeat is what the lane's Store holds for one participant.
type g93LaneSeat struct {
	Solved  []g93Solve          `json:"solved"`
	Hints   map[string][]int    `json:"hints"`
	Dirty   map[string][]string `json:"dirty"`
	Current string              `json:"current"`
	Score   int                 `json:"score"`
}

// g93UnrankedGolden is the lane's golden.
type g93UnrankedGolden struct {
	Lane         []string               `json:"lane"`
	OpenAfter    []string               `json:"openAfterTheStream"`
	Tail         []g93TailStep          `json:"tail"`
	Seats        map[string]g93LaneSeat `json:"seats"`
	AfterRestart map[string]g93LaneSeat `json:"afterRestart"`
}

// g93LaneSeats projects the lane's Store for every participant that has a record in it.
func g93LaneSeats(lane *scoring.Unranked, users []string) map[string]g93LaneSeat {
	out := map[string]g93LaneSeat{}
	for _, u := range users {
		p := lane.Progress(u)
		if len(p.Solved) == 0 && len(p.Hints) == 0 && len(p.Dirty) == 0 {
			continue
		}
		s := g93LaneSeat{Solved: []g93Solve{}, Hints: p.Hints, Dirty: p.Dirty, Current: p.Current, Score: p.Score}
		for cid, at := range p.Solved {
			s.Solved = append(s.Solved, g93Solve{Challenge: cid, At: at.String()})
		}
		sort.Slice(s.Solved, func(i, j int) bool { return s.Solved[i].Challenge < s.Solved[j].Challenge })
		out[u] = s
	}
	return out
}

// g93SyntheticStory writes the synthetic story of composition id under a directory the
// test owns: its ranked lane, then g93Unranked, with the requirements of that seat (so
// catalog.LoadScored accepts it), and the composition's narrative overlay when it has one.
func g93SyntheticStory(t *testing.T, id string) string {
	t.Helper()
	real, err := catalog.LoadStory(g93FilesOf(id).composition)
	if err != nil {
		t.Fatalf("LoadStory: %v", err)
	}
	if len(real.Unranked) != 0 {
		t.Fatalf("%s has an unranked lane now: this case was written for a story without one", id)
	}
	full, err := catalog.Load(filepath.Join(g93RepoRoot, "challenges"))
	if err != nil {
		t.Fatal(err)
	}
	seat, err := full.Restrict(append(append([]string(nil), real.Challenges...), g93Unranked...))
	if err != nil {
		t.Fatalf("the synthetic seat: %v", err)
	}
	req := catalog.DeriveRequirements(seat)
	root := t.TempDir()
	path := catalogtest.WriteStoryLanesWith(t, root, id,
		catalogtest.Requirements{Answers: req.Answers, Detect: req.Detect, Exfil: req.Exfil, Rules: req.Rules},
		real.Challenges, g93Unranked)
	narrative := filepath.Join(filepath.Dir(g93FilesOf(id).composition), "narrative.yaml")
	if b, err := os.ReadFile(narrative); err == nil {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "narrative.yaml"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return path
}

// g93RankedSections compares the ranked sections of got with the 9/3 golden of id.
func g93RankedSections(t *testing.T, id string, got g93Golden) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := os.ReadFile(g93GoldenPath(id))
	if err != nil {
		t.Fatalf("the 9/3 golden of %s: %v", id, err)
	}
	want, err := g93Canonical(wantJSON)
	if err != nil {
		t.Fatal(err)
	}
	have, err := g93Canonical(gotJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"order", "steps", "participants", "state"} {
		if string(want[k]) != string(have[k]) {
			t.Errorf("V-C9-1: after the unranked lane was played, the ranked section %q of %s moved. "+
				"This is a broken invariant of the lane (ADR-0057 D4), never a golden to refresh.\n want %s\n got  %s",
				k, g93GoldenPath(id), want[k], have[k])
		}
	}
}

// g93CompareFile compares got with the golden file at path, in the 9/3 golden's
// discipline (the test never writes the file; missing or different = the actual value is
// logged as `GOLDEN-JSON <label> <json>` and the test fails).
func g93CompareFile(t *testing.T, label, path string, got any) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := os.ReadFile(path)
	if err != nil {
		t.Logf("GOLDEN-JSON %s %s", label, gotJSON)
		t.Fatalf("no golden at %s (%v). The actual value is the GOLDEN-JSON line above; a human puts it in "+
			"the file after checking it (this test never writes it)", path, err)
	}
	want, err := g93Canonical(wantJSON)
	if err != nil {
		t.Logf("GOLDEN-JSON %s %s", label, gotJSON)
		t.Fatalf("golden %s is not one JSON object: %v", path, err)
	}
	have, err := g93Canonical(gotJSON)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for k := range want {
		keys[k] = true
	}
	for k := range have {
		keys[k] = true
	}
	var differ []string
	for k := range keys {
		if string(want[k]) != string(have[k]) {
			differ = append(differ, k)
		}
	}
	if len(differ) == 0 {
		return
	}
	sort.Strings(differ)
	t.Logf("GOLDEN-JSON %s %s", label, gotJSON)
	for _, k := range differ {
		t.Logf("section %q differs:\n want %s\n got  %s", k, want[k], have[k])
	}
	t.Errorf("the golden %s differs in %v: explain in the change why, then replace the file with the GOLDEN-JSON line above", path, differ)
}

func TestCompat0903Golden_AfterPlayingUnranked(t *testing.T) {
	for _, id := range g93Compositions {
		t.Run(id, func(t *testing.T) {
			challengesDir := filepath.Join(g93RepoRoot, "challenges")
			storyFile := g93SyntheticStory(t, id)
			scored, err := catalog.LoadScored(challengesDir, storyFile, "")
			if err != nil {
				t.Fatalf("LoadScored of the synthetic story: %v", err)
			}
			shown, err := catalog.LoadHintInputs(challengesDir, storyFile, scored.Catalog)
			if err != nil {
				t.Fatalf("LoadHintInputs: %v", err)
			}
			laneCat, laneIDs, err := scored.UnrankedLane()
			if err != nil || len(laneIDs) != len(g93Unranked) {
				t.Fatalf("the lane %v: %v", laneIDs, err)
			}
			laneShown, err := catalog.LoadHintInputs(challengesDir, "", laneCat)
			if err != nil {
				t.Fatalf("LoadHintInputs of the lane: %v", err)
			}

			f := &g93Fixture{
				t:      t,
				dbPath: filepath.Join(t.TempDir(), "scoreboard.db"),
				clock:  time.Date(2026, 9, 3, 1, 0, 0, 0, time.UTC),
				scored: scored,
				shown:  shown,
			}
			var us *scoring.UnrankedStore
			var lane *scoring.Unranked
			f.lane = func() scoreboard.Option {
				var err error
				if us, err = scoring.OpenUnrankedStore(filepath.Join(filepath.Dir(f.dbPath), scoring.UnrankedDBFile)); err != nil {
					t.Fatal(err)
				}
				if lane, err = scoring.NewUnranked(laneCat, laneIDs, us); err != nil {
					t.Fatal(err)
				}
				return scoreboard.WithUnranked(lane, laneShown.Journeys, laneShown.Excerpts)
			}
			f.closeLane = func() { us.Close() }
			f.open()
			t.Cleanup(func() {
				f.st.Close()
				us.Close()
			})

			stream := g93Stream()
			var users []string
			seen := map[string]bool{}
			for _, o := range stream {
				if o.user != "" && identity.ValidSeat(o.user) && !seen[o.user] {
					seen[o.user] = true
					users = append(users, o.user)
				}
			}
			sort.Strings(users)

			got := g93Golden{Order: append([]string(nil), scored.Order...)}
			for i, o := range stream {
				got.Steps = append(got.Steps, f.run(i+1, o, users))
			}
			// closed for everyone until they finish: nothing of the stream is in the lane
			if n := us.SolvedCount(); n != 0 || len(g93LaneSeats(lane, users)) != 0 {
				t.Fatalf("the lane's Store holds %d solves / %v after the ranked stream", n, g93LaneSeats(lane, users))
			}
			ug := g93UnrankedGolden{Lane: laneIDs, OpenAfter: []string{}}
			for _, u := range users {
				if lane.IsOpen(u) {
					ug.OpenAfter = append(ug.OpenAfter, u)
				}
			}
			if !lane.IsOpen(g93Player) {
				t.Fatalf("%s's lane is not open after the stream: the stream no longer solves every ranked challenge for her", g93Player)
			}

			for i, o := range g93Tail() {
				step := g93TailStep{g93StepResult: f.run(len(stream)+i+1, o, users)}
				if o.kind == "sweep" {
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					f.srv.UnrankedSweeper().Run(ctx)
				}
				step.UnrankedSolves = us.SolvedCount()
				ug.Tail = append(ug.Tail, step)
			}

			// The ranked part, after the lane was played: exactly the 9/3 golden.
			got.Participants = f.participants(users)
			got.State = f.state()
			g93RankedSections(t, id, got)

			ug.Seats = g93LaneSeats(lane, users)
			f.run(len(stream)+len(g93Tail())+1, g93Op{kind: "restart"}, users)
			if !lane.IsOpen(g93Player) {
				t.Fatal("the lane closed across the restart")
			}
			ug.AfterRestart = g93LaneSeats(lane, users)
			g93CompareFile(t, id+".unranked", filepath.Join("testdata", "compat-0903", id+".unranked.golden.json"), ug)
		})
	}
}
