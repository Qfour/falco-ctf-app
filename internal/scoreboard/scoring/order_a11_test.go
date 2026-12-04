package scoring_test

// ADR-0057 A11 (rewritten form): the scoring of trigger and investigate challenges does not
// depend on the order the participant opens them in. The same set of operations (a Falco
// fire for the trigger challenge, the answers of the two investigate challenges) is run in
// the lane's order and in other orders, each on its own real store; the solve set and the
// score are the same. Evade challenges are out of scope until ADR-0032's attempt is
// implemented (their taint goes to the current challenge, ADR-0003; ADR-0057 C7), so the
// catalog here has none.

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

// a11Op is one operation of seat-a: a Falco fire of rule when rule is set, otherwise the
// answer in to question qid of challenge cid.
type a11Op struct{ rule, cid, qid, in string }

func TestA11_TriggerAndInvestigateScoringDoesNotDependOnTheOrder(t *testing.T) {
	const user = "seat-a"
	order := []string{"01-trigger", oneCID, twoCID} // the lane's order (invCatalog)
	fire := a11Op{rule: "Some Rule"}
	one := a11Op{cid: oneCID, qid: "who", in: tableSecret + "-a"}
	twoWho := a11Op{cid: twoCID, qid: "who", in: tableSecret + "-a2"}
	twoHost := a11Op{cid: twoCID, qid: "host", in: "host-a"}

	run := func(t *testing.T, seq []a11Op) ([]string, int) {
		t.Helper()
		st, _ := openAnswerStore(t)
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		g := scoring.New(invCatalog(), st, fixedClock(time.Unix(1000, 0).UTC())).
			WithOrder(order).
			WithAnswers(st, realJudge(t, answerRows()), logger)
		for _, o := range seq {
			if o.rule != "" {
				if _, err := g.OnRuleFire(user, o.rule); err != nil {
					t.Fatalf("OnRuleFire(%q): %v", o.rule, err)
				}
				continue
			}
			if _, err := g.SubmitAnswer(context.Background(), user, o.cid, o.qid, o.in); err != nil {
				t.Fatalf("SubmitAnswer(%s, %s): %v", o.cid, o.qid, err)
			}
		}
		var solved []string
		for _, cid := range order {
			if st.IsSolved(user, cid) {
				solved = append(solved, cid)
			}
		}
		return solved, g.UserScore(user, len(solved))
	}

	wantSolved, wantScore := run(t, []a11Op{fire, one, twoWho, twoHost})
	// The reference solves all three: an empty solve set would make every order "the same".
	if !slices.Equal(wantSolved, order) || wantScore <= 0 {
		t.Fatalf("in the lane's order: solved %v, score %d; want every challenge solved and a score", wantSolved, wantScore)
	}
	for _, tc := range []struct {
		name string
		seq  []a11Op
	}{
		{"reversed", []a11Op{twoHost, twoWho, one, fire}},
		{"investigate first, the trigger between the questions", []a11Op{twoWho, one, fire, twoHost}},
		{"the last challenge of the order first", []a11Op{twoWho, twoHost, fire, one}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			solved, score := run(t, tc.seq)
			if !slices.Equal(solved, wantSolved) || score != wantScore {
				t.Fatalf("solved %v, score %d; in the lane's order %v, %d (ADR-0057 A11)", solved, score, wantSolved, wantScore)
			}
		})
	}
}
