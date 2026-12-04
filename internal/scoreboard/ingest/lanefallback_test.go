package ingest

// Fix B-L2 (ADR-0057 amendment 7 (6)): an event whose unranked lane closed after laneFor
// picked it (an admin reset in between: the lane's entries refuse with ErrUnrankedClosed and
// write nothing) is recorded and graded on the ranked lane, once, instead of a 500. fireOn
// on a fake lane that refuses at the record or at the Grader; the ranked lane is the
// handler's (a real Store, receive_grader_err_test.go's fake Grader). Any other error stays
// on the lane it came from.

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// closingLane is a lane whose record or Grader answers the given errors, counting its calls.
type closingLane struct {
	recordErr, gradeErr error
	records, grades     int
}

func (c *closingLane) AffectsScoring(string) bool { return true }

func (c *closingLane) RecordRuleFire(_, _ string, _ float64) (int, error) {
	c.records++
	return 0, c.recordErr
}

func (c *closingLane) OnRuleFire(_, _ string) (scoring.RuleFireOutcome, error) {
	c.grades++
	return scoring.RuleFireOutcome{}, c.gradeErr
}

func (c *closingLane) TaintOnOverflow(_, _ string) (string, error) { return "", nil }

func (c *closingLane) countSolve(string) {}

const (
	lfUser = "alice"
	lfRule = "Some rule"
)

// lfHandler is a Handler over a real Store (in a temp dir) whose ranked Grader is the fake.
func lfHandler(t *testing.T) (*Handler, *store.Store, *fakeRuleFireGrader) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	g := &fakeRuleFireGrader{}
	fixed := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	h := New(nil, s, slog.New(slog.NewJSONHandler(io.Discard, nil)), func() time.Time { return fixed }, "", SecretModeOff)
	h.grader = g
	return h, s, g
}

func lfTS() float64 { return float64(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC).UnixNano()) / 1e9 }

// rankedFires reports the fires the ranked Store holds for lfUser (a minute's window).
func rankedFiresOf(s *store.Store) int { return len(s.RecentRuleFires(lfUser, lfTS(), 60)) }

func TestFireOn_AClosedLaneSendsTheEventToTheRankedLane(t *testing.T) {
	for _, c := range []struct {
		name               string
		lane               *closingLane
		wantLaneGrades     int
		wantRankedGraded   int
		wantRankedRecorded int
	}{
		{"closed at the record", &closingLane{recordErr: scoring.ErrUnrankedClosed}, 0, 1, 1},
		{"closed at the Grader", &closingLane{gradeErr: scoring.ErrUnrankedClosed}, 1, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, s, g := lfHandler(t)
			got := h.fireOn(c.lane, lfUser, lfRule, lfTS())
			if got.recordErr != nil || got.gradeErr != nil {
				t.Fatalf("fireOn errors (%v, %v), want none: the event goes to the ranked lane", got.recordErr, got.gradeErr)
			}
			if _, ranked := got.lane.(rankedFires); !ranked {
				t.Fatalf("the event went to %T, want the ranked lane", got.lane)
			}
			if c.lane.records != 1 || c.lane.grades != c.wantLaneGrades {
				t.Fatalf("the closed lane: %d record(s), %d grade(s); want 1 and %d (asked once, never again)", c.lane.records, c.lane.grades, c.wantLaneGrades)
			}
			if g.onRuleFireCall != c.wantRankedGraded {
				t.Fatalf("the ranked Grader was called %d time(s), want %d", g.onRuleFireCall, c.wantRankedGraded)
			}
			if n := rankedFiresOf(s); n != c.wantRankedRecorded {
				t.Fatalf("the ranked Store holds %d fire(s), want %d (the event is not lost)", n, c.wantRankedRecorded)
			}
		})
	}
}

func TestFireOn_OtherErrorsStayOnTheirLane(t *testing.T) {
	recordFail := errors.New("lane store: disk I/O error")
	gradeFail := errors.New("lane grader: something else")
	for _, c := range []struct {
		name       string
		lane       *closingLane
		wantRecord error
		wantGrade  error
	}{
		{"another record error", &closingLane{recordErr: recordFail}, recordFail, nil},
		{"another Grader error", &closingLane{gradeErr: gradeFail}, nil, gradeFail},
		{"ErrInvalidUser from the Grader", &closingLane{gradeErr: scoring.ErrInvalidUser}, nil, scoring.ErrInvalidUser},
		{"no error", &closingLane{}, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, s, g := lfHandler(t)
			got := h.fireOn(c.lane, lfUser, lfRule, lfTS())
			if !errors.Is(got.recordErr, c.wantRecord) || (c.wantRecord == nil) != (got.recordErr == nil) ||
				!errors.Is(got.gradeErr, c.wantGrade) || (c.wantGrade == nil) != (got.gradeErr == nil) {
				t.Fatalf("fireOn errors (%v, %v), want (%v, %v)", got.recordErr, got.gradeErr, c.wantRecord, c.wantGrade)
			}
			if got.lane != fireLane(c.lane) {
				t.Fatalf("the event went to %T, want the lane it came from", got.lane)
			}
			if g.onRuleFireCall != 0 || rankedFiresOf(s) != 0 {
				t.Fatalf("the ranked lane was used (%d grade(s), %d fire(s)) for an error that is not the lane's closing", g.onRuleFireCall, rankedFiresOf(s))
			}
		})
	}
}
