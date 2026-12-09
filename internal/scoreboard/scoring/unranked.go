package scoring

// unranked.go is the unranked lane (ADR-0057 D4, S7a): the challenges a story lists under
// `unranked:`, which a participant may play once every ranked challenge of the story is
// solved. They are recorded and never ranked.
//
// The lane has its own Grader (its own catalog, its own order, its own Store), and its Store
// is a separate SQLite file, UnrankedDBFile, in the directory of SCOREBOARD_DB (the same
// PVC). The Store is opaque outside this file: OpenUnrankedStore returns an *UnrankedStore
// whose only exported methods are Close and SolvedCount, and *Unranked hands out no store, no
// Grader and no UnrankedStore. So the one writer of the unranked Store is the code of this
// file (the lane's Grader and the lane's own entries below), and nothing that ranks (the
// state, me, journey and board readers, the ranked metric families) can hold a handle to it.
// internal/scoreboard/unranked_door_test.go fixes that by reading the sources (V-C9-5).
//
// The lane is open for a participant when the ranked Grader says Finished: CurrentMission
// over the ranked order and catalog is "" (the one definition). From then on the ranked state
// cannot move (a taint lands on the current mission only, and there is none), and the ingest
// adapter hands that participant's Falco events to this lane only. While the lane is closed
// every entry below refuses with ErrUnrankedClosed and writes nothing; the adapters (ingest,
// api) do not call one then, and answer exactly as for a challenge outside the ranked scope.
//
// The two Stores are two files written by one process (I1: replicas 1), each by its own
// single writer (store.Store serialises its own writes); nothing writes both in one step.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/identity"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

// UnrankedDBFile is the name of the unranked lane's SQLite file. cmd/scoreboard opens it
// in the directory of SCOREBOARD_DB (beside scoreboard.db and board.db), and only when the
// story has an unranked lane: a story without one creates no such file.
const UnrankedDBFile = "unranked.db"

// ErrUnrankedClosed is what every entry of the lane returns, having written nothing, for a
// participant whose lane is not open (some ranked challenge is unsolved, the user is not a
// seat, or the lane was never attached to the ranked Grader).
var ErrUnrankedClosed = errors.New("scoring: the unranked lane is not open for this user")

// UnrankedStore is the unranked lane's Store. It is opaque: the store inside is read and
// written by this file only. The boot-log count of unparsed `solved.at` values (ADR-0058
// D3) is for the ranked Store only: nothing here orders by time or ranks, and the door
// test pins this type's methods to Close and SolvedCount.
type UnrankedStore struct{ st *store.Store }

// OpenUnrankedStore opens (or creates) the unranked lane's Store at path, whose base name
// must be UnrankedDBFile.
func OpenUnrankedStore(path string) (*UnrankedStore, error) {
	if base := filepath.Base(path); base != UnrankedDBFile {
		return nil, fmt.Errorf("unranked store: the file is named %q, not %s", base, UnrankedDBFile)
	}
	st, err := store.Open(path)
	if err != nil {
		return nil, fmt.Errorf("unranked store: %w", err)
	}
	return &UnrankedStore{st: st}, nil
}

// Close closes the Store.
func (u *UnrankedStore) Close() error { return u.st.Close() }

// SolvedCount is the number of solves the Store holds (for the boot log).
func (u *UnrankedStore) SolvedCount() int { return u.st.SolvedCount() }

// Unranked is the unranked lane: its catalog and order, its Store, and (after Attach) the
// ranked Grader it asks whether the lane is open and its own Grader.
type Unranked struct {
	cat   catalog.Catalog
	order []string
	st    *store.Store
	// ranked and grader are set once, by Attach, before the handler serves. nil = not
	// attached: the lane is closed for everyone.
	ranked *Grader
	grader *Grader
}

// NewUnranked builds the lane from its catalog (catalog.Scored.UnrankedLane: the seat's
// challenges after the ranked ones, flags applied), its order (the story's unranked list)
// and its Store. order must list every challenge of cat once and nothing else, and must not
// be empty (a story without an unranked challenge has no lane, and no Store file).
func NewUnranked(cat catalog.Catalog, order []string, us *UnrankedStore) (*Unranked, error) {
	if us == nil || us.st == nil {
		return nil, errors.New("unranked lane: no store")
	}
	if len(order) == 0 {
		return nil, errors.New("unranked lane: no challenge (a story without one has no lane)")
	}
	if len(order) != len(cat) {
		return nil, fmt.Errorf("unranked lane: the order lists %d challenges, the catalog holds %d", len(order), len(cat))
	}
	own := make(catalog.Catalog, len(order))
	for _, id := range order {
		ch, ok := cat[id]
		if !ok {
			return nil, fmt.Errorf("unranked lane: %q is not in the lane's catalog", id)
		}
		if _, twice := own[id]; twice {
			return nil, fmt.Errorf("unranked lane: %q is listed twice", id)
		}
		own[id] = ch
	}
	return &Unranked{cat: own, order: slices.Clone(order), st: us.st}, nil
}

// Attach binds the lane to the ranked Grader, once, at wiring time (before any request):
// IsOpen asks it (Finished), and the lane's Grader takes its clock and its award per solve.
// The lane's hint penalty is 0 (the lane is not ranked, ADR-0057 D4). It refuses a ranked
// Grader with no challenge and a lane that shares a challenge with it; until Attach succeeds
// the lane is closed for everyone.
func (u *Unranked) Attach(ranked *Grader) error {
	switch {
	case u.grader != nil:
		return errors.New("unranked lane: already attached")
	case ranked == nil || len(ranked.cat) == 0:
		return errors.New("unranked lane: the ranked lane has no challenge")
	}
	for id := range u.cat {
		if _, both := ranked.cat[id]; both {
			return fmt.Errorf("unranked lane: %q is a ranked challenge too (ADR-0057 D4)", id)
		}
	}
	g := New(u.cat, u.st, ranked.now).WithOrder(u.order).
		WithPoints(PointsPolicy{PerSolve: ranked.Points().PerSolve, HintPenalties: []int{0}})
	g.sweepAdmits = u.IsOpen
	g.noDeadline = true // the lane is not ranked: no deadline cuts it (ADR-0058 addendum 2 (3))
	u.ranked, u.grader = ranked, g
	return nil
}

// WithAnswers hands the lane's Grader the answers-table Judge (the seat's: edition.Load
// builds it over the ranked and the unranked challenges) and the operator logger. The
// attempt budget is kept in the lane's Store. It needs Attach first.
func (u *Unranked) WithAnswers(judge AnswerJudge, logger *slog.Logger) error {
	if u.grader == nil {
		return errors.New("unranked lane: not attached")
	}
	u.grader.WithAnswers(u.st, judge, logger)
	return nil
}

// IsOpen reports whether the lane is open for user: the lane is attached, user is a seat,
// and the ranked Grader says Finished (every ranked challenge is solved). A nil lane is
// closed.
func (u *Unranked) IsOpen(user string) bool {
	return u != nil && u.grader != nil && identity.ValidSeat(user) && u.ranked.Finished(user)
}

// Challenge returns the lane's challenge cid (flags applied). It says nothing about whether
// the lane is open.
func (u *Unranked) Challenge(cid string) (catalog.Challenge, bool) {
	if u == nil {
		return catalog.Challenge{}, false
	}
	ch, ok := u.cat[cid]
	return ch, ok
}

// IDs is the lane's order (a copy).
func (u *Unranked) IDs() []string {
	if u == nil {
		return nil
	}
	return slices.Clone(u.order)
}

// AffectsScoring is the lane's Grader's (the ingest limiter's question for an event the
// lane takes).
func (u *Unranked) AffectsScoring(rule string) bool {
	return u != nil && u.grader != nil && u.grader.AffectsScoring(rule)
}

// HintPenaltyFor is the lane's cost of hint idx: always 0 (ADR-0057 D4).
func (u *Unranked) HintPenaltyFor(idx int) int {
	if u == nil || u.grader == nil {
		return 0
	}
	return u.grader.HintPenaltyFor(idx)
}

// --- the entries: each refuses a closed lane before it reads or writes --------------

// RecordRuleFire puts the event in the lane's feed (in memory, like the ranked store's).
func (u *Unranked) RecordRuleFire(user, rule string, atUnix float64) (int, error) {
	if !u.IsOpen(user) {
		return 0, ErrUnrankedClosed
	}
	return u.st.RecordRuleFire(user, rule, atUnix)
}

// OnRuleFire is Grader.OnRuleFire on the lane: a taint lands on the lane's current
// challenge only, and a trigger solve on the lane's challenges only.
func (u *Unranked) OnRuleFire(user, rule string) (RuleFireOutcome, error) {
	if !u.IsOpen(user) {
		return RuleFireOutcome{}, ErrUnrankedClosed
	}
	return u.grader.OnRuleFire(user, rule)
}

// TaintOnOverflow is Grader.TaintOnOverflow on the lane.
func (u *Unranked) TaintOnOverflow(user, rule string) (string, error) {
	if !u.IsOpen(user) {
		return "", ErrUnrankedClosed
	}
	return u.grader.TaintOnOverflow(user, rule)
}

// SubmitEvade is Grader.SubmitEvade on the lane.
func (u *Unranked) SubmitEvade(user, cid, flag string) (EvadeOutcome, error) {
	if !u.IsOpen(user) {
		return EvadeOutcome{}, ErrUnrankedClosed
	}
	return u.grader.SubmitEvade(user, cid, flag)
}

// ReceiveExfil is Grader.RecordExfil on the lane. (Its own name: singledoor_test.go reads
// a call named RecordExfil outside this package as a store write unless it is the
// Grader's.)
func (u *Unranked) ReceiveExfil(user, cid, flag string) (ExfilStatus, error) {
	if !u.IsOpen(user) {
		return ExfilUnknownChallenge, ErrUnrankedClosed
	}
	return u.grader.RecordExfil(user, cid, flag)
}

// SubmitAnswer is Grader.SubmitAnswer on the lane (the attempts are the lane's Store's).
func (u *Unranked) SubmitAnswer(ctx context.Context, user, cid, qid, rawInput string) (AnswerResult, error) {
	if !u.IsOpen(user) {
		return AnswerResult{}, ErrUnrankedClosed
	}
	return u.grader.SubmitAnswer(ctx, user, cid, qid, rawInput)
}

// RevealHint records that user opened hint idx (1-based) of the lane's challenge cid. It
// costs nothing (HintPenaltyFor is 0); the record is what keeps the hint open and the reveal
// order. The caller has checked idx against the challenge's hints and the order of reveal,
// as the ranked route does.
func (u *Unranked) RevealHint(user, cid string, idx int) (newly bool, err error) {
	if !u.IsOpen(user) {
		return false, ErrUnrankedClosed
	}
	if _, ok := u.cat[cid]; !ok {
		return false, ErrUnknownChallenge
	}
	if idx < 1 {
		return false, errors.New("scoring: hint index must be 1 or more")
	}
	at := u.grader.now().UTC().Format(time.RFC3339Nano)
	return u.st.RecordHintView(user, cid, idx, at)
}

// HintViews is user's opened hints on the lane (challenge -> 1-based indices). It is empty
// for a closed lane.
func (u *Unranked) HintViews(user string) map[string][]int {
	if !u.IsOpen(user) {
		return map[string][]int{}
	}
	return u.st.HintViews(user)
}

// SetStepCheck ticks (checked) or clears step idx (0-based) of the lane's challenge cid for
// user, in the lane's Store (ADR-0057 S7c). A tick decides nothing (the steps are a
// checklist); the record keeps it across reloads. The caller has checked idx against the
// challenge's steps, as the ranked route does.
func (u *Unranked) SetStepCheck(user, cid string, idx int, checked bool) error {
	if !u.IsOpen(user) {
		return ErrUnrankedClosed
	}
	if _, ok := u.cat[cid]; !ok {
		return ErrUnknownChallenge
	}
	if idx < 0 {
		return errors.New("scoring: step index must be 0 or more")
	}
	at := u.grader.now().UTC().Format(time.RFC3339Nano)
	return u.st.SetStepCheck(user, cid, idx, checked, at)
}

// --- the reads of an open lane's detail (ADR-0057 S7c) ---------------------------------
//
// What the api projects into Journey.detail for a challenge of the lane, read from the
// lane's Store only. Each answers as for an empty Store while the lane is closed for user
// (the api asks only once it is open). Their names and signatures are the ranked Store's,
// so the api's one detail projection reads either lane through the same calls.

// StepChecks is user's ticked steps on the lane (challenge -> 0-based indices).
func (u *Unranked) StepChecks(user string) map[string][]int {
	if !u.IsOpen(user) {
		return map[string][]int{}
	}
	return u.st.StepChecks(user)
}

// HasExfilAny reports whether the lane's Store holds an exfil receipt of user for cid.
func (u *Unranked) HasExfilAny(user, cid string) bool {
	return u.IsOpen(user) && u.st.HasExfilAny(user, cid)
}

// HasExpectedRuleFire reports whether the lane's Store holds the positive proof of user for
// cid (ADR-0008).
func (u *Unranked) HasExpectedRuleFire(user, cid string) bool {
	return u.IsOpen(user) && u.st.HasExpectedRuleFire(user, cid)
}

// RecentFiresMatching is rules intersected with user's fires in the lane's feed within the
// window (the live cue of a trigger challenge).
func (u *Unranked) RecentFiresMatching(user string, rules []string, now float64, windowSeconds int) []string {
	if !u.IsOpen(user) {
		return nil
	}
	return u.st.RecentFiresMatching(user, rules, now, windowSeconds)
}

// DirtyRules is the lane's taint of user on cid (the forbidden rules fired since the last
// reset).
func (u *Unranked) DirtyRules(user, cid string) []string {
	if !u.IsOpen(user) {
		return nil
	}
	return u.st.DirtyRules(user, cid)
}

// AnswerAttempts is user's attempt budget on the lane's investigate challenge cid (the lane's
// Grader keeps it in the lane's Store).
func (u *Unranked) AnswerAttempts(user, cid string) (map[string]store.AnswerState, error) {
	if !u.IsOpen(user) {
		return map[string]store.AnswerState{}, nil
	}
	return u.st.AnswerAttempts(user, cid)
}

// ResetDirty is the lane's reset-dirty (store.ResetDirty: the taint and the exfil receipt
// of the pair, in one transaction) for the lane's evade challenge cid.
func (u *Unranked) ResetDirty(user, cid string) error {
	if !u.IsOpen(user) {
		return ErrUnrankedClosed
	}
	ch, ok := u.cat[cid]
	if !ok {
		return ErrUnknownChallenge
	}
	if ch.Type != catalog.TypeEvade {
		return errors.New("scoring: not an evade challenge")
	}
	return u.st.ResetDirty(user, cid)
}

// Reset is the admin reset of the lane's Store (store.Reset: every result table, in one
// transaction). It is not gated by the lane: the admin wipes every participant's.
func (u *Unranked) Reset() (clearedSolves int, err error) {
	return u.st.Reset()
}

// Sweeper is the lane's auto-solve sweeper (the lane's Grader's Sweep, which skips a
// receipt of a participant whose lane is closed). nil when the lane is not attached.
func (u *Unranked) Sweeper(cadence time.Duration, logger *slog.Logger, onSolved func(SweepResult)) *Sweeper {
	if u == nil || u.grader == nil {
		return nil
	}
	return NewSweeper(u.grader, cadence, logger, onSolved)
}

// UnrankedProgress is what the lane's Store holds for one participant, on the lane's
// challenges. S7b projects it into the API; nothing that ranks reads it.
type UnrankedProgress struct {
	// Solved is challenge -> the time of the solve (order by instant: ADR-0058 D3).
	Solved map[string]store.SolveTime
	// Hints is challenge -> the opened hint indices (1-based, sorted).
	Hints map[string][]int
	// Dirty is challenge -> the forbidden rules fired since the last reset (sorted).
	Dirty map[string][]string
	// Current is the first unsolved challenge of the lane's order ("" when all are solved).
	Current string
	// Score is the lane's award per solve times the solves; hints cost 0.
	Score int
	// Events is the participant's event count on the lane (in memory, like the ranked one).
	Events int
}

// Progress is user's UnrankedProgress (empty maps for a lane never attached).
func (u *Unranked) Progress(user string) UnrankedProgress {
	p := UnrankedProgress{Solved: map[string]store.SolveTime{}, Hints: map[string][]int{}, Dirty: map[string][]string{}}
	if u == nil || u.grader == nil {
		return p
	}
	tally := u.grader.Tally() // the lane's: no deadline
	snap := tally.Records()
	for k, at := range snap.Solved {
		if _, ok := u.cat[k.Challenge]; ok && k.User == user {
			p.Solved[k.Challenge] = at
		}
	}
	for cid, idxs := range u.st.HintViews(user) {
		if _, ok := u.cat[cid]; ok {
			is := slices.Clone(idxs)
			sort.Ints(is)
			p.Hints[cid] = is
		}
	}
	for _, cid := range u.order {
		if rules := u.st.DirtyRules(user, cid); len(rules) > 0 {
			p.Dirty[cid] = rules
		}
	}
	p.Current = CurrentMission(u.order, u.cat, func(id string) bool { return u.st.IsSolved(user, id) })
	p.Score = tally.Standing(user).Score
	p.Events = snap.EventsPerUser[user]
	return p
}
