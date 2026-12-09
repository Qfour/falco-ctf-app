package store_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/store"
)

// ADR-0058 D3 / V3: solve times are ordered by instant, never by the stored text.

func TestSolveTime_Compare(t *testing.T) {
	if reflect.TypeOf(store.SolveTime{}).Comparable() {
		t.Fatal("store.SolveTime is comparable: == / < would compile and compare the text")
	}
	// RFC3339Nano drops trailing fraction zeros: in each pair the text order is reversed.
	for _, c := range [][2]string{
		{"2026-09-03T10:00:05Z", "2026-09-03T10:00:05.2Z"},
		{"2026-09-03T10:00:05.5Z", "2026-09-03T10:00:05.55Z"},
	} {
		a, b := store.ParseSolveTime(c[0]), store.ParseSolveTime(c[1])
		if !a.Valid() || !b.Valid() || !a.Before(b) || !b.After(a) || a.Compare(b) != -1 || a.String() != c[0] {
			t.Errorf("%q must be before %q and keep its text (Compare=%d)", c[0], c[1], a.Compare(b))
		}
	}
	if store.ParseSolveTime("2026-09-03T19:00:05+09:00").Compare(store.ParseSolveTime("2026-09-03T10:00:05Z")) != 0 {
		t.Error("the same instant in another offset must compare equal")
	}
	// Unparsed (and the zero value): kept as text, after every parsed time, equal to each other.
	late := store.ParseSolveTime("9999-12-31T23:59:59.999999999Z")
	for _, s := range []string{"", "garbage", "9999", "0000-bad", "2026-09-03 10:00:05Z", "2026-09-03T10:00:05", "2026-09-03T25:00:05Z"} {
		b := store.ParseSolveTime(s)
		if b.Valid() || b.String() != s || !late.Before(b) || b.Compare(late) != 1 || b.Compare(store.SolveTime{}) != 0 {
			t.Errorf("unparsed %q: valid=%v text=%q, must sort after every parsed time", s, b.Valid(), b.String())
		}
	}
}

// TestSolveTime_JSON: the JSON of a SolveTime is its stored text, as a string (not
// "{}", which an encoding of the unexported fields would give, and not the instant
// re-formatted), parsed or not.
func TestSolveTime_JSON(t *testing.T) {
	for _, s := range []string{"2026-09-03T10:00:05.2Z", "2026-09-03T19:00:05+09:00", "0000-bad", ""} {
		b, err := json.Marshal(struct {
			At store.SolveTime `json:"at"`
		}{store.ParseSolveTime(s)})
		if want, _ := json.Marshal(map[string]string{"at": s}); err != nil || string(b) != string(want) {
			t.Errorf("JSON of %q = %s (err %v), want %s", s, b, err, want)
		}
	}
}

// sortedTexts returns the texts of n strictly increasing instants (the reference
// order). Each step lands on a random unit (1s, 100ms, 1ms, 1ns), so RFC3339Nano
// shortens many fractions; a quarter are written at +09:00.
func sortedTexts(rng *rand.Rand, n int) []string {
	unit := []time.Duration{time.Second, 100 * time.Millisecond, time.Millisecond, 1}
	tm, out := time.Date(2026, 9, 3, 10, 0, 0, 0, time.UTC), make([]string, n)
	for i := range out {
		u := unit[rng.IntN(len(unit))]
		tm = tm.Truncate(u).Add(u * time.Duration(1+rng.IntN(3)))
		if out[i] = tm.Format(time.RFC3339Nano); rng.IntN(4) == 0 {
			out[i] = tm.In(time.FixedZone("p9", 9*3600)).Format(time.RFC3339Nano)
		}
	}
	return out
}

func bySolveTime(sts []store.SolveTime) []string {
	sort.SliceStable(sts, func(i, j int) bool { return sts[i].Before(sts[j]) })
	out := make([]string, len(sts))
	for i, st := range sts {
		out[i] = st.String()
	}
	return out
}

// TestSolveTime_OrderMatchesTimeTime (V3, property): sorting shuffled texts by
// SolveTime gives the time.Time order. Plain text sorting of the UTC texts must be
// wrong for some draw, so the generator reaches the in-second case.
func TestSolveTime_OrderMatchesTimeTime(t *testing.T) {
	textWrong := false
	for seed := uint64(1); seed <= 50; seed++ {
		rng := rand.New(rand.NewPCG(seed, 0x58))
		want := sortedTexts(rng, 120)
		var sts []store.SolveTime
		var utc []string
		for _, s := range want {
			sts = append(sts, store.ParseSolveTime(s))
			if strings.HasSuffix(s, "Z") {
				utc = append(utc, s)
			}
		}
		rng.Shuffle(len(sts), func(i, j int) { sts[i], sts[j] = sts[j], sts[i] })
		if got := bySolveTime(sts); !slices.Equal(got, want) {
			t.Fatalf("seed %d: SolveTime order differs from time.Time order\n got %v\nwant %v", seed, got, want)
		}
		textWrong = textWrong || !slices.IsSorted(utc)
	}
	if !textWrong {
		t.Fatal("UTC texts were in text order on every draw: the generator misses the in-second case")
	}
}

// TestSolveTime_OrderSurvivesRestart (V3): the same order and texts after the Store
// writes the rows, closes, and loads them back; an unparsed row is counted and last.
func TestSolveTime_OrderSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.db")
	want := append(sortedTexts(rand.New(rand.NewPCG(7, 0x58)), 200), "not-a-time")
	s1, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, at := range want {
		if _, err := s1.MarkSolved(fmt.Sprintf("user%d", i), "01-c", at); err != nil {
			t.Fatal(err)
		}
	}
	collect := func(s *store.Store) []string {
		var out []store.SolveTime
		for _, st := range s.Snapshot().Solved {
			out = append(out, st)
		}
		return bySolveTime(out)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if got := collect(s2); !slices.Equal(got, want) || s2.UnparsedSolveTimes() != 1 {
		t.Fatalf("after restart (unparsed=%d, want 1):\n got %v\nwant %v", s2.UnparsedSolveTimes(), got, want)
	}
}
