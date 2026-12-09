package store_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/store"
)

// ADR-0058 addendum 1 D7′: a hint time answers two questions only, both
// fail-closed toward the penalty (an unparsed or equal time never frees a hint).

func TestHintTime_HasNoGeneralOrder(t *testing.T) {
	typ := reflect.TypeOf(store.HintTime{})
	if typ.Comparable() {
		t.Fatal("store.HintTime is comparable: == would compare the text")
	}
	for _, m := range []string{"Compare", "Before", "After"} {
		if _, ok := typ.MethodByName(m); ok {
			t.Errorf("store.HintTime has %s: a general order is how SolveTime.Compare's unparsed-is-later would leak into hints", m)
		}
	}
}

func TestHintTime_CountsBefore(t *testing.T) {
	f := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, at string
		want     bool
	}{
		{"unparsed text counts (billed)", "garbage", true},
		{"empty text counts (billed)", "", true},
		{"no zone counts (billed)", "2026-12-10T11:00:00", true},
		{"before the deadline", "2026-12-10T09:59:59.999999999Z", true},
		{"equal to the deadline", "2026-12-10T10:00:00Z", true},
		{"equal in another offset", "2026-12-10T19:00:00+09:00", true},
		{"1ns after the deadline", "2026-12-10T10:00:00.000000001Z", false},
		{"after the deadline in another offset", "2026-12-10T19:00:01+09:00", false},
	} {
		if got := store.ParseHintTime(c.at).CountsBefore(f); got != c.want {
			t.Errorf("%s: ParseHintTime(%q).CountsBefore(F) = %v, want %v", c.name, c.at, got, c.want)
		}
	}
	if !(store.HintTime{}).CountsBefore(f) {
		t.Error("the zero HintTime must count before the deadline (billed)")
	}
}

func TestHintTime_StrictlyAfter(t *testing.T) {
	for _, c := range []struct {
		name, hint, solve string
		want              bool
	}{
		{"hint unparsed", "garbage", "2026-12-10T10:00:00Z", false},
		{"solve unparsed", "2026-12-10T10:00:01Z", "garbage", false},
		{"both unparsed", "garbage", "also-garbage", false},
		{"hint empty", "", "2026-12-10T10:00:00Z", false},
		{"equal", "2026-12-10T10:00:00Z", "2026-12-10T10:00:00Z", false},
		{"equal, other text", "2026-12-10T19:00:00.000+09:00", "2026-12-10T10:00:00Z", false},
		{"reversed (clock went back)", "2026-12-10T09:59:59Z", "2026-12-10T10:00:00Z", false},
		{"reversed by 1ns", "2026-12-10T10:00:00Z", "2026-12-10T10:00:00.000000001Z", false},
		{"after by 1ns", "2026-12-10T10:00:00.000000001Z", "2026-12-10T10:00:00Z", true},
		{"after; text order says before (fraction vs none)", "2026-12-10T10:00:05.2Z", "2026-12-10T10:00:05Z", true},
		{"after; text order says before (longer fraction)", "2026-12-10T10:00:05.25Z", "2026-12-10T10:00:05.2Z", true},
		{"after in another offset", "2026-12-10T19:00:01+09:00", "2026-12-10T10:00:00Z", true},
	} {
		h, s := store.ParseHintTime(c.hint), store.ParseSolveTime(c.solve)
		if got := h.StrictlyAfter(s); got != c.want {
			t.Errorf("%s: hint %q StrictlyAfter solve %q = %v, want %v", c.name, c.hint, c.solve, got, c.want)
		}
		if h.String() != c.hint {
			t.Errorf("%s: String() = %q, want the stored text %q", c.name, h.String(), c.hint)
		}
	}
	if (store.HintTime{}).StrictlyAfter(store.ParseSolveTime("2026-12-10T10:00:00Z")) {
		t.Error("the zero HintTime must not be after any solve")
	}
}
