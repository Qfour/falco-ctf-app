package catalog_test

// ADR-0057 D4 (S7a): Scored.UnrankedLane, the unranked lane's input (the lane's Grader is
// internal/scoreboard/scoring's).

import (
	"slices"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

func TestUnrankedLane_IsTheSeatAfterTheRankedLane(t *testing.T) {
	chal, story := seatTree(t)
	full := writeSeatFlags(t, "  02-b: "+seatEvadeFlag+"\n", "  03-c: "+seatEvadeOther+"\n")
	scored, err := catalog.LoadScored(chal, story, full)
	if err != nil {
		t.Fatal(err)
	}
	cat, ids, err := scored.UnrankedLane()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids, []string{"02-b", "14-ir-demo"}) || len(cat) != 2 {
		t.Fatalf("lane %v (%d challenges), want 02-b and 14-ir-demo", ids, len(cat))
	}
	if cat["02-b"].ExpectedFlag != seatEvadeFlag {
		t.Fatal("the lane's evade challenge does not carry the event's flag")
	}
	for _, id := range scored.Order {
		if _, ranked := cat[id]; ranked {
			t.Fatalf("the ranked challenge %s is in the lane", id)
		}
	}
}

func TestUnrankedLane_EmptyWithoutOne(t *testing.T) {
	chal, _ := seatTree(t)
	plain := catalog.WriteStoryFor(t, t.TempDir(), chal, "plain", "01-a", "03-c")
	for name, sf := range map[string]string{"a story without a lane": plain, "no story": ""} {
		scored, err := catalog.LoadScored(chal, sf, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cat, ids, err := scored.UnrankedLane()
		if err != nil || ids == nil || len(ids) != 0 || cat == nil || len(cat) != 0 {
			t.Fatalf("%s: lane %v %v %v, want empty (not nil) and no error", name, ids, cat, err)
		}
	}
	// a Scored that LoadScored did not make has no seat, so no lane
	cat, ids, err := catalog.Scored{Catalog: catalog.Catalog{"01-a": {ID: "01-a"}}, Order: []string{"01-a"}}.UnrankedLane()
	if err != nil || len(ids) != 0 || len(cat) != 0 {
		t.Fatalf("a hand-made Scored: %v %v %v", ids, cat, err)
	}
}

func TestUnrankedLane_RefusesASeatNotMadeByLoadScored(t *testing.T) {
	seat := catalog.Catalog{"01-a": {ID: "01-a"}, "02-b": {ID: "02-b"}}
	type input struct {
		name  string
		order []string
		seats []string
	}
	for _, c := range []input{
		{"the seat does not begin with the order", []string{"01-a"}, []string{"02-b", "01-a"}},
		{"the seat is shorter than the order", []string{"01-a", "02-b"}, []string{"01-a"}},
		{"a ranked id again in the lane", []string{"01-a"}, []string{"01-a", "01-a"}},
		{"an id twice in the lane", []string{"01-a"}, []string{"01-a", "02-b", "02-b"}},
		{"an id the seat's catalog does not hold", []string{"01-a"}, []string{"01-a", "99-z"}},
	} {
		s := catalog.Scored{Catalog: seat, Order: c.order, Seat: c.seats, SeatCatalog: seat}
		if _, _, err := s.UnrankedLane(); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}
