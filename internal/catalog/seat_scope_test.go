package catalog_test

// ADR-0057 V-C9-3 (S5c), the catalog's side: a synthetic story whose unranked lane holds an
// evade challenge and an investigate challenge. What the seat holds is the ranked lane and
// then the unranked one, so (i) the flags file must carry the unranked evade challenge's flag
// (the scoring side's completeness check; the planting side's is
// scripts/check-flags-file-validation.sh), (iii) requirements.answers names the unranked
// investigate challenge, and the scored catalog, the order and the ranking stay the ranked
// lane's (the unranked lane's Grader is S7a's). SeatView is the seat; with no unranked
// challenge it is the ranked lane.

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

const (
	seatEvadeFlag   = "FALCO{dev-seat-scope-event-b}"
	seatEvadeOther  = "FALCO{dev-seat-scope-event-c}"
	seatEvadeRule   = "type: evade\nexpectedFlag: FALCO{dev-b}\nforbiddenRules: [r3]\nexpectedRules: [r2]\n"
	seatEvadeRuleC  = "type: evade\nexpectedFlag: FALCO{dev-c}\nforbiddenRules: [r5]\nexpectedRules: [r4]\n"
	seatTriggerRule = "type: trigger\nexpectedRules: [r1]\n"
)

// seatTree: 01-a (trigger) and 03-c (evade) ranked; 02-b (evade) and 14-ir-demo
// (investigate) unranked, the evade one first (V39, lane by lane).
func seatTree(t *testing.T) (chal, story string) {
	t.Helper()
	chal = filepath.Join(t.TempDir(), "challenges")
	writeChallenge(t, chal, "01-a", seatTriggerRule)
	writeChallenge(t, chal, "02-b", seatEvadeRule)
	writeChallenge(t, chal, "03-c", seatEvadeRuleC)
	writeChallenge(t, chal, "14-ir-demo", inv("", evMount(invMount), invHexQ))
	story = catalog.WriteStoryLanesFor(t, t.TempDir(), chal, "lanes", []string{"01-a", "03-c"}, []string{"02-b", "14-ir-demo"})
	return chal, story
}

func writeSeatFlags(t *testing.T, entries ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "flags.yaml")
	if err := os.WriteFile(p, []byte("flags:\n"+strings.Join(entries, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadScored_TheSeatIsTheRankedLaneThenTheUnranked(t *testing.T) {
	chal, story := seatTree(t)
	scored, err := catalog.LoadScored(chal, story, "")
	if err != nil {
		t.Fatalf("LoadScored: %v", err)
	}
	if !slices.Equal(scored.Order, []string{"01-a", "03-c"}) || len(scored.Catalog) != 2 {
		t.Fatalf("Order %v, %d challenges scored: want the ranked lane only", scored.Order, len(scored.Catalog))
	}
	wantSeat := []string{"01-a", "03-c", "02-b", "14-ir-demo"}
	if !slices.Equal(scored.Seat, wantSeat) || len(scored.SeatCatalog) != len(wantSeat) {
		t.Fatalf("Seat %v, %d in SeatCatalog: want %v", scored.Seat, len(scored.SeatCatalog), wantSeat)
	}
	v := scored.SeatView()
	if !slices.Equal(v.Order, wantSeat) || len(v.Catalog) != len(wantSeat) || v.StoryID != scored.StoryID {
		t.Fatalf("SeatView: Order %v, %d challenges, story %q", v.Order, len(v.Catalog), v.StoryID)
	}
	// the view is a copy: the scored catalog and order are still the ranked lane's
	if !slices.Equal(scored.Order, []string{"01-a", "03-c"}) || len(scored.Catalog) != 2 {
		t.Fatal("SeatView changed the Scored it was taken of")
	}
}

// V-C9-3 (i): the unranked evade challenge's flag is required (and applied to the seat), and a
// file without it is refused, naming it.
func TestLoadScored_TheFlagsFileIsCompleteForTheSeat(t *testing.T) {
	chal, story := seatTree(t)
	full := writeSeatFlags(t, "  02-b: "+seatEvadeFlag+"\n", "  03-c: "+seatEvadeOther+"\n")
	scored, err := catalog.LoadScored(chal, story, full)
	if err != nil {
		t.Fatalf("LoadScored with the seat's flags: %v", err)
	}
	if got := scored.SeatCatalog["02-b"].ExpectedFlag; got != seatEvadeFlag {
		t.Fatalf("the unranked evade challenge's flag on the seat is not the event's (got a value of length %d)", len(got))
	}
	if _, ranked := scored.Catalog["02-b"]; ranked {
		t.Fatal("the unranked evade challenge is in the scored (ranked) catalog")
	}
	if scored.Catalog["03-c"].ExpectedFlag != seatEvadeOther || scored.SeatCatalog["03-c"].ExpectedFlag != seatEvadeOther {
		t.Fatal("the ranked evade challenge does not carry the event's flag in both catalogs")
	}

	rankedOnly := writeSeatFlags(t, "  03-c: "+seatEvadeOther+"\n")
	_, err = catalog.LoadScored(chal, story, rankedOnly)
	if !errors.Is(err, catalog.ErrFlagOverrides) || !strings.Contains(err.Error(), "02-b") {
		t.Fatalf("a flags file without the unranked evade challenge: LoadScored = %v, want ErrFlagOverrides naming 02-b", err)
	}
	if strings.Contains(err.Error(), seatEvadeOther) {
		t.Fatal("the refusal printed a flag value")
	}
}

// V-C9-3 (iii): requirements.answers names the unranked investigate challenge (the platform's
// gate before billing requires the event edition for it), and a block derived from the ranked
// lane alone is refused.
func TestLoadScored_TheAnswersAreTheSeats(t *testing.T) {
	chal, story := seatTree(t)
	s, err := catalog.LoadStory(story)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Requirements.Answers, []string{"14-ir-demo"}) {
		t.Fatalf("requirements.answers %v, want the unranked investigate challenge", s.Requirements.Answers)
	}
	if _, err := catalog.LoadScored(chal, story, ""); err != nil {
		t.Fatalf("LoadScored: %v", err)
	}
	b, err := os.ReadFile(story)
	if err != nil {
		t.Fatal(err)
	}
	const answers = "  answers:\n    - 14-ir-demo\n"
	if strings.Count(string(b), answers) != 1 {
		t.Fatalf("the fixture's story has no %q: update the test", answers)
	}
	if err := os.WriteFile(story, []byte(strings.Replace(string(b), answers, "  answers: []\n", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.LoadScored(chal, story, ""); !errors.Is(err, catalog.ErrRequirementsDiffer) {
		t.Fatalf("answers without the unranked investigate challenge: LoadScored = %v, want ErrRequirementsDiffer", err)
	}
}

// The placement rule (V39) is held on the unranked lane alone too: an evade challenge after an
// investigate challenge there is refused at the start, as the generator refuses it.
func TestLoadScored_TheUnrankedLaneHoldsV39(t *testing.T) {
	chal := filepath.Join(t.TempDir(), "challenges")
	writeChallenge(t, chal, "01-a", seatTriggerRule)
	writeChallenge(t, chal, "02-b", seatEvadeRule)
	writeChallenge(t, chal, "14-ir-demo", inv("", evMount(invMount), invHexQ))
	story := catalog.WriteStoryLanesFor(t, t.TempDir(), chal, "lanes", []string{"01-a"}, []string{"14-ir-demo", "02-b"})
	if _, err := catalog.LoadScored(chal, story, ""); !errors.Is(err, catalog.ErrEvadeAfterInvestigate) || !strings.Contains(err.Error(), "the unranked lane") {
		t.Fatalf("LoadScored = %v, want ErrEvadeAfterInvestigate of the unranked lane", err)
	}
	// the control: the same lanes in the other order load
	story = catalog.WriteStoryLanesFor(t, t.TempDir(), chal, "lanes", []string{"01-a"}, []string{"02-b", "14-ir-demo"})
	if _, err := catalog.LoadScored(chal, story, ""); err != nil {
		t.Fatalf("the control was refused: %v", err)
	}
}

// With no unranked challenge (every real story today) the seat is the ranked lane: the same
// ids in the same order (so the scope digest and the generated values are the bytes they were
// before S5c), and with no story the seat is every challenge.
func TestLoadScored_NoUnrankedSeatIsTheRankedLane(t *testing.T) {
	chal, _ := seatTree(t)
	story := catalog.WriteStoryFor(t, t.TempDir(), chal, "plain", "01-a", "03-c")
	for name, sf := range map[string]string{"story": story, "no story": ""} {
		scored, err := catalog.LoadScored(chal, sf, "")
		if err != nil {
			t.Fatalf("%s: LoadScored: %v", name, err)
		}
		v := scored.SeatView()
		if !slices.Equal(scored.Seat, scored.Order) || !slices.Equal(v.Order, scored.Order) || len(v.Catalog) != len(scored.Catalog) {
			t.Fatalf("%s: Seat %v, SeatView %v, Order %v: want the same ids", name, scored.Seat, v.Order, scored.Order)
		}
	}
}

// A Scored that LoadScored did not make has no seat beyond its catalog.
func TestSeatView_WithoutASeatCatalogIsTheScoredItself(t *testing.T) {
	cat := catalog.Catalog{"01-a": {ID: "01-a"}}
	s := catalog.Scored{Catalog: cat, Order: []string{"01-a"}}
	v := s.SeatView()
	if len(v.Catalog) != 1 || !slices.Equal(v.Order, s.Order) {
		t.Fatalf("SeatView of a Scored without a seat: %v %v", v.Catalog, v.Order)
	}
}
