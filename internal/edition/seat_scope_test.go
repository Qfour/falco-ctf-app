package edition_test

// ADR-0057 D4 (S5c), V-C9-3 on the edition's side: the scope of the answers table, of the
// render and the check, and of the scope digest is what the seat holds, the ranked challenges
// and then the unranked ones. The fixture is a story whose ranked lane is the evade challenge
// alone and whose unranked lane is the investigate challenge: read as the ranked lane, it has
// nothing for an edition to answer, so every case below is red when a reader takes the ranked
// lane instead of the seat.

import (
	"errors"
	"slices"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/catalogtest"
	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

// unrankedInvestigateTree is a tree with the evade challenge (ranked) and the investigate
// challenge of render-golden (unranked), the story of the two lanes (its requirements
// derived from the seat, as cmd/gen-stories writes them) and a flags file. It returns what
// LoadScored made of it.
func unrankedInvestigateTree(t *testing.T) catalog.Scored {
	t.Helper()
	tr := editiontest.NewTree(t)
	tr.Put(editiontest.ChallengesRel+"/"+editiontest.Evade+"/falco-rule.yaml", editiontest.EvadeRule)
	tr.CopyTree("testdata/render-golden/"+editiontest.CID, editiontest.ChallengesRel+"/"+editiontest.CID)
	tr.Put(editiontest.ChallengesRel+"/"+editiontest.CID+"/journey.yaml", editiontest.Journey)
	tr.Put(editiontest.FlagsRel, "flags:\n  "+editiontest.Evade+": "+editiontest.Flag+"\n")
	ranked, unranked := []string{editiontest.Evade}, []string{editiontest.CID}
	cat, err := catalog.Load(tr.Path(editiontest.ChallengesRel))
	if err != nil {
		t.Fatal(err)
	}
	seat, err := cat.Restrict(slices.Concat(ranked, unranked))
	if err != nil {
		t.Fatal(err)
	}
	r := catalog.DeriveRequirements(seat)
	story := catalogtest.WriteStoryLanesWith(t, tr.Root, "lanes", catalogtest.Requirements{Answers: r.Answers, Detect: r.Detect, Exfil: r.Exfil, Rules: r.Rules}, ranked, unranked)
	scored, err := catalog.LoadScored(tr.Path(editiontest.ChallengesRel), story, tr.Path(editiontest.FlagsRel))
	if err != nil {
		t.Fatalf("LoadScored of the fixture (the cases below would prove nothing): %v", err)
	}
	// The fixture is what the cases need: the ranked lane holds no investigate challenge,
	// the seat does.
	if edition.ScopeOf(scored.Catalog).HasInvestigate() || !edition.ScopeOf(scored.SeatView().Catalog).HasInvestigate() {
		t.Fatalf("the fixture: ranked %v, seat %v; want the investigate challenge on the seat only", scored.Order, scored.Seat)
	}
	return scored
}

// The answers table of an unranked investigate challenge is required in the event mode as a
// ranked one's is (D4: the event edition; never a Judge from the practice answers in the event
// mode, ADR-0056 D8 (iii)), and outside it the practice Judge answers for it.
func TestLoad_TheScopeIsTheSeat(t *testing.T) {
	scored := unrankedInvestigateTree(t)
	if j, runID, err := edition.Load(scored, "", true); !errors.Is(err, edition.ErrTableMissing) {
		t.Fatalf("event mode, no table: Load = (%v, %q, %v), want ErrTableMissing (the unranked investigate challenge needs the event's edition)", j, runID, err)
	}
	j, runID, err := edition.Load(scored, "", false)
	if err != nil || j == nil || runID != edition.PracticeRunID {
		t.Fatalf("practice mode: Load = (%v, %q, %v), want the practice Judge of the seat's investigate challenge", j, runID, err)
	}
}

// The scope digest of the edition commands is the seat's (B12): the ranked challenge and then
// the unranked one, which is not the ranked lane's digest.
func TestScopeDigest_IsTheSeats(t *testing.T) {
	scored := unrankedInvestigateTree(t)
	seat := scored.SeatView()
	want := []string{editiontest.Evade, editiontest.CID}
	if !slices.Equal(seat.Order, want) || !slices.Equal(scored.Seat, want) {
		t.Fatalf("the seat is %v (SeatView %v), want %v", scored.Seat, seat.Order, want)
	}
	if !slices.Equal(scored.Order, []string{editiontest.Evade}) {
		t.Fatalf("the ranked order is %v, want the evade challenge alone", scored.Order)
	}
	if edition.ScopeDigest(seat.Order) == edition.ScopeDigest(scored.Order) {
		t.Fatal("the digest of the seat equals the ranked lane's: the case proves nothing")
	}
}
