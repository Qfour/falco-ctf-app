package catalog_test

// The V39 half of this file (ADR-0056 A3b-5) is at the bottom: the placement rule
// "no evade challenge after an investigate challenge", checked on every story
// under stories/ and on the no-story order, with its negative cases.
//
// Story composition guard, I11 half (ADR-0055 (drafting) S1). The pair
// "an evade challenge's forbiddenRules intersect an EARLIER trigger's
// expectedRules" is what makes ADR-0003's attempt scope load-bearing, and it
// depends on the ORDER a story puts the challenges in. So the pin tables below
// are per story, and TestEvadeForbiddenRules_IntersectPriorTriggerExpectedRules
// (catalog_test.go) walks every stories/*/story.gen.yaml against them. The
// functions here hold the computation and the comparison, so the negative tests
// at the bottom can feed them synthetic input and show each failure mode is red.
//
// The pin is per lane (ADR-0057 D4, boundary 4): the ranked lane (the story's
// challenges:) and the unranked lane (unranked:) are two separate orders, each
// with its own table (evadePins and unrankedEvadePins). A pair that crosses the
// lanes (a ranked trigger before an unranked evade challenge) is not counted:
// the unranked lane takes fires only after every ranked challenge is solved, so
// no ranked trigger is the current mission while an unranked evade one is ahead.

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// nimbusbreachArcPins is the intersection set of the canonical 01 to 10 arc
// (ADR-0003 C2's "twin mission" structure; the reasoning is on the test in
// catalog_test.go). nimbusbreach-with-tutorial reuses it unchanged because the
// one trigger it adds in front, 00-tutorial, expects "Execution from /dev/shm",
// which no evade challenge in the arc forbids.
var nimbusbreachArcPins = map[string][]string{
	"03-stealth-read":  {"Read sensitive file untrusted"},
	"05-silent-search": {"Search Private Keys or Passwords"},
	"10-final-exfil": {
		"Contact K8S API Server From Container",
		"Create Hardlink Over Sensitive Files",
		"Drop and execute new binary in container",
		"Read sensitive file untrusted",
		"Redirect STDOUT/STDIN to Network Connection in Container",
		"Run shell untrusted",
		"Search Private Keys or Passwords",
	},
}

// evadePins pins, per story id and per evade challenge in it, the exact set
// forbiddenRules ∩ (expectedRules of every trigger EARLIER in that story's
// order). A nil value is an explicit "no shared fire". There is no default: a
// story with no row, an evade challenge with no entry, and an entry for a
// challenge that is not an evade challenge of the story all fail, so a new
// story or a reordering cannot take a shared fire past review silently.
//
// A pair that crosses stories (a challenge pinned in one story because
// ANOTHER story's order changes what comes before it) is not special: each
// story is its own row, because the order is the story's. Adding a row
// is the deliberate act; ADR-0003 section A1 (attempt scope still exempts the
// shared required fire) is what the author confirms when doing it.
var evadePins = map[string]map[string][]string{
	"nimbusbreach-full":          nimbusbreachArcPins,
	"nimbusbreach-with-tutorial": nimbusbreachArcPins,
	// 00-tutorial ("Execution from /dev/shm") and 01-initial-recon ("Contact K8S
	// API Server From Container") come before the only evade challenge, 03, which
	// forbids only "Read sensitive file untrusted": no shared fire.
	"tutorial-intro": {"03-stealth-read": nil},
	// One investigate challenge (50-nimbus-desk-triage) and no evade challenge: nothing
	// to pin, and an evade challenge added to it would have no entry (and would also be
	// refused by V39 if it came after the investigate challenge).
	"ir-nimbus-desk": {},
	// Two trigger challenges (06, 02) and then the two investigate challenges of
	// ir-nimbus-desk: no evade challenge, nothing to pin.
	"nimbus-desk-incident": {},
	// onboarding (ADR-0055 D9) is 00-tutorial alone: a trigger and no evade challenge,
	// so there is no entry to pin. The row is still required (there is no default).
	"onboarding": {},
}

// unrankedEvadePins is evadePins for the unranked lane (ADR-0057 D4): per story id
// and per evade challenge of the story's unranked: list, the exact set
// forbiddenRules ∩ (expectedRules of every trigger EARLIER in that list). The
// ranked lane is not part of the order (a crossing pair is not counted). Every
// real story has a row, and no real story declares an unranked lane today, so
// every row is empty; a story that adds an unranked evade challenge fails until
// its entry is written here, as for evadePins.
var unrankedEvadePins = map[string]map[string][]string{
	"nimbusbreach-full":          {},
	"nimbusbreach-with-tutorial": {},
	"tutorial-intro":             {},
	"ir-nimbus-desk":             {},
	"nimbus-desk-incident":       {},
	"onboarding":                 {},
}

// lanePinProblems checks every story of stories against both pin tables, lane by
// lane: the ranked lane (Story.Challenges) against ranked, the unranked lane
// (Story.Unranked) against unranked, each as its own order. A row of either table
// whose story is not in stories is stale, not harmless: it would silently excuse a
// future story that reuses the id. The problems are prefixed with the story id.
func lanePinProblems(cat catalog.Catalog, stories []catalog.Story, ranked, unranked map[string]map[string][]string) ([]string, error) {
	var problems []string
	seen := make(map[string]bool, len(stories))
	for _, sc := range stories {
		seen[sc.ID] = true
		for _, lane := range []struct {
			table string
			order []string
			pins  map[string]map[string][]string
		}{
			{"evadePins", sc.Challenges, ranked},
			{"unrankedEvadePins", sc.Unranked, unranked},
		} {
			got, err := evadeIntersections(cat, lane.order)
			if err != nil {
				return nil, fmt.Errorf("%s (%s): %w", sc.ID, lane.table, err)
			}
			problems = append(problems, diffEvadePins(lane.table, sc.ID, got, lane.pins)...)
		}
	}
	for _, tbl := range []struct {
		table string
		pins  map[string]map[string][]string
	}{{"evadePins", ranked}, {"unrankedEvadePins", unranked}} {
		for _, id := range slices.Sorted(maps.Keys(tbl.pins)) {
			if !seen[id] {
				problems = append(problems, fmt.Sprintf("%s has a row for story %q, but stories/ has no such story (stale row)", tbl.table, id))
			}
		}
	}
	return problems, nil
}

// evadeIntersections returns, for every evade challenge named in order, the
// sorted, de-duplicated set forbiddenRules ∩ (expectedRules of every trigger
// challenge earlier in order). A challenge in order that is not in cat is an
// error (Restrict refuses it at startup, so the story is already broken).
func evadeIntersections(cat catalog.Catalog, order []string) (map[string][]string, error) {
	out := make(map[string][]string)
	priorExpected := make(map[string]struct{})
	for _, cid := range order {
		ch, ok := cat[cid]
		if !ok {
			return nil, fmt.Errorf("story names challenge %q, which is not in the catalog", cid)
		}
		switch ch.Type {
		case "evade":
			var got []string
			for _, r := range ch.ForbiddenRules {
				if _, shared := priorExpected[r]; shared {
					got = append(got, r)
				}
			}
			slices.Sort(got)
			out[cid] = slices.Compact(got)
		case "trigger":
			for _, r := range ch.ExpectedRules {
				priorExpected[r] = struct{}{}
			}
		}
	}
	return out, nil
}

// diffEvadePins compares one story's computed intersections (of one lane) with
// pins, the table named table, and returns one line per problem; empty means the
// story matches its pins.
func diffEvadePins(table, storyID string, got map[string][]string, pins map[string]map[string][]string) []string {
	want, ok := pins[storyID]
	if !ok {
		return []string{fmt.Sprintf("story %q has no row in %s: add one (a nil entry per evade challenge means no shared fire)", storyID, table)}
	}
	var problems []string
	for _, cid := range slices.Sorted(maps.Keys(got)) {
		w, pinned := want[cid]
		if !pinned {
			problems = append(problems, fmt.Sprintf("%s/%s: evade challenge has no entry in %s (computed %v)", storyID, cid, table, got[cid]))
			continue
		}
		w = slices.Clone(w)
		slices.Sort(w)
		if !equalStrings(got[cid], w) {
			problems = append(problems, fmt.Sprintf("%s/%s: forbiddenRules ∩ prior expectedRules = %v, pinned %v in %s "+
				"(ADR-0003 attempt scope must keep this pair exempt: update the pin only after confirming it still exempts the shared required fire)",
				storyID, cid, got[cid], w, table))
		}
	}
	for _, cid := range slices.Sorted(maps.Keys(want)) {
		if _, present := got[cid]; !present {
			problems = append(problems, fmt.Sprintf("%s/%s: pinned in %s, but the lane has no such evade challenge (stale pin, or a reorder/removal dropped it)", storyID, cid, table))
		}
	}
	return problems
}

// guardCatalog is a synthetic catalog: 01-recon (trigger, expects "r1"),
// 02-evade (evade, forbids "r1" and "r2"), 03-other (trigger, expects "r2").
func guardCatalog() catalog.Catalog {
	return catalog.Catalog{
		"01-recon": {ID: "01-recon", Type: "trigger", ExpectedRules: []string{"r1"}},
		"02-evade": {ID: "02-evade", Type: "evade", ForbiddenRules: []string{"r1", "r2"}, ExpectedFlag: "FALCO{dev-02}"},
		"03-other": {ID: "03-other", Type: "trigger", ExpectedRules: []string{"r2"}},
	}
}

func TestEvadeIntersections_DependsOnOrder(t *testing.T) {
	cat := guardCatalog()
	cases := []struct {
		name  string
		order []string
		want  []string
	}{
		{"one earlier trigger shares a rule", []string{"01-recon", "02-evade"}, []string{"r1"}},
		{"both triggers earlier", []string{"01-recon", "03-other", "02-evade"}, []string{"r1", "r2"}},
		{"evade first: nothing earlier, no shared fire", []string{"02-evade", "01-recon", "03-other"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evadeIntersections(cat, tc.order)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := got["02-evade"]; !present {
				t.Fatalf("02-evade missing from %v: the evade challenge was not examined", got)
			}
			if !equalStrings(got["02-evade"], tc.want) {
				t.Fatalf("got %v, want %v", got["02-evade"], tc.want)
			}
		})
	}
	if _, err := evadeIntersections(cat, []string{"01-recon", "99-missing"}); err == nil {
		t.Fatal("expected an error for a story naming a challenge that is not in the catalog")
	}
}

// Negative tests: each failure mode of the pin comparison is red, and the
// matching control is green (so the comparison is not simply always red).
func TestDiffEvadePins_NegativeCases(t *testing.T) {
	got := map[string][]string{"02-evade": {"r1"}}
	cases := []struct {
		name    string
		pins    map[string]map[string][]string
		wantBad string // substring of a problem; "" = no problem expected
	}{
		{"control: pinned exactly", map[string]map[string][]string{"demo": {"02-evade": {"r1"}}}, ""},
		{"intersection not pinned (nil pin, computed r1)", map[string]map[string][]string{"demo": {"02-evade": nil}}, "pinned []"},
		{"pin names a rule that is not shared", map[string]map[string][]string{"demo": {"02-evade": {"r1", "r2"}}}, "pinned [r1 r2]"},
		{"story has no row", map[string]map[string][]string{"other": {"02-evade": {"r1"}}}, `has no row in evadePins`},
		{"evade challenge has no entry", map[string]map[string][]string{"demo": {}}, "has no entry in evadePins"},
		{"stale pin for a challenge the story lacks", map[string]map[string][]string{"demo": {"02-evade": {"r1"}, "09-gone": nil}}, "stale pin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := diffEvadePins("evadePins", "demo", got, tc.pins)
			if tc.wantBad == "" {
				if len(problems) != 0 {
					t.Fatalf("control was reported: %v", problems)
				}
				return
			}
			if len(problems) == 0 {
				t.Fatal("expected a problem, got none")
			}
			if !strings.Contains(strings.Join(problems, "\n"), tc.wantBad) {
				t.Fatalf("problems %v do not contain %q", problems, tc.wantBad)
			}
		})
	}
}

// writeGuardStory writes <root>/<name>/ with the given ordered challenges of chalDir
// (catalog.WriteStoryFor: a story.yaml and its story.gen.yaml, with the requirements the
// scope derives, which LoadScored compares). Fixtures stay under t.TempDir(); the real
// stories/ tree is never touched.
func writeGuardStory(t *testing.T, chalDir, root, name string, challenges ...string) {
	t.Helper()
	catalog.WriteStoryFor(t, root, chalDir, name, challenges...)
}

// End to end on a synthetic tree, through the same calls the real test makes
// (catalog.Load, catalog.LoadStories, evadeIntersections, diffEvadePins): a
// second story whose intersection is not pinned is red even though the first
// story matches its pins, and pinning it turns the tree green.
func TestEvadePins_EveryStoryInTheTreeIsChecked(t *testing.T) {
	dir := t.TempDir()
	chalDir := filepath.Join(dir, "challenges")
	writeChallenge(t, chalDir, "01-recon", "challengeId: \"01-recon\"\ntype: trigger\nexpectedRules:\n  - \"r1\"\n")
	writeChallenge(t, chalDir, "02-evade", "challengeId: \"02-evade\"\ntype: evade\nforbiddenRules:\n  - \"r1\"\nexpectedFlag: \"FALCO{dev-02}\"\n")
	scnDir := filepath.Join(dir, "stories")
	writeGuardStory(t, chalDir, scnDir, "alpha", "02-evade", "01-recon") // evade first: no shared fire
	writeGuardStory(t, chalDir, scnDir, "beta", "01-recon", "02-evade")  // trigger first: shares r1

	cat, err := catalog.Load(chalDir)
	if err != nil {
		t.Fatal(err)
	}
	stories, err := catalog.LoadStories(scnDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(stories) != 2 {
		t.Fatalf("loaded %d stories, want 2", len(stories))
	}
	check := func(pins map[string]map[string][]string) []string {
		var all []string
		for _, sc := range stories {
			got, err := evadeIntersections(cat, sc.Challenges)
			if err != nil {
				t.Fatalf("%s: %v", sc.ID, err)
			}
			all = append(all, diffEvadePins("evadePins", sc.ID, got, pins)...)
		}
		return all
	}

	unpinnedBeta := map[string]map[string][]string{"alpha": {"02-evade": nil}, "beta": {"02-evade": nil}}
	problems := check(unpinnedBeta)
	if len(problems) != 1 || !strings.Contains(problems[0], "beta/02-evade") {
		t.Fatalf("want exactly one problem, on beta/02-evade (alpha matches its pin); got %v", problems)
	}
	pinned := map[string]map[string][]string{"alpha": {"02-evade": nil}, "beta": {"02-evade": {"r1"}}}
	if problems := check(pinned); len(problems) != 0 {
		t.Fatalf("fully pinned tree was reported: %v", problems)
	}
}

// ADR-0057 D4 (boundary 4), on a synthetic tree: the pin is per lane. gamma's
// unranked lane is 01-recon (trigger, expects r1) then 02-evade (forbids r1), a
// shared fire inside the lane; delta has 01-recon ranked and 02-evade unranked,
// a pair that crosses the lanes and is not counted. Each failure mode of
// lanePinProblems is red, and the fully pinned tree is green.
func TestEvadePins_PerLane_TheUnrankedLaneIsPinnedOnItsOwn(t *testing.T) {
	dir := t.TempDir()
	chalDir := filepath.Join(dir, "challenges")
	writeChallenge(t, chalDir, "01-recon", "challengeId: \"01-recon\"\ntype: trigger\nexpectedRules:\n  - \"r1\"\n")
	writeChallenge(t, chalDir, "02-evade", "challengeId: \"02-evade\"\ntype: evade\nforbiddenRules:\n  - \"r1\"\nexpectedFlag: \"FALCO{dev-02}\"\n")
	writeChallenge(t, chalDir, "03-other", "challengeId: \"03-other\"\ntype: trigger\nexpectedRules:\n  - \"r2\"\n")
	scnDir := filepath.Join(dir, "stories")
	catalog.WriteStoryLanesFor(t, scnDir, chalDir, "gamma", []string{"03-other"}, []string{"01-recon", "02-evade"})
	catalog.WriteStoryLanesFor(t, scnDir, chalDir, "delta", []string{"01-recon"}, []string{"02-evade"})

	cat, err := catalog.Load(chalDir)
	if err != nil {
		t.Fatal(err)
	}
	stories, err := catalog.LoadStories(scnDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(stories) != 2 {
		t.Fatalf("loaded %d stories, want 2", len(stories))
	}
	for _, sc := range stories {
		if len(sc.Unranked) == 0 {
			t.Fatalf("story %s loaded without its unranked lane: the fixture does not test the lane", sc.ID)
		}
		// delta's lanes joined into one order would share r1: the case below that
		// leaves delta unpinned is green only because the lanes are separate orders.
		if sc.ID == "delta" {
			joined, err := evadeIntersections(cat, sc.Seat)
			if err != nil {
				t.Fatal(err)
			}
			if !equalStrings(joined["02-evade"], []string{"r1"}) {
				t.Fatalf("delta's seat as one order shares %v, want [r1]: the fixture does not cross the lanes", joined["02-evade"])
			}
		}
	}

	rankedOK := map[string]map[string][]string{"gamma": {}, "delta": {}}
	unrankedOK := map[string]map[string][]string{"gamma": {"02-evade": {"r1"}}, "delta": {"02-evade": nil}}
	cases := []struct {
		name     string
		ranked   map[string]map[string][]string
		unranked map[string]map[string][]string
		wantBad  []string // substrings of the problems; nil = no problem expected
	}{
		{"control: each lane pinned on its own, the crossing pair not counted", rankedOK, unrankedOK, nil},
		{"the unranked shared fire is not pinned (nil entry)", rankedOK,
			map[string]map[string][]string{"gamma": {"02-evade": nil}, "delta": {"02-evade": nil}},
			[]string{"gamma/02-evade", "pinned [] in unrankedEvadePins"}},
		{"the unranked evade challenge has no entry", rankedOK,
			map[string]map[string][]string{"gamma": {}, "delta": {"02-evade": nil}},
			[]string{"gamma/02-evade: evade challenge has no entry in unrankedEvadePins"}},
		{"the story has no unranked row", rankedOK,
			map[string]map[string][]string{"delta": {"02-evade": nil}},
			[]string{`story "gamma" has no row in unrankedEvadePins`}},
		{"the unranked pair pinned in the ranked table", map[string]map[string][]string{"gamma": {"02-evade": {"r1"}}, "delta": {}},
			map[string]map[string][]string{"gamma": {}, "delta": {"02-evade": nil}},
			[]string{"gamma/02-evade: pinned in evadePins, but the lane has no such evade challenge", "gamma/02-evade: evade challenge has no entry in unrankedEvadePins"}},
		{"the crossing pair pinned as if it were shared", rankedOK,
			map[string]map[string][]string{"gamma": {"02-evade": {"r1"}}, "delta": {"02-evade": {"r1"}}},
			[]string{"delta/02-evade", "pinned [r1] in unrankedEvadePins"}},
		{"a stale unranked row", rankedOK,
			map[string]map[string][]string{"gamma": {"02-evade": {"r1"}}, "delta": {"02-evade": nil}, "gone": {}},
			[]string{`unrankedEvadePins has a row for story "gone"`}},
		{"a stale ranked row", map[string]map[string][]string{"gamma": {}, "delta": {}, "gone": {}}, unrankedOK,
			[]string{`evadePins has a row for story "gone"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems, err := lanePinProblems(cat, stories, tc.ranked, tc.unranked)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantBad == nil {
				if len(problems) != 0 {
					t.Fatalf("control was reported: %v", problems)
				}
				return
			}
			if len(problems) == 0 {
				t.Fatal("expected a problem, got none")
			}
			all := strings.Join(problems, "\n")
			for _, w := range tc.wantBad {
				if !strings.Contains(all, w) {
					t.Fatalf("problems %v do not contain %q", problems, w)
				}
			}
		})
	}
}

// ---- V39 (ADR-0056 A3b-5): no evade challenge after an investigate challenge ----
//
// Why (ADR-0003 W2, extended to the investigate type by ADR-0056): the evade clean
// gate taints only the CURRENT mission, and an investigate challenge has no forbidden
// rule. A participant who leaves an investigate challenge unsolved keeps it current,
// and while it is, a fire of a rule that a later evade challenge forbids taints nobody
// (ingest/investigate_w2_test.go and scoreboard/investigate_inert_test.go fix that
// behaviour). So a story puts every evade challenge before its first investigate
// challenge. catalog.LoadScored refuses the other order at start-up (checkPlacement);
// the tests below check the real stories/ tree with an independent computation, the
// production check on the same input, and each failure mode on a synthetic tree.
//
// There is no investigate challenge under challenges/ yet (A7), so on the real tree
// the rule holds vacuously today: the test is what turns red the day one is added
// after an evade challenge.

// evadesAfterInvestigate is the test's own computation of the rule (not catalog's):
// the evade challenges of order that come after the first investigate challenge.
func evadesAfterInvestigate(cat catalog.Catalog, order []string) ([]string, error) {
	var late []string
	seenInvestigate := false
	for _, cid := range order {
		ch, ok := cat[cid]
		if !ok {
			return nil, fmt.Errorf("order names challenge %q, which is not in the catalog", cid)
		}
		switch ch.Type {
		case catalog.TypeInvestigate:
			seenInvestigate = true
		case catalog.TypeEvade:
			if seenInvestigate {
				late = append(late, cid)
			}
		}
	}
	return late, nil
}

func TestV39_RealTree_NoEvadeChallengeAfterAnInvestigateChallenge(t *testing.T) {
	cat, err := catalog.Load("../../challenges")
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	stories, err := catalog.LoadStories("../../stories")
	if err != nil {
		t.Fatalf("load stories: %v", err)
	}
	if len(stories) < 3 {
		t.Fatalf("loaded %d stories, want at least 3: the root is wrong or the tree moved", len(stories))
	}
	manifests, err := filepath.Glob("../../stories/*/story.gen.yaml")
	if err != nil || len(manifests) != len(stories) {
		t.Fatalf("story manifests %v (err %v), want %d, one per loaded story", manifests, err, len(stories))
	}
	examined := 0
	for _, sc := range stories {
		late, err := evadesAfterInvestigate(cat, sc.Challenges)
		if err != nil {
			t.Fatalf("%s: %v", sc.ID, err)
		}
		if len(late) != 0 {
			t.Errorf("story %s places evade challenge(s) %v after an investigate challenge (ADR-0003 W2 / ADR-0056 V39)", sc.ID, late)
		}
		examined += len(sc.Challenges)
	}
	if examined == 0 {
		t.Fatal("no challenge of any story was examined")
	}
	// the production check, through the door the scoreboard uses, on the same input
	for _, p := range manifests {
		if _, err := catalog.LoadScored("../../challenges", p, ""); err != nil {
			t.Errorf("LoadScored(%s): %v", p, err)
		}
	}
	// and with no story: the order is the sorted ids of the whole catalog
	if late, err := evadesAfterInvestigate(cat, cat.IDs()); err != nil || len(late) != 0 {
		t.Errorf("the no-story order (sorted ids) places evade challenge(s) %v after an investigate challenge (err %v)", late, err)
	}
	if _, err := catalog.LoadScored("../../challenges", "", ""); err != nil {
		t.Errorf("LoadScored with no story: %v", err)
	}
}

// v39Tree writes a synthetic challenges/ tree: one trigger, two evade, two
// investigate challenges. The order of a story is the story's own.
func v39Tree(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "challenges")
	writeChallenge(t, dir, "01-recon", "type: trigger\nexpectedRules:\n  - \"r1\"\n")
	writeChallenge(t, dir, "02-evade-a", "type: evade\nexpectedFlag: \"FALCO{dev-a}\"\nforbiddenRules:\n  - \"r2\"\n")
	writeChallenge(t, dir, "03-evade-b", "type: evade\nexpectedFlag: \"FALCO{dev-b}\"\nforbiddenRules:\n  - \"r3\"\n")
	writeChallenge(t, dir, "04-ir-a", inv("", evMount(invMount), invHexQ))
	writeChallenge(t, dir, "05-ir-b", inv("", evMount(invMount), invHexQ))
	return dir
}

func TestV39_PlacementRule_EachFailureModeIsRedAndEachControlIsGreen(t *testing.T) {
	chalDir := v39Tree(t)
	cat, err := catalog.Load(chalDir)
	if err != nil {
		t.Fatal(err)
	}
	scnDir := filepath.Join(t.TempDir(), "stories")
	cases := []struct {
		name  string
		order []string
		late  []string // the evade challenges after the first investigate challenge; nil = allowed
	}{
		{"evade after an investigate challenge", []string{"01-recon", "04-ir-a", "02-evade-a"}, []string{"02-evade-a"}},
		{"every evade after the first investigate, another investigate between", []string{"04-ir-a", "02-evade-a", "05-ir-b", "03-evade-b"}, []string{"02-evade-a", "03-evade-b"}},
		{"evade directly after the only investigate challenge", []string{"04-ir-a", "03-evade-b"}, []string{"03-evade-b"}},
		{"control: investigate challenge last", []string{"01-recon", "02-evade-a", "03-evade-b", "04-ir-a"}, nil},
		{"control: a trigger and an investigate challenge after the evade ones", []string{"02-evade-a", "04-ir-a", "01-recon", "05-ir-b"}, nil},
		{"control: no investigate challenge", []string{"01-recon", "02-evade-a", "03-evade-b"}, nil},
		{"control: no evade challenge", []string{"04-ir-a", "01-recon", "05-ir-b"}, nil},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("case-%d", i)
			writeGuardStory(t, chalDir, scnDir, name, tc.order...)
			late, err := evadesAfterInvestigate(cat, tc.order)
			if err != nil {
				t.Fatal(err)
			}
			if !equalStrings(late, tc.late) {
				t.Fatalf("the test's own computation = %v, want %v (the case is mis-written)", late, tc.late)
			}
			scored, err := catalog.LoadScored(chalDir, filepath.Join(scnDir, name, "story.gen.yaml"), "")
			if len(tc.late) == 0 {
				if err != nil {
					t.Fatalf("an allowed order was refused: %v", err)
				}
				if !equalStrings(scored.Order, tc.order) {
					t.Fatalf("Order = %v, want the story's %v", scored.Order, tc.order)
				}
				return
			}
			if !errors.Is(err, catalog.ErrEvadeAfterInvestigate) {
				t.Fatalf("LoadScored err = %v, want ErrEvadeAfterInvestigate", err)
			}
			for _, cid := range tc.late {
				if !strings.Contains(err.Error(), cid) {
					t.Fatalf("the refusal %q does not name %s", err, cid)
				}
			}
		})
	}
}

// With no story the order is the sorted ids, and the same rule applies to it: the
// scoreboard's "current" is defined on that order too (cmd/scoreboard hands
// Scored.Order to both the Grader and the Journey).
func TestV39_PlacementRule_AlsoAppliesToTheNoStoryOrder(t *testing.T) {
	t.Run("evade sorts after the investigate challenge: refused", func(t *testing.T) {
		dir := t.TempDir()
		writeChallenge(t, dir, "01-ir", inv("", evMount(invMount), invHexQ))
		writeChallenge(t, dir, "02-evade", "type: evade\nexpectedFlag: \"FALCO{dev-a}\"\nforbiddenRules:\n  - \"r2\"\n")
		_, err := catalog.LoadScored(dir, "", "")
		if !errors.Is(err, catalog.ErrEvadeAfterInvestigate) || !strings.Contains(err.Error(), "02-evade") {
			t.Fatalf("LoadScored err = %v, want ErrEvadeAfterInvestigate naming 02-evade", err)
		}
	})
	t.Run("control: evade sorts before the investigate challenge", func(t *testing.T) {
		dir := t.TempDir()
		writeChallenge(t, dir, "00-evade", "type: evade\nexpectedFlag: \"FALCO{dev-a}\"\nforbiddenRules:\n  - \"r2\"\n")
		writeChallenge(t, dir, "01-ir", inv("", evMount(invMount), invHexQ))
		scored, err := catalog.LoadScored(dir, "", "")
		if err != nil {
			t.Fatalf("an allowed order was refused: %v", err)
		}
		if !equalStrings(scored.Order, []string{"00-evade", "01-ir"}) {
			t.Fatalf("Order = %v, want [00-evade 01-ir]", scored.Order)
		}
	})
}
