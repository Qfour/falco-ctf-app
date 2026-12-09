package scoreboard_test

// ADR-0057 S7c (追補 9): the detail (`?mission=`), the hint and the step check of a challenge
// of the unranked lane, through the real handler and two real Stores (the lnFixture of
// unranked_lane_test.go, with the lane's journeys and rule excerpts below).
//
//   - V-C9-4 (TestUnrankedDetail_ClosedIsOutOfScope): while the lane is closed for the
//     caller, `?mission=<a challenge of the lane>` answers what `?mission=<a challenge outside
//     the seat>` answers (the same status, keys and bytes, the clock's `now` aside: the detail
//     is the ranked current), no text of the lane's journeys is in it, the step check is the
//     outside cid's 404, and the lane's Store file does not change.
//   - TestUnrankedDetail_OpenServesTheLane: open, `?mission=` selects the lane's challenge:
//     its briefing, steps, rule excerpt, the lane's status, the ticks, hints,
//     receipt, taint and attempt budget of the lane's Store; the key set is MissionDetail's.
//     Without `?mission=`, or with an id of no row, the detail stays null (the ranked lane is
//     finished).
//   - TestUnrankedDetail_OnlyTheCallersLane: another participant's lane is not opened by
//     alice's; alice cannot read bob's journey; an admin reads alice's lane.
//   - TestUnrankedDetail_HintsInOrderAtNoCost: the reveal order is the ranked one (409), the
//     response is OpenHintResult's keys, every hint costs 0 (detail.hints.penalty) while the
//     ranked schedule does not, and neither me's score nor the lane's score moves.
//   - TestUnrankedDetail_RankedStoreUnchanged: ticks, hints, answers and the detail reads on the
//     lane leave the ranked Store (its snapshot, step ticks, attempt rows and file bytes) as
//     they were.
//   - TestUnrankedDetail_A57V23_NoBridgeOnTheLane (ADR-0057 V23, addendum 19 (2)): with a
//     non-empty Bridge on every journey of the lane (in memory), every open row of the lane has
//     the key `bridge` and it is empty, and so is the detail's `leadIn` of every challenge of the
//     lane; no bridge text is in any body.

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec/specparity"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

const (
	dtBriefUT  = "DT-briefing of the unranked trigger"
	dtBriefUE  = "DT-briefing of the unranked evade"
	dtBridgeUT = "DT-bridge after the unranked trigger"
	dtStepUT0  = "DT-step zero"
	dtHintUT1  = "DT-hint one"
	dtHintUT2  = "DT-hint two"
	dtPrompt   = "DT-who did it"
)

// dtJourneys are the lane's journeys for these tests (every text starts with "DT-", so a
// leak of any of them into a body is one substring check).
func dtJourneys() catalog.Journeys {
	ut := catalog.Journey{ChallengeID: lnUT, Title: "DT-Unranked trigger", Briefing: dtBriefUT, Bridge: dtBridgeUT}
	ut.Steps = []catalog.JourneyStep{{Label: dtStepUT0, Detail: "DT-detail zero"}, {Label: "DT-step one"}}
	ut.Hints = catalog.JourneyHints{{Text: dtHintUT1}, {Text: dtHintUT2}}
	ue := catalog.Journey{ChallengeID: lnUE, Title: "DT-Unranked evade", Briefing: dtBriefUE}
	ue.Steps = []catalog.JourneyStep{{Label: "DT-evade step"}}
	ue.Hints = catalog.JourneyHints{{Text: "DT-evade hint"}}
	ui := catalog.Journey{ChallengeID: lnUI, Title: "DT-Unranked investigate", Briefing: "DT-briefing of the unranked investigate"}
	ui.Questions = []catalog.JourneyQuestion{{ID: "who", Prompt: dtPrompt}}
	return catalog.Journeys{lnUT: ut, lnUE: ue, lnUI: ui}
}

// dtRules are the lane's rule excerpts (lnUT's only).
func dtRules() catalog.FalcoRuleExcerpts {
	return catalog.FalcoRuleExcerpts{lnUT: {
		Lists:  []catalog.FalcoListItem{},
		Macros: []catalog.FalcoMacroItem{},
		Rules:  []catalog.FalcoRuleItem{{Name: lnRuleU, Desc: "DT-rule", Condition: "evt.type = open", Output: "x", Priority: "WARNING", Tags: []string{}}},
	}}
}

func (f *lnFixture) stepCheck(user, cid string, idx int, checked bool) *httptest.ResponseRecorder {
	return f.send("POST", fmt.Sprintf("/api/users/%s/challenges/%s/steps/%d/check", user, cid, idx), lnSelf(user), map[string]bool{"checked": checked})
}

// journeyAs is GET /api/users/{user}/journey[?mission=mission] as email.
func (f *lnFixture) journeyAs(user, mission, email string) *httptest.ResponseRecorder {
	target := "/api/users/" + user + "/journey"
	if mission != "" {
		target += "?mission=" + mission
	}
	return f.send("GET", target, email, nil)
}

// dtObject decodes a JSON object body.
func dtObject(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", w.Body, err)
	}
	return m
}

// dtDetail is the journey's own detail of user for mission (nil when null).
func (f *lnFixture) dtDetail(user, mission string) map[string]any {
	f.t.Helper()
	w := f.journeyAs(user, mission, lnSelf(user))
	if w.Code != http.StatusOK {
		f.t.Fatalf("journey of %s ?mission=%s: %d %s", user, mission, w.Code, w.Body)
	}
	d, _ := dtObject(f.t, w)["detail"].(map[string]any)
	return d
}

// dtWithoutNow is the body re-encoded without `now` (the clock moves one second per request).
func dtWithoutNow(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	m := dtObject(t, w)
	delete(m, "now")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// V-C9-4 for the detail and the step check.
func TestUnrankedDetail_ClosedIsOutOfScope(t *testing.T) {
	dir := t.TempDir()
	f := newLnFixtureWith(t, dir, newTestClock(), dtJourneys(), dtRules())
	f.fire(lnAlice, lnRuleRanked) // half of the ranked lane: closed, current = lnRE
	if f.lane.IsOpen(lnAlice) {
		t.Fatal("open with a ranked challenge unsolved")
	}
	unrankedFile := filepath.Join(dir, scoring.UnrankedDBFile)
	before := fileBytes(t, unrankedFile)

	for _, cid := range []string{lnUT, lnUE, lnUI} {
		closed := f.journeyAs(lnAlice, cid, lnSelf(lnAlice))
		outside := f.journeyAs(lnAlice, lnOT, lnSelf(lnAlice))
		if closed.Code != http.StatusOK || closed.Code != outside.Code || lnKeys(t, closed) != lnKeys(t, outside) || dtWithoutNow(t, closed) != dtWithoutNow(t, outside) {
			t.Errorf("?mission=%s on a closed lane: %d %s\nwant what ?mission=%s answers: %d %s", cid, closed.Code, closed.Body, lnOT, outside.Code, outside.Body)
		}
		if d, _ := dtObject(t, closed)["detail"].(map[string]any); d == nil || d["id"] != lnRE {
			t.Errorf("?mission=%s on a closed lane: detail %v, want the ranked current %s", cid, d, lnRE)
		}
		if strings.Contains(closed.Body.String(), "DT-") {
			t.Errorf("?mission=%s on a closed lane: a text of the lane's journeys or rules is in the body: %s", cid, closed.Body)
		}
	}

	type check struct {
		cid, outside string
		idx          int
	}
	for _, c := range []check{{lnUT, lnOT, 0}, {lnUE, lnOE, 0}, {lnUI, lnOI, 0}, {lnUT, lnOT, 99}} {
		closed, outside := f.stepCheck(lnAlice, c.cid, c.idx, true), f.stepCheck(lnAlice, c.outside, c.idx, true)
		if closed.Code != http.StatusNotFound || closed.Code != outside.Code || lnKeys(t, closed) != lnKeys(t, outside) || closed.Body.String() != outside.Body.String() {
			t.Errorf("step %d of %s on a closed lane: %d %s, the outside %s: %d %s; want the same 404",
				c.idx, c.cid, closed.Code, closed.Body, c.outside, outside.Code, outside.Body)
		}
	}
	if after := fileBytes(t, unrankedFile); after != before {
		t.Fatal("the closed lane's Store file changed")
	}
	if got := f.st.StepChecks(lnAlice); len(got) != 0 {
		t.Fatalf("a step check on a closed lane reached the ranked Store: %v", got)
	}
}

// Open: the detail is the lane's challenge, read from the lane's catalog, journeys, rule
// excerpts and Store.
func TestUnrankedDetail_OpenServesTheLane(t *testing.T) {
	f := newLnFixtureWith(t, t.TempDir(), newTestClock(), dtJourneys(), dtRules())
	f.finishRanked(lnAlice)

	// no ?mission=, or an id of no row: the ranked lane is finished, so no detail
	if d := f.dtDetail(lnAlice, ""); d != nil {
		t.Fatalf("detail without ?mission= on an open lane: %v, want null", d)
	}
	if d := f.dtDetail(lnAlice, lnOT); d != nil {
		t.Fatalf("?mission=%s (outside the seat) on an open lane: %v, want null", lnOT, d)
	}

	// the key set is MissionDetail's, and the ranked detail's
	spec := loadScoreboardSpec(t)
	wantKeys := slices.Sorted(maps.Keys(spec.PropertyNames(spec.SchemaByName("MissionDetail"))))
	body := dtObject(t, f.journeyAs(lnAlice, lnUT, lnSelf(lnAlice)))
	for _, m := range specparity.CompareResponse(spec, spec.SchemaByName("Journey"), body, "Journey") {
		t.Errorf("%s: extra=%v missing=%v %s", m.Path, m.Extra, m.Missing, m.Note)
	}
	d, _ := body["detail"].(map[string]any)
	if d == nil {
		t.Fatalf("?mission=%s on an open lane: no detail in %v", lnUT, body)
	}
	if got := keysOf(d); !slices.Equal(got, wantKeys) {
		t.Fatalf("the lane's detail keys %v, want MissionDetail's %v", got, wantKeys)
	}
	ranked := f.dtDetail(lnAlice, lnRE)
	if ranked == nil || !slices.Equal(keysOf(ranked), wantKeys) {
		t.Fatalf("the ranked detail %v: want MissionDetail's keys", ranked)
	}

	// the lane's challenge, as its journey and the lane's Store say
	steps, _ := d["steps"].([]any)
	hints, _ := d["hints"].(map[string]any)
	rule, _ := d["falcoRule"].(map[string]any)
	rules, _ := rule["rules"].([]any)
	if d["id"] != lnUT || d["status"] != "current" || d["title"] != "DT-Unranked trigger" || d["briefing"] != dtBriefUT ||
		d["leadIn"] != "" || d["type"] != "trigger" || d["hasJourney"] != true || d["hasFalcoRule"] != true || len(rules) != 1 ||
		len(steps) != 2 || hints["total"] != float64(2) || hints["nextIndex"] != float64(1) || hints["penalty"] != float64(0) {
		t.Fatalf("the lane's detail of %s: %v", lnUT, d)
	}
	if exp, _ := d["expectedRules"].([]any); len(exp) != 1 || exp[0] != lnRuleU {
		t.Fatalf("expectedRules %v, want [%s] (the lane's catalog)", d["expectedRules"], lnRuleU)
	}

	// a tick and a hint: the lane's Store, shown in the detail
	if w := f.stepCheck(lnAlice, lnUT, 1, true); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"checked":true`) {
		t.Fatalf("step check on the lane: %d %s", w.Code, w.Body)
	}
	if w := f.stepCheck(lnAlice, lnUT, 2, true); w.Code != http.StatusBadRequest {
		t.Fatalf("step 2 of a 2-step journey on the lane: %d %s, want 400", w.Code, w.Body)
	}
	if w := f.hint(lnAlice, lnUT, 1); w.Code != http.StatusOK {
		t.Fatalf("hint 1 on the lane: %d %s", w.Code, w.Body)
	}
	d = f.dtDetail(lnAlice, lnUT)
	steps, _ = d["steps"].([]any)
	hints, _ = d["hints"].(map[string]any)
	opened, _ := hints["opened"].([]any)
	s0, _ := steps[0].(map[string]any)
	s1, _ := steps[1].(map[string]any)
	if s0["checked"] != false || s1["checked"] != true || s0["label"] != dtStepUT0 || len(opened) != 1 || hints["nextIndex"] != float64(2) || hints["penalty"] != float64(0) {
		t.Fatalf("after a tick of step 1 and hint 1: steps %v hints %v", steps, hints)
	}
	if o, _ := opened[0].(map[string]any); o["text"] != dtHintUT1 {
		t.Fatalf("opened hint %v, want %q", opened[0], dtHintUT1)
	}

	// the next challenge of the lane: locked (a label), its leadIn empty although the journey
	// before it holds a bridge in memory (ADR-0057 V23; TestUnrankedDetail_A57V23_NoBridgeOnTheLane)
	if d := f.dtDetail(lnAlice, lnUE); d["status"] != "locked" || d["leadIn"] != "" || d["briefing"] != dtBriefUE || d["requireExfil"] != true || d["hasFalcoRule"] != false {
		t.Fatalf("the lane's detail of %s before %s is solved: %v", lnUE, lnUT, d)
	}

	// solve the trigger on the lane; taint, then a receipt, on the lane's evade
	f.fire(lnAlice, lnRuleU)
	if d := f.dtDetail(lnAlice, lnUT); d["status"] != "solved" {
		t.Fatalf("after the lane's trigger fired: %v", d["status"])
	}
	f.fire(lnAlice, lnRuleShared)
	d = f.dtDetail(lnAlice, lnUE)
	if dirty, _ := d["dirtyRules"].([]any); d["status"] != "current" || d["dirty"] != true || len(dirty) != 1 || dirty[0] != lnRuleShared || d["exfilReceived"] != false {
		t.Fatalf("the lane's evade after the forbidden rule: %v", d)
	}
	if w := f.exfil(lnAlice, lnUE, lnFlagUE); w.Code != http.StatusOK {
		t.Fatalf("exfil on the lane: %d %s", w.Code, w.Body)
	}
	if d := f.dtDetail(lnAlice, lnUE); d["exfilReceived"] != true {
		t.Fatalf("exfilReceived after the lane's receipt: %v", d["exfilReceived"])
	}

	// the investigate challenge: its questions and the lane's attempt budget
	d = f.dtDetail(lnAlice, lnUI)
	qs, _ := d["questions"].([]any)
	var q map[string]any
	if len(qs) == 1 {
		q, _ = qs[0].(map[string]any)
	}
	if q == nil || q["id"] != "who" || q["prompt"] != dtPrompt || q["remaining"] != float64(3) || q["correct"] != false {
		t.Fatalf("the lane's investigate questions: %v", d["questions"])
	}
	if w := f.answer(lnAlice, lnUI, "nobody-at-all"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"incorrect"`) {
		t.Fatalf("a wrong answer on the lane: %d %s", w.Code, w.Body)
	}
	qs, _ = f.dtDetail(lnAlice, lnUI)["questions"].([]any)
	if len(qs) != 1 || qs[0].(map[string]any)["remaining"] != float64(2) {
		t.Fatalf("remaining after one wrong answer on the lane: %v, want 2", qs)
	}
}

// The lane is the caller's: bob's stays closed, alice cannot read bob's, the admin reads alice's.
func TestUnrankedDetail_OnlyTheCallersLane(t *testing.T) {
	f := newLnFixtureWith(t, t.TempDir(), newTestClock(), dtJourneys(), dtRules())
	f.finishRanked(lnAlice)
	const bob = "bob"
	if f.lane.IsOpen(bob) {
		t.Fatal("bob's lane opened with alice's")
	}
	closed, outside := f.journeyAs(bob, lnUT, lnSelf(bob)), f.journeyAs(bob, lnOT, lnSelf(bob))
	if closed.Code != http.StatusOK || dtWithoutNow(t, closed) != dtWithoutNow(t, outside) || strings.Contains(closed.Body.String(), "DT-") {
		t.Fatalf("bob's ?mission=%s: %d %s\nwant what ?mission=%s answers: %s", lnUT, closed.Code, closed.Body, lnOT, outside.Body)
	}
	if c, o := f.stepCheck(bob, lnUT, 0, true), f.stepCheck(bob, lnOT, 0, true); c.Code != http.StatusNotFound || c.Body.String() != o.Body.String() {
		t.Fatalf("bob's step check of %s: %d %s, want the outside 404 %s", lnUT, c.Code, c.Body, o.Body)
	}
	if w := f.journeyAs(bob, lnUT, lnSelf(lnAlice)); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "DT-") {
		t.Fatalf("alice reading bob's journey: %d %s, want 403", w.Code, w.Body)
	}
	if w := f.send("POST", "/api/users/bob/challenges/"+lnUT+"/steps/0/check", lnSelf(lnAlice), map[string]bool{"checked": true}); w.Code != http.StatusForbidden {
		t.Fatalf("alice ticking bob's step: %d %s, want 403", w.Code, w.Body)
	}
	w := f.journeyAs(lnAlice, lnUT, fixtureAdminEmail)
	if d, _ := dtObject(t, w)["detail"].(map[string]any); w.Code != http.StatusOK || d == nil || d["id"] != lnUT || d["briefing"] != dtBriefUT {
		t.Fatalf("the admin's read of alice's ?mission=%s: %d %s", lnUT, w.Code, w.Body)
	}
}

// ADR-0057 V23 (addendum 19 (2)): the lane's rows and details never carry a journey's bridge.
// The lane's journeys are read without a story, so in the real tree their Bridge is empty
// anyway; here every one of them holds a distinct non-empty bridge in memory, which is what a
// fork's tree or a story overlay on the lane would put there.
func TestUnrankedDetail_A57V23_NoBridgeOnTheLane(t *testing.T) {
	js := dtJourneys()
	lane := []string{lnUT, lnUE, lnUI}
	for _, id := range lane {
		j := js[id]
		j.Bridge = "DT-bridge in memory of " + id
		js[id] = j
	}
	f := newLnFixtureWith(t, t.TempDir(), newTestClock(), js, dtRules())
	f.finishRanked(lnAlice)
	if !f.lane.IsOpen(lnAlice) {
		t.Fatal("the lane is not open after the ranked lane is finished")
	}

	for _, mission := range append([]string{""}, lane...) {
		w := f.journeyAs(lnAlice, mission, lnSelf(lnAlice))
		if w.Code != http.StatusOK {
			t.Fatalf("journey ?mission=%s: %d %s", mission, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "DT-bridge") {
			t.Errorf("?mission=%s: a bridge of the lane's journeys is in the body: %s", mission, w.Body)
		}
		body := dtObject(t, w)
		rows, _ := body["missions"].([]any)
		seen := 0
		for _, r := range rows {
			row, _ := r.(map[string]any)
			if row["lane"] != "unranked" {
				continue
			}
			seen++
			if b, has := row["bridge"]; !has || b != "" {
				t.Errorf("?mission=%s: the lane's row %v: bridge %v (present %v), want the key with \"\"", mission, row["id"], b, has)
			}
		}
		if seen != len(lane) {
			t.Fatalf("?mission=%s: %d open rows of the lane, want %d", mission, seen, len(lane))
		}
		if mission == "" {
			continue
		}
		d, _ := body["detail"].(map[string]any)
		if d == nil || d["id"] != mission {
			t.Fatalf("?mission=%s: detail %v, want the lane's challenge", mission, d)
		}
		if l, has := d["leadIn"]; !has || l != "" {
			t.Errorf("?mission=%s: leadIn %v (present %v), want the key with \"\"", mission, l, has)
		}
	}
}

// Hints on the lane: the ranked order rule, OpenHintResult's keys, and no cost.
func TestUnrankedDetail_HintsInOrderAtNoCost(t *testing.T) {
	f := newLnFixtureWith(t, t.TempDir(), newTestClock(), dtJourneys(), dtRules())
	f.finishRanked(lnAlice)
	spec := loadScoreboardSpec(t)
	hintKeys := strings.Join(slices.Sorted(maps.Keys(spec.PropertyNames(spec.SchemaByName("OpenHintResult")))), ",")

	journey := dtObject(t, f.journeyAs(lnAlice, "", lnSelf(lnAlice)))
	if p, _ := journey["hint_penalty"].(float64); p <= 0 {
		t.Fatalf("the ranked hint_penalty is %v: the check below that the lane's is 0 would prove nothing", journey["hint_penalty"])
	}
	meScore := func() any { return dtObject(t, f.send("GET", "/api/users/alice/me", lnSelf(lnAlice), nil))["score"] }
	scoreBefore, laneBefore := meScore(), f.lane.Progress(lnAlice).Score

	if w := f.hint(lnAlice, lnUT, 2); w.Code != http.StatusConflict {
		t.Fatalf("hint 2 before hint 1 on the lane: %d %s, want 409", w.Code, w.Body)
	}
	if w := f.hint(lnAlice, lnUT, 3); w.Code != http.StatusBadRequest {
		t.Fatalf("hint 3 of 2 on the lane: %d %s, want 400", w.Code, w.Body)
	}
	for i, want := range []struct {
		idx   int
		text  string
		newly bool
	}{{1, dtHintUT1, true}, {2, dtHintUT2, true}, {1, dtHintUT1, false}} {
		w := f.hint(lnAlice, lnUT, want.idx)
		b := dtObject(t, w)
		if w.Code != http.StatusOK || lnKeys(t, w) != hintKeys || b["hint"] != want.text || b["newly"] != want.newly || b["total"] != float64(2) {
			t.Fatalf("reveal %d (hint %d) on the lane: %d %s, want keys %s, hint %q, newly %v", i, want.idx, w.Code, w.Body, hintKeys, want.text, want.newly)
		}
		if d := f.dtDetail(lnAlice, lnUT); d["hints"].(map[string]any)["penalty"] != float64(0) {
			t.Fatalf("after reveal %d: detail.hints.penalty %v, want 0", i, d["hints"])
		}
	}
	if got := meScore(); fmt.Sprint(got) != fmt.Sprint(scoreBefore) {
		t.Fatalf("me.score moved on the lane's hints: %v -> %v", scoreBefore, got)
	}
	if got := f.lane.Progress(lnAlice).Score; got != laneBefore {
		t.Fatalf("the lane's score moved on its hints: %d -> %d (a hint costs 0)", laneBefore, got)
	}
}

// Playing the lane's detail routes leaves the ranked Store as it was.
func TestUnrankedDetail_RankedStoreUnchanged(t *testing.T) {
	dir := t.TempDir()
	f := newLnFixtureWith(t, dir, newTestClock(), dtJourneys(), dtRules())
	f.finishRanked(lnAlice)
	rankedFile := filepath.Join(dir, "scoreboard.db")
	snapBefore, bytesBefore := f.rankedSnapshot(), fileBytes(t, rankedFile)
	attemptsBefore, err := f.st.AnswerAttempts(lnAlice, lnUI)
	if err != nil {
		t.Fatal(err)
	}

	for _, w := range []*httptest.ResponseRecorder{
		f.stepCheck(lnAlice, lnUT, 0, true),
		f.stepCheck(lnAlice, lnUE, 0, true),
		f.stepCheck(lnAlice, lnUT, 0, false),
		f.hint(lnAlice, lnUT, 1),
		f.hint(lnAlice, lnUE, 1),
		f.answer(lnAlice, lnUI, "nobody-at-all"),
		f.journeyAs(lnAlice, lnUT, lnSelf(lnAlice)),
		f.journeyAs(lnAlice, lnUE, lnSelf(lnAlice)),
		f.journeyAs(lnAlice, lnUI, lnSelf(lnAlice)),
	} {
		if w.Code != http.StatusOK {
			t.Fatalf("a request on the open lane: %d %s", w.Code, w.Body)
		}
	}
	if got := f.lane.StepChecks(lnAlice); len(got[lnUE]) != 1 || len(got[lnUT]) != 0 {
		t.Fatalf("the lane's ticks %v, want %s's step 0 only (%s's was cleared)", got, lnUE, lnUT)
	}
	if got := f.rankedSnapshot(); got != snapBefore {
		t.Fatalf("the ranked Store moved:\nbefore %s\nafter  %s", snapBefore, got)
	}
	if fileBytes(t, rankedFile) != bytesBefore {
		t.Fatal("the ranked Store file changed")
	}
	attemptsAfter, err := f.st.AnswerAttempts(lnAlice, lnUI)
	if err != nil {
		t.Fatal(err)
	}
	if len(attemptsBefore) != 0 || len(attemptsAfter) != 0 {
		t.Fatalf("the ranked Store holds attempt rows of the lane's challenge: %v -> %v", attemptsBefore, attemptsAfter)
	}
}
