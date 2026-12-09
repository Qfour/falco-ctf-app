package view

import (
	"strings"
	"testing"
)

// ADR-0058 追補 1 (6): the hint block of a mission says, in one static sentence, that the
// hints of a solved mission are not deducted. It is shown BEFORE a participant solves
// (every status), wherever a cost is shown at all, so that knowing it is not an
// information edge. RUN in goja the way the answer form is (portal_answer_test.go):
// renderDetail is cut out of the SOURCE partial and run against synthetic details.
//
// What this does NOT prove: the real page, the layout and that the line is readable on
// screen (the e2e harness's, ADR-0031; no case there asserts it).

const hintFreeSentence = "解いた課題のヒントは減点されません"

const hintFreeDriver = `
var user = 'u1', busy = false, refreshCalls = 0, announced = [], fetchCalls = [], fetchMode = 'ok';
var announce = function (m) { announced.push(m); };
var refresh = async function () { refreshCalls++; };
var document = { activeElement: null, getElementById: function () { return null; } };
function det(status, hints) {
  return { id: 'c1', title: 'T', type: 'investigate', status: status, hasJourney: true, steps: [], hints: hints };
}
function hints(over) { var b = { total: 3, opened: [], lockedCount: 3, nextIndex: 1, penalty: 5 }; for (var k in over) b[k] = over[k]; return b; }
var out = {
  locked: renderDetail(det('locked', hints({}))),
  current: renderDetail(det('current', hints({}))),
  solved: renderDetail(det('solved', hints({}))),
  oneOpen: renderDetail(det('current', hints({ opened: [{ idx: 1, text: 'x' }], lockedCount: 2, nextIndex: 2 }))),
  free: renderDetail(det('current', hints({ penalty: 0 }))),
  allOpen: renderDetail(det('solved', hints({ opened: [{ idx: 1, text: 'x' }], lockedCount: 0, nextIndex: 0, penalty: 0 }))),
  noHints: renderDetail(det('current', hints({ total: 0, lockedCount: 0, nextIndex: 0, penalty: 0 }))),
};
`

func runHintFree(t *testing.T, story string) map[string]string {
	t.Helper()
	var got map[string]string
	runJS(t, answerRules(t, story), hintFreeDriver, nil, &got)
	return got
}

func TestPortalHintFree_SentenceShownBeforeSolvingWhereACostIsShown(t *testing.T) {
	got := runHintFree(t, answerStory(t))
	for _, k := range []string{"locked", "current", "solved", "oneOpen"} {
		if n := strings.Count(got[k], hintFreeSentence); n != 1 {
			t.Errorf("%s: the sentence appears %d times, want 1 (it must show for every status, before solving too):\n%s", k, n, got[k])
		}
		if !strings.Contains(got[k], `class="pen"`) {
			t.Errorf("%s: the cost is not shown, so this case no longer tests 'where a cost is shown'", k)
		}
	}
	// The sentence sits in the same row as the cost (the locked-hint line).
	row := got["current"]
	if i, j := strings.Index(row, `class="hint-locked"`), strings.Index(row, hintFreeSentence); i < 0 || j < i {
		t.Errorf("the sentence is not inside the locked-hint row:\n%s", row)
	}
}

func TestPortalHintFree_NoSentenceWhereNothingIsDeducted(t *testing.T) {
	got := runHintFree(t, answerStory(t))
	// penalty 0 = Free play lane / tutorial / nothing left to open: no cost line, no sentence.
	for _, k := range []string{"free", "allOpen", "noHints"} {
		if strings.Contains(got[k], hintFreeSentence) {
			t.Errorf("%s: the sentence appears where no cost is shown:\n%s", k, got[k])
		}
	}
	if strings.Contains(got["free"], `class="pen"`) || strings.Contains(got["free"], "減点されます") {
		t.Errorf("free: a cost is shown at penalty 0 (the existing behaviour changed)")
	}
}
