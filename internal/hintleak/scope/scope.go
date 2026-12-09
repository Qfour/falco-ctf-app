// Package scope is the ONE place where the inputs of internal/hintleak for a
// scope are assembled from the loaded catalog, journeys and rule excerpts
// (ADR-0026 D5-1; ADR-0056 D10 B5, stage A4c-1). It exists apart from
// internal/hintleak so that hintleak stays a pure function over text it is given
// (it imports no catalog) while the definition of "what is a hint and what is
// shown for free" has exactly one implementation:
//
//   - Hints = every journey hint text of the scope's challenges;
//   - Free  = what a participant is shown without paying: the briefing, each step
//     label and detail, the questions[] prompts of an investigate challenge, and
//     the DISPLAYED parts of rule.yaml (never tagline / bridge: the strict side of
//     D5-1), and the values of every card's shown fields (a challenge's name is its
//     card's title: a journey.yaml has no title, ADR-0057 V24);
//   - Targets are the caller's own (ADR-0026: every fixture file; ADR-0056 B5: the
//     files of a seat's bundle) and are passed in.
//
// The journey's rows are shown for free but are not Free (the strict side): the journey
// response carries the tagline and bridge of every ranked challenge, whatever its status,
// so a participant of the scope holds them all from the start, in no order.
// [JourneyRowHintLeaks] holds them (the bridge after the story's overlay) to the hints of every
// challenge of the seat, each hint minus what ITS challenge shows for free (ADR-0057 addendum 15
// (2), V20, widened by addendum 16 (3) to the tagline). A row's title is its card's title
// (ADR-0057 V24-b), which [CardHintLeaks] holds (addendum 21 (2)). The story's text
// (GET /api/story: the title, summary, the acts' title, intro and bridge, the epilogue) is shown
// for free and is not Free in the same way: [StoryTextHintLeaks] holds it to the same hints
// (ADR-0057 addendum 16, V21).
//
// The cards are free in every scope (ADR-0057 D4 boundary 2), so [CardHintLeaks] holds
// them to the same rule from the other side: a card's value carries no n-gram of a hint
// that the hint's challenge does not already show for free without the cards (fix A-M1).
//
// Import direction: scope imports hintleak and catalog; neither imports scope.
//
// Callers. The tests of internal/hintleak (content_test.go: the V5 / V6 scopes of
// the real tree; questionprompt_test.go: the in-memory V24 scopes) and, since
// ADR-0056 A4e-2, the event validator: internal/edition's CheckEvent (checkevent.go,
// hintInputs) hands [Assemble] the catalog it loaded for the event; B5 then holds the
// files of each seat's bundle to the Hints and Free it returns (CheckBundles). The
// event validator passes no cards, so [CardHintLeaks] is called by content_test.go
// only (every scope of the real tree, `make test`), and so are [JourneyRowHintLeaks] and
// [StoryTextHintLeaks] (the journey's rows and the story's text are the tree's, fixed by the pinned SHA and read by the same
// catalog.LoadHintInputs the validator and the scoreboard read; B5's targets are the files
// of the bundles, and B5 is not changed: ADR-0057 addendum 15 (4)). The source test of this package
// (V56) pins the callers, so that a caller is added on purpose.
package scope

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
)

// ruleItems turns the DISPLAYED parts of a parsed rule.yaml (what the Story
// tab's Falco Rule panel shows) into free items. Comments and unknown keys in
// the file are not shown, so they are not free.
func ruleItems(id string, ex catalog.FalcoRuleExcerpt) []hintleak.Item {
	var out []hintleak.Item
	add := func(what, text string) {
		out = append(out, hintleak.Item{Source: id + " rule.yaml " + what, Text: text})
	}
	for _, r := range ex.Rules {
		add("rule "+r.Name+" name", r.Name)
		add("rule "+r.Name+" desc", r.Desc)
		add("rule "+r.Name+" condition", r.Condition)
		add("rule "+r.Name+" output", r.Output)
		add("rule "+r.Name+" priority", r.Priority)
		for _, tag := range r.Tags {
			add("rule "+r.Name+" tag", tag)
		}
	}
	for _, m := range ex.Macros {
		add("macro "+m.Name+" name", m.Name)
		add("macro "+m.Name+" condition", m.Condition)
	}
	for _, l := range ex.Lists {
		add("list "+l.Name+" name", l.Name)
		for _, it := range l.Items {
			add("list "+l.Name+" item", it)
		}
	}
	return out
}

// A question prompt item's Source is "<challenge id> questions[<question id>].prompt".
// questionPromptSource builds it and IsQuestionPromptSource recognizes it from
// the same two pieces, so the producer and the counter cannot drift apart.
const (
	questionPromptMid = " questions["
	questionPromptEnd = "].prompt"
)

func questionPromptSource(id, qid string) string {
	return id + questionPromptMid + qid + questionPromptEnd
}

// IsQuestionPromptSource reports whether src is the Source of a question prompt
// item built by [Assemble].
func IsQuestionPromptSource(src string) bool {
	i := strings.Index(src, questionPromptMid)
	return i > 0 && strings.HasSuffix(src, questionPromptEnd) && len(src) > i+len(questionPromptMid)+len(questionPromptEnd)
}

// CountPromptItems counts the question prompt items that are really in free.
func CountPromptItems(free []hintleak.Item) int {
	n := 0
	for _, it := range free {
		if IsQuestionPromptSource(it.Source) {
			n++
		}
	}
	return n
}

// questionPromptItems turns the questions[] prompts of an investigate challenge's
// journey into free items (ADR-0056 D1, A1e). A prompt is shown to every
// participant before any hint is bought, exactly like a step label, so a hint
// that repeats a prompt's words is not a leak of the hint. It is a Free item and
// never a Target: the rule scans fixtures for hint-only n-grams, and a prompt is
// not a file the rule guards. Source names the challenge and the question id.
func questionPromptItems(id string, j catalog.Journey) []hintleak.Item {
	var out []hintleak.Item
	for _, q := range j.Questions {
		out = append(out, hintleak.Item{Source: questionPromptSource(id, q.ID), Text: q.Prompt})
	}
	return out
}

// cardItems turns the cards into free items (ADR-0057 D4 security boundary 2, S5c): the
// ATT&CK table shows every card to every participant without paying (ADR-0057 D7), so the
// VALUES of a card's shown fields are free: title, summary, and the Tactic and Technique id
// of attack.primary and attack.also. The bytes of the card file are not (a comment in it is
// shown to nobody), and nothing else of a card is a text. In the order of the challenge ids.
func cardItems(cards catalog.Cards) []hintleak.Item {
	ids := make([]string, 0, len(cards))
	for id := range cards {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []hintleak.Item
	for _, id := range ids {
		c := cards[id]
		add := func(what, text string) {
			out = append(out, hintleak.Item{Source: id + " card.yaml " + what, Text: text})
		}
		add("title", c.Title)
		add("summary", c.Summary)
		if c.Attack != nil {
			if p := c.Attack.Primary; p != nil {
				add("attack.primary.tactic", p.Tactic)
				add("attack.primary.techniqueId", p.TechniqueID)
			}
			for i, a := range c.Attack.Also {
				add(fmt.Sprintf("attack.also[%d].tactic", i+1), a.Tactic)
				add(fmt.Sprintf("attack.also[%d].techniqueId", i+1), a.TechniqueID)
			}
		}
	}
	return out
}

// unrankedTargets turns the hints and the steps of the unranked lane's journeys into
// targets (ADR-0057 D4 security boundary 3, S5c): an unranked challenge's hint or step must
// not carry a ranked challenge's hint, word for word (an n-gram of a ranked hint that is
// not shown for free). The lane opens after the ranked one is solved, so its texts are not
// free while the ranked hints are worth anything; what an n-gram check cannot see (the same
// way said in other words) is the R1 text review's.
func unrankedTargets(unranked []string, journeys catalog.Journeys) []hintleak.Item {
	var out []hintleak.Item
	for _, id := range unranked {
		j, ok := journeys[id]
		if !ok {
			continue
		}
		for i, h := range j.Hints {
			out = append(out, hintleak.Item{Source: fmt.Sprintf("%s (unranked) hints[%d]", id, i+1), Text: h.Text})
		}
		for i, st := range j.Steps {
			out = append(out,
				hintleak.Item{Source: fmt.Sprintf("%s (unranked) steps[%d].label", id, i+1), Text: st.Label},
				hintleak.Item{Source: fmt.Sprintf("%s (unranked) steps[%d].detail", id, i+1), Text: st.Detail})
		}
	}
	return out
}

// Assemble is the ONE place the D5-1 inputs of a scope are built from the
// loaded catalog, journeys and rule excerpts (production: the loader of the real
// tree; V24: an in-memory scope). wantPrompts is the number of questions the
// scope's investigate challenges declare. The number of prompt items in Free is
// NOT returned: [PromptCountProblem] counts in.Free itself.
//
// ids are the challenges whose hints are checked and whose journeys are free (a story's
// ranked lane, ADR-0057 D4 boundary 2). unranked are a story's unranked lane (nil for none):
// their journeys are NOT free, and their hints and steps are Targets next to fixtures
// (boundary 3). cards (nil for none) are free by their field values (boundary 2). cat and
// journeys must hold the challenges of both lists.
func Assemble(ids, unranked []string, cat catalog.Catalog, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts, cards catalog.Cards, fixtures []hintleak.Item) (in hintleak.Input, wantPrompts int) {
	in = hintleak.Input{Targets: append(append([]hintleak.Item(nil), fixtures...), unrankedTargets(unranked, journeys)...)}
	in.Free = append(in.Free, cardItems(cards)...)
	for _, id := range ids {
		if ch := cat[id]; ch.Type == catalog.TypeInvestigate && ch.Investigate != nil {
			wantPrompts += len(ch.Investigate.Questions)
		}
		in.Hints = append(in.Hints, hintItems(id, journeys)...)
		in.Free = append(in.Free, challengeFree(id, journeys, excerpts)...)
	}
	return in, wantPrompts
}

// hintItems are the hint texts of one challenge's journey (none when journeys has no journey
// for id).
func hintItems(id string, journeys catalog.Journeys) []hintleak.Item {
	var out []hintleak.Item
	for i, h := range journeys[id].Hints {
		out = append(out, hintleak.Item{Source: fmt.Sprintf("%s hints[%d]", id, i+1), Text: h.Text})
	}
	return out
}

// challengeFree is what ONE challenge shows without paying, cards aside: its journey's
// briefing, step label/detail and questions[] prompts (when journeys has its journey), and
// the displayed parts of its rule.yaml. tagline / bridge are deliberately NOT free
// (D5-1: the strict side). [Assemble] puts it in a scope's Free; [CardHintLeaks] holds the
// cards to it, one challenge at a time.
func challengeFree(id string, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts) []hintleak.Item {
	var out []hintleak.Item
	if j, ok := journeys[id]; ok {
		out = append(out, hintleak.Item{Source: id + " briefing", Text: j.Briefing})
		for i, st := range j.Steps {
			out = append(out,
				hintleak.Item{Source: fmt.Sprintf("%s steps[%d].label", id, i+1), Text: st.Label},
				hintleak.Item{Source: fmt.Sprintf("%s steps[%d].detail", id, i+1), Text: st.Detail})
		}
		out = append(out, questionPromptItems(id, j)...)
	}
	return append(out, ruleItems(id, excerpts[id])...)
}

// CardHintLeaks is the check that keeps a card from being a way around the n-gram rule
// (ADR-0057 D4 security boundary 2, fix A-M1). [Assemble] counts the values of every card's
// shown fields as free in every scope; without this check a card could carry a hint's
// words, and the same words in a fixture would then pass. So: no value of a card's shown
// fields (the items of cardItems, the same definition that makes them free) may carry an
// n-gram of a challenge's hint (the rule of [hintleak.Check]: the same n and the same
// normalisation) that the challenge does not show for free WITHOUT the cards
// ([challengeFree]: its briefing, steps, prompts and rule.yaml; another challenge's free
// text does not count). A card may repeat what is already free; it may not make free what
// only a hint says.
//
// It runs [hintleak.Check] once per challenge of ids and unranked that has a hint, with
// Hints = that challenge's hints, Free = challengeFree of that challenge and Targets = the
// card items. The violations are merged by (card item, n-gram) and sorted. cards empty: no
// card is shown, so none can leak (nil, nil). An error of Check (a hidden rune in a hint or
// in a card value, text that is not UTF-8) is returned.
func CardHintLeaks(ids, unranked []string, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts, cards catalog.Cards) ([]hintleak.Violation, error) {
	targets := cardItems(cards)
	if len(targets) == 0 {
		return nil, nil
	}
	all := append(append([]string(nil), ids...), unranked...)
	return heldToOwnHints(all, journeys, excerpts, func(string) []hintleak.Item { return targets }, "cards")
}

// rowItems is the text of one challenge's journey row as targets: the tagline and the bridge
// (an empty value is no item; none when journeys has no journey for id). A row's title is its
// card's title (ADR-0057 V24-b), which CardHintLeaks holds in every scope; a journey.yaml has
// no title (V24-a). The journeys are the shown ones, with the story's overlay applied
// (catalog.LoadHintInputs, inherited entries included), so the bridge is the one the portal
// shows.
func rowItems(id string, journeys catalog.Journeys) []hintleak.Item {
	j := journeys[id]
	var out []hintleak.Item
	for _, f := range []struct{ what, text string }{{"tagline", j.Tagline}, {"bridge", j.Bridge}} {
		if f.text != "" {
			out = append(out, hintleak.Item{Source: id + " " + f.what, Text: f.text})
		}
	}
	return out
}

// JourneyRowItems is the text the journey's rows of ids (a story's ranked lane) return
// whatever the status, as targets: [rowItems] of each id, in the order of ids. The journey's
// closed table (internal/scoreboard/api/journeyrow_table_test.go) holds it to the rows the
// journey response builds.
func JourneyRowItems(ids []string, journeys catalog.Journeys) []hintleak.Item {
	var out []hintleak.Item
	for _, id := range ids {
		out = append(out, rowItems(id, journeys)...)
	}
	return out
}

// JourneyRowHintLeaks is ADR-0057 addendum 15 (2), V20, widened by addendum 16 (3) to the
// tagline. The journey response carries the tagline and the bridge of every ranked challenge
// whatever its status (solved, current, locked): the portal shows the tagline under the
// challenge's name (its card's title), and the bridge as the lead-in above the next challenge's
// briefing, in the "continue from" panel and in the banner when the challenge is solved. So a
// participant of the scope holds every ranked row's text from the start, in no order. That
// text is in neither Free nor Targets of [Assemble]: it is not free (D5-1: the strict side, so
// a hint's words in a tagline or a bridge cannot make a fixture pass), and without this check it
// is not held to the hints either.
//
// So, like [CardHintLeaks] with another set of targets: the targets are [JourneyRowItems] of
// ids, as journeys shows them after the overlay. They may not carry an n-gram of a hint of any
// challenge of ids and unranked that the hint's challenge does not show for free
// ([challengeFree]: briefing, steps, prompts, rule.yaml). Never free: a row's text (the hint's
// own challenge's tagline included), the free text of a challenge other than the hint's (the
// row's own challenge included: otherwise a hint's words written in another challenge's
// briefing or step would let a row through) and a card. The rows of the unranked lane are no
// targets (addendum 15 (3), addendum 16 (3): their text is returned only after the lane opens,
// when the ranked lane no longer moves).
//
// It runs [hintleak.Check] once per challenge of ids and unranked that has a hint. The result
// does not depend on the order of ids. checked is the number of texts held: the number of
// targets when some challenge of ids or unranked has a hint, else 0 (a caller can tell "no
// text" from "no leak"). No text: (nil, 0, nil). An error of Check (a hidden rune in a hint or
// in a row's text, text that is not UTF-8) is returned.
func JourneyRowHintLeaks(ids, unranked []string, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts) (vs []hintleak.Violation, checked int, err error) {
	return heldToSeatHints(ids, unranked, journeys, excerpts, JourneyRowItems(ids, journeys), "the journey's rows")
}

// StoryTextItems is the text of a story that GET /api/story returns whatever the progress
// (ADR-0057 addendum 16 (2)), as targets: the story's title and summary, the title, intro and
// bridge of every act (in the order of the acts; an act taken with from: and the prologue
// included, their text being the story's own, addendum 2), and the epilogue's title and
// text. An empty value is no item. def is the story.yaml of the pinned story (catalog.Scored's
// StoryDef); nil (no story) is no item.
func StoryTextItems(def *catalog.StoryDef) []hintleak.Item {
	if def == nil {
		return nil
	}
	var out []hintleak.Item
	add := func(src, text string) {
		if text != "" {
			out = append(out, hintleak.Item{Source: src, Text: text})
		}
	}
	add("story title", def.Title)
	add("story summary", def.Summary)
	for _, a := range def.Acts {
		add("act "+a.ID+" title", a.Title)
		add("act "+a.ID+" intro", a.Intro)
		add("act "+a.ID+" bridge", a.Bridge)
	}
	if e := def.Epilogue; e != nil {
		add("epilogue title", e.Title)
		add("epilogue text", e.Text)
	}
	return out
}

// StoryTextHintLeaks is ADR-0057 addendum 16, V21. GET /api/story builds its body once at
// start-up and returns it to everyone: the story's text ([StoryTextItems]) is shown without
// paying, from the start, whatever the progress (the portal holds the epilogue back until the
// ranked lane is done; the API does not). The story's text is in neither Free nor Targets of
// [Assemble]: it is not free (addendum 16 (5): a hint's words in an act's intro cannot make a
// fixture pass, and the text is checked here), and without this check it is not held to the
// hints either.
//
// So, like [JourneyRowHintLeaks] with another set of targets: the targets are the items of
// StoryTextItems(def), and nothing else (the journey's rows are V20's, the cards
// [CardHintLeaks]'s: each shown text is held once). They may not carry an n-gram of a hint of
// any challenge of ids and unranked (the seat; a challenge outside the seat cannot be bought
// in the deployment, addendum 16 (4)) that the hint's challenge does not show for free
// ([challengeFree]). Never free: the story's text itself, the free text of a challenge other
// than the hint's, and a card.
//
// The result does not depend on the order of ids or of the acts. checked is the number of
// texts held: the number of targets when some challenge of ids or unranked has a hint, else 0.
// def nil, or a story with no text: (nil, 0, nil). An error of Check (a hidden rune in a hint
// or in the story's text, text that is not UTF-8) is returned.
func StoryTextHintLeaks(ids, unranked []string, def *catalog.StoryDef, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts) (vs []hintleak.Violation, checked int, err error) {
	return heldToSeatHints(ids, unranked, journeys, excerpts, StoryTextItems(def), "the story's text")
}

// heldToSeatHints holds targets to the hints of the seat (ids, the ranked lane, and unranked),
// each hint minus what its own challenge shows for free ([heldToOwnHints]): the shared body of
// [JourneyRowHintLeaks] (V20) and [StoryTextHintLeaks] (V21), which call it with sets of targets
// that do not overlap. checked is len(targets) when some challenge of the seat has a hint,
// else 0. No target: (nil, 0, nil).
func heldToSeatHints(ids, unranked []string, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts, targets []hintleak.Item, what string) (vs []hintleak.Violation, checked int, err error) {
	if len(targets) == 0 {
		return nil, 0, nil
	}
	all := append(append([]string(nil), ids...), unranked...)
	for _, id := range all {
		if len(hintItems(id, journeys)) > 0 {
			checked = len(targets)
			break
		}
	}
	vs, err = heldToOwnHints(all, journeys, excerpts, func(string) []hintleak.Item { return targets }, what)
	return vs, checked, err
}

// heldToOwnHints runs [hintleak.Check] once per challenge of ids that has a hint and a target,
// with Hints = that challenge's hints, Free = [challengeFree] of that challenge alone and
// Targets = targets(id). The violations are merged by (target item, n-gram) and sorted. what
// names the targets in an error of Check.
func heldToOwnHints(ids []string, journeys catalog.Journeys, excerpts catalog.FalcoRuleExcerpts, targets func(id string) []hintleak.Item, what string) ([]hintleak.Violation, error) {
	type key struct{ target, gram string }
	merged := map[key][]string{}
	for _, id := range ids {
		hints, tgt := hintItems(id, journeys), targets(id)
		if len(hints) == 0 || len(tgt) == 0 {
			continue
		}
		vs, err := hintleak.Check(hintleak.Input{Hints: hints, Free: challengeFree(id, journeys, excerpts), Targets: tgt})
		if err != nil {
			return nil, fmt.Errorf("%s against the hints of %s: %w", what, id, err)
		}
		for _, v := range vs {
			k := key{v.Target, v.Gram}
			merged[k] = append(merged[k], v.HintSources...)
		}
	}
	out := make([]hintleak.Violation, 0, len(merged))
	for k, srcs := range merged {
		slices.Sort(srcs)
		out = append(out, hintleak.Violation{Target: k.target, Gram: k.gram, HintSources: slices.Compact(srcs)})
	}
	slices.SortFunc(out, func(a, b hintleak.Violation) int {
		if a.Target != b.Target {
			return strings.Compare(a.Target, b.Target)
		}
		return strings.Compare(a.Gram, b.Gram)
	})
	return out, nil
}

// PromptCountProblem is ADR-0056 V24's count check: the prompt items in free
// equal wantPrompts, the number of questions the scope's investigate challenges
// declare (the second result of [Assemble]). "Challenges ask questions but no
// prompt reached Free" (0 of N) fails; a scope with no investigate challenge has
// 0 and 0, which passes. name only labels the message.
func PromptCountProblem(name string, free []hintleak.Item, wantPrompts int) error {
	if got := CountPromptItems(free); wantPrompts != got {
		return fmt.Errorf("scope %s: %d question prompt item(s) in Free, but its investigate challenges declare %d question(s)", name, got, wantPrompts)
	}
	return nil
}
