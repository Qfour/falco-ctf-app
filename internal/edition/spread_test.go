package edition_test

// ADR-0056 D10 B7 and B8 (b), D3 (b), D12, amendment 10, D19 A4d-2c (V6 (b), V69, V4): the
// two rules that read what a render made. B7 is a check per seat (U2 gives every position
// of every seat a value of its own, so the pairs follow); the hand-made bundles give its
// exact boundary (K and K - 1), the renders show it on the renderer's own output, and the
// pairs of seats are compared in render_assign_test.go. A token is a maximal run of
// [A-Za-z0-9._:/-]; the hex values below are made-up numbers. Both rules take the bundles
// of one challenge (`[]*edition.Bundle`, the type ReadBundles gives).

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/answerformat"
	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// rdHexQ is one per-seat question of 2 attempts: K = 8 (amendment 29) and R x attempts = 20.
var rdHexQ = []catalog.Question{
	{ID: "hx", Format: answerformat.HexID, Params: answerformat.Params{Length: ip(12)}, Attempts: 2},
}

// rdHexDecoys is the decoys of rdHexSpec's answer slot: K of rdHexQ, max(4 x attempts, 8) = 8.
const rdHexDecoys = 8

func rdHex(i int) string { return fmt.Sprintf("%012x", i) }

// rdDecoySpread is B7 with no answers: the templates of this file declare no block, so B7 reads no
// answer and judges them by position, as before blocks (amendment 28 changes nothing for them).
func rdDecoySpread(cid string, spec *edition.Spec, qs []catalog.Question, tmpl []edition.BundleFile, bundles []*edition.Bundle) error {
	return edition.CheckDecoySpread(cid, spec, qs, tmpl, bundles, nil)
}

// rdHexSpec is the spec and the template that go with rdHexSeat: one answer slot `ans` of the
// question hx with rdHexDecoys decoys (ans-d1 .. ans-d8), a.txt with the answer on one line and
// each decoy on a line of its own.
func rdHexSpec(t *testing.T) (*edition.Spec, []edition.BundleFile) {
	t.Helper()
	spec := rdSpec(t, specDoc{
		version: "1", fixed: "{}",
		slots: []specSlot{{name: "ans", role: "answer", question: "hx", decoys: fmt.Sprint(rdHexDecoys)}},
	})
	var b strings.Builder
	b.WriteString("a={{ctf:ans}}\n")
	for j := 1; j <= rdHexDecoys; j++ {
		fmt.Fprintf(&b, "d%d={{ctf:ans-d%d}}\n", j-1, j)
	}
	return spec, []edition.BundleFile{{Name: "a.txt", Data: []byte(b.String())}}
}

// rdHexSeat is a seat's bundle of the challenge demoCID, one file, a.txt, in the layout of
// rdHexSpec's template.
func rdHexSeat(seat, answer string, decoys ...string) *edition.Bundle {
	var b strings.Builder
	fmt.Fprintf(&b, "a=%s\n", answer)
	for i, d := range decoys {
		fmt.Fprintf(&b, "d%d=%s\n", i, d)
	}
	return &edition.Bundle{Seat: seat, CID: demoCID, Files: []edition.BundleFile{{Name: "a.txt", Data: []byte(b.String())}}}
}

// rdHexRange is the hex values from, from+1, ..., from+n-1.
func rdHexRange(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = rdHex(from + i)
	}
	return out
}

// rdWideInput is the example with `decoys` decoys for every answer slot.
func rdWideInput(t *testing.T, decoys string, seats ...string) edition.RenderInput {
	t.Helper()
	d := rdDoc()
	for _, i := range []int{slotWho, slotWhere, slotTag, slotWhen} {
		d = d.with(i, func(s *specSlot) { s.decoys = decoys })
	}
	spec := rdSpec(t, d)
	in := rdInput(t, seats...)
	in.Spec, in.Template = spec, rdTemplate(spec)
	return in
}

func rdQIDs(err error) []string {
	set := map[string]struct{}{}
	for _, v := range rdViolations(err) {
		set[v.QID] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for q := range set {
		out = append(out, q)
	}
	slices.Sort(out)
	return out
}

// B7 to the unit: K = 8 distinct decoy tokens that fit pass, 7 do not. A decoy that does not
// fit (another token, capitals, glued to other bytes), and a decoy that repeats another, is
// not a decoy the participant has to try.
func TestCheckDecoySpread_KPassesAndKMinusOneDoesNot(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	// sevenAnd is 7 decoys that fit (rdHex(10) .. rdHex(16)) and last as the 8th.
	sevenAnd := func(last string) []string { return append(rdHexRange(10, rdHexDecoys-1), last) }
	cases := []struct {
		name string
		seat *edition.Bundle
		want bool // accepted
		have int  // the count the message gives, when it is refused
	}{
		{"8 decoys that fit (K)", rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...), true, 0},
		{"7 decoys fit, the 8th is not a hexid", rdHexSeat("seat-a", rdHex(1), sevenAnd("zz")...), false, 7},
		{"7 decoys fit, the 8th is in capitals", rdHexSeat("seat-a", rdHex(1), sevenAnd(strings.ToUpper(rdHex(0xabc)))...), false, 7},
		{"7 decoys fit, the 8th has a byte glued to it", rdHexSeat("seat-a", rdHex(1), sevenAnd("x"+rdHex(17)+"y")...), false, 7},
		{"8 decoys of which 2 are one value", rdHexSeat("seat-a", rdHex(1), sevenAnd(rdHex(10))...), false, 7},
		{"no decoy fits", rdHexSeat("seat-a", rdHex(1), "a", "b", "c", "d", "e", "f", "g", "h"), false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{c.seat})
			if c.want {
				if err != nil {
					t.Fatalf("CheckDecoySpread: %v", err)
				}
				return
			}
			specWantRules(t, err, "B7")
			vs := rdViolations(err)
			if len(vs) != 1 || vs[0].Seat != "seat-a" || vs[0].QID != "hx" || vs[0].CID != demoCID {
				t.Fatalf("violations = %+v, want one: seat-a, hx, %s", vs, demoCID)
			}
			if want := fmt.Sprintf("holds %d distinct decoy tokens", c.have); !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "K = 8") {
				t.Errorf("the message is %q, want it to say %q and K = 8", err.Error(), want)
			}
			for _, v := range []string{rdHex(1), rdHex(10), rdHex(11), rdHex(12)} {
				if strings.Contains(err.Error(), v) {
					t.Errorf("the message holds a value: %v", err)
				}
			}
		})
	}
}

// A decoy that holds the answer's token (of the same seat and question) is not a decoy: it is
// not counted towards K, and its position is a violation of its own. With K - 1 other decoys
// that is two violations, the position and the count; with more than K decoys it is the
// position alone.
func TestCheckDecoySpread_ADecoyThatIsTheAnswerIsNotACandidate(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	// 7 different decoys and one that is the answer (the 8th line, ans-d8).
	seat := rdHexSeat("seat-a", rdHex(1), append(rdHexRange(10, rdHexDecoys-1), rdHex(1))...)
	err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{seat})
	specWantRules(t, err, "B7")
	vs := rdViolations(err)
	if len(vs) != 2 {
		t.Fatalf("violations = %+v, want two: the decoy that is the answer, and 7 distinct decoys of K = 8", vs)
	}
	var position, count *edition.Violation
	for _, v := range vs {
		if v.Slot == "ans-d8" {
			position = v
		} else {
			count = v
		}
	}
	if position == nil || position.Seat != "seat-a" || position.QID != "hx" || position.File != "a.txt" ||
		!strings.Contains(position.Msg, "same token as the answer") {
		t.Errorf("the violation of the position is %+v, want seat-a, hx, slot ans-d8, a.txt, 'same token as the answer'", position)
	}
	if count == nil || !strings.Contains(count.Msg, "holds 7 distinct decoy tokens") {
		t.Errorf("the violation of the count is %+v, want 7 distinct decoy tokens", count)
	}
	if strings.Contains(err.Error(), rdHex(1)) || strings.Contains(err.Error(), rdHex(10)) {
		t.Errorf("the message holds a value: %v", err)
	}
	// The answer's value does not make a decoy count even when K others are there: rdDecoys (9)
	// decoys of a render, one of them the answer, are 8 candidates, K (8) or more, and the one
	// position is the violation.
	r := rdRender(t, rdInput(t, "seat-000"))
	rspec := rdSpec(t, rdDoc())
	own := rdBundle(t, r, "seat-000")
	v := rdValues(t, own)
	bad := rdWithValues(own, map[string]string{"who-d2": v["who"]})
	err = rdDecoySpread(demoCID, rspec, rdQuestions(), rdTemplate(rspec), []*edition.Bundle{bad})
	specWantRules(t, err, "B7")
	vs = rdViolations(err)
	if len(vs) != 1 || vs[0].Slot != "who-d2" || vs[0].QID != "q1" || !strings.Contains(vs[0].Msg, "same token as the answer") {
		t.Errorf("violations = %+v, want one: slot who-d2, q1, 'same token as the answer'", vs)
	}
	rdNoLeak(t, "a decoy that is the answer", err, rdSecretValues(r))
}

// Each seat is checked on its own: the seat that is short is named, the other is not, and one
// seat alone is checked too (the check does not need a pair).
func TestCheckDecoySpread_EverySeatIsChecked(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	ok := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...)
	short := rdHexSeat("seat-b", rdHex(2), append(rdHexRange(20, rdHexDecoys-1), "zz")...)
	err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{short, ok})
	if vs := rdViolations(err); len(vs) != 1 || vs[0].Seat != "seat-b" {
		t.Errorf("violations = %+v (err %v), want only seat-b", vs, err)
	}
	if err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{ok}); err != nil {
		t.Errorf("one seat that is fine: %v", err)
	}
	// Two seats that are fine: nothing is asked of the pair.
	two := rdHexSeat("seat-b", rdHex(2), rdHexRange(20, rdHexDecoys)...)
	if err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{ok, two}); err != nil {
		t.Errorf("two seats that are fine: %v", err)
	}
}

// A bundle that does not have the template's layout cannot be read by position: a
// violation, not a pass.
func TestCheckDecoySpread_ALayoutThatDiffersIsAViolation(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	moreTokens := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys+1)...)
	otherName := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...)
	otherName.Files[0].Name = "b.txt"
	for name, s := range map[string]*edition.Bundle{"another number of tokens": moreTokens, "another file name": otherName} {
		err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{s})
		specWantRules(t, err, "B7")
		if !strings.Contains(err.Error(), "layout") {
			t.Errorf("%s: the message does not say it is the layout: %v", name, err)
		}
	}
}

// What the rules cannot be run on is refused, not passed, under the name of the rule that was
// asked (B7 for CheckDecoySpread, B8 for CheckOutputSpace). A practice edition (the seat *, which
// is public) is not checked: the seat grammar refuses it. A bundle of another challenge than the
// one asked about is refused too, and so is a nil bundle.
func TestSpreadRules_RefuseWhatTheyCannotRunOn(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	a := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...)
	b := rdHexSeat("seat-b", rdHex(2), rdHexRange(20, rdHexDecoys)...)
	badSeat := rdHexSeat("Seat_B", rdHex(2), rdHexRange(20, rdHexDecoys)...)
	starSeat := rdHexSeat("*", rdHex(2), rdHexRange(20, rdHexDecoys)...)
	otherCID := rdHexSeat("seat-b", rdHex(2), rdHexRange(20, rdHexDecoys)...)
	otherCID.CID = "02-other"
	choiceOnly := []catalog.Question{{ID: "pick", Format: answerformat.ChoiceSet, Params: answerformat.Params{Choices: []string{"ca", "cb"}}, Attempts: 2}}
	badTemplate := []edition.BundleFile{{Name: "a.txt", Data: []byte("a={{ctf:}}\n")}}

	cases := []struct {
		name  string
		cid   string
		spec  *edition.Spec
		qs    []catalog.Question
		tmpl  []edition.BundleFile
		seats []*edition.Bundle
	}{
		{"no bundle", demoCID, spec, rdHexQ, tmpl, nil},
		{"a cid that is not a challenge id", "nope", spec, rdHexQ, tmpl, []*edition.Bundle{a, b}},
		{"no question that can vary per seat", demoCID, spec, choiceOnly, tmpl, []*edition.Bundle{a, b}},
		{"a seat outside the grammar", demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{a, badSeat}},
		{"the practice seat", demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{starSeat}},
		{"a seat twice", demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{a, a}},
		{"a bundle of another challenge", demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{a, otherCID}},
		{"a nil bundle", demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{a, nil}},
	}
	for _, c := range cases {
		for rule, run := range map[string]func() error{
			"B7": func() error { return rdDecoySpread(c.cid, c.spec, c.qs, c.tmpl, c.seats) },
			"B8": func() error { return edition.CheckOutputSpace(c.cid, c.qs, c.seats) },
		} {
			err := run()
			if err == nil {
				t.Errorf("%s (%s): accepted", c.name, rule)
				continue
			}
			if got := rules(err); len(got) != 1 || got[0] != rule {
				t.Errorf("%s (%s): rules = %v, want [%s] (the rule that could not run)", c.name, rule, got, rule)
			}
		}
	}
	// A bundle of another challenge names the bundle's challenge and says why.
	err := edition.CheckOutputSpace(demoCID, rdHexQ, []*edition.Bundle{a, otherCID})
	if vs := rdViolations(err); len(vs) != 1 || vs[0].CID != "02-other" || vs[0].Seat != "seat-b" || !strings.Contains(vs[0].Msg, "another challenge") {
		t.Errorf("violations = %+v (err %v), want one: seat-b of 02-other, 'another challenge'", vs, err)
	}
	// B7 alone: no spec, and a template with a mark outside the grammar.
	if err := rdDecoySpread(demoCID, nil, rdHexQ, tmpl, []*edition.Bundle{a}); err == nil {
		t.Error("a missing spec was accepted")
	}
	if err := rdDecoySpread(demoCID, spec, rdHexQ, badTemplate, []*edition.Bundle{a}); err == nil {
		t.Error("a template with a mark outside the grammar was accepted")
	}
}

// B8 (b) to the unit: R x attempts = 20 distinct tokens of the format pass, 19 do not. A
// token counts once, and only if it is in the question's normalised form.
func TestCheckOutputSpace_RTimesAttemptsAndOneLess(t *testing.T) {
	cases := []struct {
		name string
		seat *edition.Bundle
		want bool
		have int // the count the message gives, when it is refused
	}{
		{"the answer and 19 decoys: 20", rdHexSeat("seat-a", rdHex(1), rdHexRange(10, 19)...), true, 0},
		{"the answer and 18 decoys: 19", rdHexSeat("seat-a", rdHex(1), rdHexRange(10, 18)...), false, 19},
		{"25 lines, 19 distinct values", rdHexSeat("seat-a", rdHex(1), append(rdHexRange(10, 18), rdHexRange(10, 6)...)...), false, 19},
		{"20 values of which 2 are in capitals", rdHexSeat("seat-a", rdHex(1), append(rdHexRange(10, 17),
			strings.ToUpper(rdHex(0xa0)), strings.ToUpper(rdHex(0xa1)))...), false, 18},
		{"20 values of which 2 are of another length", rdHexSeat("seat-a", rdHex(1), append(rdHexRange(10, 17),
			rdHex(0xa0)+"0", rdHex(0xa1)[1:])...), false, 18},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := edition.CheckOutputSpace(demoCID, rdHexQ, []*edition.Bundle{c.seat})
			if c.want {
				if err != nil {
					t.Fatalf("CheckOutputSpace: %v", err)
				}
				return
			}
			specWantRules(t, err, "B8")
			vs := rdViolations(err)
			if len(vs) != 1 || vs[0].Seat != "seat-a" || vs[0].QID != "hx" || vs[0].CID != demoCID {
				t.Fatalf("violations = %+v, want one: seat-a, hx, %s", vs, demoCID)
			}
			if want := fmt.Sprintf("holds %d distinct tokens", c.have); !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "needs 20") {
				t.Errorf("the message is %q, want it to say %q and 'needs 20'", err.Error(), want)
			}
			if strings.Contains(err.Error(), rdHex(1)) || strings.Contains(err.Error(), rdHex(10)) {
				t.Errorf("the message holds a value: %v", err)
			}
		})
	}
	// Each seat is counted on its own: a seat that is short is named, the other is not.
	short := rdHexSeat("seat-b", rdHex(2), rdHexRange(100, 5)...)
	ok := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, 19)...)
	err := edition.CheckOutputSpace(demoCID, rdHexQ, []*edition.Bundle{ok, short})
	if vs := rdViolations(err); len(vs) != 1 || vs[0].Seat != "seat-b" {
		t.Errorf("violations = %+v (err %v), want only seat-b", vs, err)
	}
}

// B8 (b) on the renderer's output: with 19 decoys an answer slot gives 20 candidates, the least
// for 2 attempts; with 18 it gives 19, and the questions of a path, a hexid and a timestamp
// are short (a name has the labels and the hexids of the template to try as well, which the
// rule counts, as the attacker does).
func TestCheckOutputSpace_OnARender(t *testing.T) {
	seats := []string{"seat-a", "seat-b", "seat-c"}
	wide := rdRender(t, rdWideInput(t, "19", seats...))
	if err := edition.CheckOutputSpace(demoCID, rdQuestions(), wide.Bundles); err != nil {
		t.Errorf("19 decoys: %v", err)
	}
	narrow := rdRender(t, rdWideInput(t, "18", seats...))
	err := edition.CheckOutputSpace(demoCID, rdQuestions(), narrow.Bundles)
	specWantRules(t, err, "B8")
	if got := rdQIDs(err); !slices.Equal(got, []string{"q2", "q3", "q4"}) {
		t.Errorf("the questions that are short are %v, want q2, q3 and q4", got)
	}
	if got := len(rdViolations(err)); got != 3*3 {
		t.Errorf("%d violations, want 9 (3 seats x 3 questions)", got)
	}
	rdNoLeak(t, "B8 on a render", err, rdSecretValues(narrow))
}

// B7 on the renderer's output (V4, V69): every seat has its decoys and no two seats share a token
// at a position, for 8 seats and for 1 seat (the per-seat part is checked alone, the part
// between seats is empty).
func TestCheckDecoySpread_OnARender(t *testing.T) {
	r := rdRender(t, rdInput(t, rdSeatNames(8)...))
	spec := rdSpec(t, rdDoc())
	tmpl := rdTemplate(spec)
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, r.Bundles); err != nil {
		t.Fatalf("CheckDecoySpread on a render of 8 seats: %v", err)
	}
	one := rdRender(t, rdInput(t, "seat-a"))
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, one.Bundles); err != nil {
		t.Errorf("one seat: %v", err)
	}
}

// V69: the validator does not trust the renderer. A template that glues a byte to the mark of
// an answer or a decoy (E3 in the renderer) cannot be located by position, so the template is
// refused as a whole (stronger than the ADR's "K is short": see CheckDecoySpread). The bundles
// are the ones the unglued template renders: only the template is not trusted.
func TestCheckDecoySpread_ATemplateWithAGluedMarkIsAViolation(t *testing.T) {
	spec := rdSpec(t, rdDoc())
	tmpl := rdTemplate(spec)
	out := rdRender(t, rdInput(t, "seat-a", "seat-b"))
	for _, slot := range []string{"tag-d1", "tag"} {
		files := slices.Clone(tmpl)
		for i := range files {
			files[i].Data = []byte(strings.ReplaceAll(string(files[i].Data), "{{ctf:"+slot+"}}", "x{{ctf:"+slot+"}}y"))
		}
		err := rdDecoySpread(demoCID, spec, rdQuestions(), files, out.Bundles)
		specWantRules(t, err, "B7")
		if !strings.Contains(err.Error(), "token of its own") {
			t.Errorf("%s glued: the message is %v", slot, err)
		}
	}
	// A filler's mark may be glued: it is not located.
	files := slices.Clone(tmpl)
	for i := range files {
		files[i].Data = []byte(strings.ReplaceAll(string(files[i].Data), "{{ctf:other}}", "x{{ctf:other}}y"))
	}
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), files, out.Bundles); err != nil {
		t.Errorf("a glued filler mark made B7 red: %v", err)
	}
}

// V69: two seats that hold the same token at the position of a decoy, or of an answer, are a
// violation (the seat that comes second in byte order is named), while each seat alone is fine.
func TestCheckDecoySpread_TwoSeatsWithOneTokenAtAPositionAreAViolation(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	a := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...)
	for _, c := range []struct {
		name string
		b    *edition.Bundle
		slot string
	}{
		{"a decoy in common", rdHexSeat("seat-b", rdHex(2), append([]string{rdHex(10)}, rdHexRange(21, rdHexDecoys-1)...)...), "ans-d1"},
		{"the answer in common", rdHexSeat("seat-b", rdHex(1), rdHexRange(20, rdHexDecoys)...), "ans"},
	} {
		err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, []*edition.Bundle{c.b, a})
		specWantRules(t, err, "B7")
		vs := rdViolations(err)
		if len(vs) != 1 || vs[0].Seat != "seat-b" || vs[0].QID != "hx" || vs[0].Slot != c.slot || vs[0].File != "a.txt" {
			t.Errorf("%s: violations = %+v, want one: seat-b, hx, slot %s, file a.txt", c.name, vs, c.slot)
		}
		for _, v := range []string{rdHex(1), rdHex(10)} {
			if strings.Contains(err.Error(), v) {
				t.Errorf("%s: the message holds a value: %v", c.name, err)
			}
		}
	}
	// Each of the two alone is fine, and so are two that differ everywhere.
	b := rdHexSeat("seat-b", rdHex(2), rdHexRange(20, rdHexDecoys)...)
	for _, seats := range [][]*edition.Bundle{{a}, {b}, {a, b}} {
		if err := rdDecoySpread(demoCID, spec, rdHexQ, tmpl, seats); err != nil {
			t.Errorf("%d seats that differ everywhere: %v", len(seats), err)
		}
	}
}

// rdWithValues is a copy of a seat's bundle (a render's, one `slot=value` line each) with the
// value of some slots replaced: a bundle that the renderer did not make, as the validator may
// be given.
func rdWithValues(b *edition.Bundle, repl map[string]string) *edition.Bundle {
	out := &edition.Bundle{Seat: b.Seat, CID: b.CID}
	for _, f := range b.Files {
		lines := strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
		for i, ln := range lines {
			if k, _, ok := strings.Cut(ln, "="); ok {
				if v, hit := repl[k]; hit {
					lines[i] = k + "=" + v
				}
			}
		}
		out.Files = append(out.Files, edition.BundleFile{Name: f.Name, Data: []byte(strings.Join(lines, "\n") + "\n")})
	}
	return out
}

// rdSwapSeat is bundles with the bundle of the seat of s replaced by s.
func rdSwapSeat(bundles []*edition.Bundle, s *edition.Bundle) []*edition.Bundle {
	out := slices.Clone(bundles)
	for i := range out {
		if out[i].Seat == s.Seat {
			out[i] = s
		}
	}
	return out
}

// V69 and V4, on the renderer's own output: 8 seats pass; then ONE change that the renderer did
// not make (a decoy or an answer that another seat holds at the position) is a B7 violation that
// names the seat, the question, the slot and the file, and no value (the vocabulary of the name
// question is the sentinel, so a value in a message shows up).
func TestCheckDecoySpread_OneSharedTokenOnARenderIsRed(t *testing.T) {
	r := rdRender(t, rdInput(t, rdSeatNames(8)...))
	spec := rdSpec(t, rdDoc())
	tmpl := rdTemplate(spec)
	seats := r.Bundles
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, seats); err != nil {
		t.Fatalf("the render itself: %v", err)
	}
	first := rdValues(t, rdBundle(t, r, "seat-000"))
	changed := rdBundle(t, r, "seat-003")
	for _, c := range []struct{ name, slot, qid string }{
		{"a decoy of the name question", "who-d3", "q1"},
		{"the answer of the path question", "where", "q2"},
		{"a decoy of the hexid question", "tag-d5", "q3"},
		{"a decoy of the timestamp question", "when-d2", "q4"},
	} {
		t.Run(c.name, func(t *testing.T) {
			bad := rdWithValues(changed, map[string]string{c.slot: first[c.slot]})
			err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, rdSwapSeat(seats, bad))
			specWantRules(t, err, "B7")
			vs := rdViolations(err)
			if len(vs) != 1 || vs[0].Seat != "seat-003" || vs[0].QID != c.qid || vs[0].Slot != c.slot || vs[0].CID != demoCID || vs[0].File == "" {
				t.Fatalf("violations = %+v, want one: seat-003, %s, slot %s, a file", vs, c.qid, c.slot)
			}
			rdNoLeak(t, c.name, err, rdSecretValues(r))
		})
	}
}

// V69, V4: the per-seat part alone (one seat): K = 8 distinct decoys that fit pass and 7 do not,
// on a render. The decoys are made the same as one another, within the seat, so that no other
// seat is involved.
func TestCheckDecoySpread_OneSeatOnARenderKAndKMinusOne(t *testing.T) {
	r := rdRender(t, rdInput(t, "seat-000"))
	spec := rdSpec(t, rdDoc())
	tmpl := rdTemplate(spec)
	own := rdBundle(t, r, "seat-000")
	v := rdValues(t, own)
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, r.Bundles); err != nil {
		t.Fatalf("the render of one seat: %v", err)
	}
	// sameAs is the decoys who-d<from> .. who-d<rdDecoys> given the value of the decoy of. q1 has
	// 2 attempts, so K = max(4 x attempts, 8) = 8 (amendment 29), one less than rdDecoys.
	sameAs := func(from int, of string) map[string]string {
		m := map[string]string{}
		for j := from; j <= rdDecoys; j++ {
			m[fmt.Sprintf("who-d%d", j)] = v[of]
		}
		return m
	}
	// rdDecoys decoys of which 8 are different: K.
	eight := rdWithValues(own, sameAs(9, "who-d8"))
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, []*edition.Bundle{eight}); err != nil {
		t.Errorf("8 different decoys (K): %v", err)
	}
	// rdDecoys decoys of which 7 are different: K - 1.
	seven := rdWithValues(own, sameAs(8, "who-d7"))
	err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, []*edition.Bundle{seven})
	specWantRules(t, err, "B7")
	vs := rdViolations(err)
	if len(vs) != 1 || vs[0].Seat != "seat-000" || vs[0].QID != "q1" || !strings.Contains(vs[0].Msg, "holds 7 distinct decoy tokens") {
		t.Errorf("violations = %+v, want one: seat-000, q1, 7 distinct decoy tokens", vs)
	}
	rdNoLeak(t, "K - 1 on a render", err, rdSecretValues(r))
	// 7 different decoys and the answer's value as an 8th: still K - 1 candidates, and the
	// position that holds the answer is named.
	asDecoy := sameAs(9, "who-d7")
	asDecoy["who-d8"] = v["who"]
	answerAsDecoy := rdWithValues(own, asDecoy)
	err = rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, []*edition.Bundle{answerAsDecoy})
	specWantRules(t, err, "B7")
	if got := len(rdViolations(err)); got != 2 {
		t.Errorf("%d violations, want 2 (the decoy that is the answer, and the 7 candidates of K = 8): %v", got, err)
	}
}

// V4, V68: B7 is what the assignment is for. 100 seats rendered together (S = 200 = 2N) pass; the
// same 100 seats each drawn on its own (the assignment taken away) share a token at some
// position, and B7 is red on them.
func TestCheckDecoySpread_SeatsDrawnWithoutTheAssignmentAreRed(t *testing.T) {
	seats := rdSeatNames(100)
	spec := rdSpec(t, rdDoc())
	tmpl := rdTemplate(spec)
	together := rdRender(t, rdInput(t, seats...))
	if err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, together.Bundles); err != nil {
		t.Fatalf("100 seats rendered together: %v", err)
	}
	var alone []*edition.Bundle
	for _, seat := range seats {
		one := rdRender(t, rdInput(t, seat))
		alone = append(alone, one.Bundles...)
	}
	err := rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, alone)
	specWantRules(t, err, "B7")
	if !strings.Contains(err.Error(), "an earlier seat holds the same token") {
		t.Errorf("the message does not say that two seats hold one token: %v", err)
	}
	rdNoLeak(t, "seats drawn alone", err, rdSecretValues(together))
}

// V69: a practice edition (the seat *, rendered with the public key) is not checked by B7 or by
// B8 (b): both refuse it, each under its own rule (the caller, A4e, does not pass one), and
// neither passes it.
func TestSpreadRules_APracticeRenderIsNotChecked(t *testing.T) {
	spec := rdSpec(t, rdDoc())
	tmpl := rdTemplate(spec)
	p, err := edition.RenderPractice(demoCID, spec, rdQuestions(), tmpl)
	if err != nil {
		t.Fatalf("RenderPractice: %v", err)
	}
	if len(p.Bundles) != 1 || p.Bundles[0].Seat != edition.AnySeat {
		t.Fatalf("a practice render is %+v, want the one seat *", p.Bundles)
	}
	for rule, run := range map[string]func() error{
		"B7": func() error { return rdDecoySpread(demoCID, spec, rdQuestions(), tmpl, p.Bundles) },
		"B8": func() error { return edition.CheckOutputSpace(demoCID, rdQuestions(), p.Bundles) },
	} {
		err := run()
		if err == nil {
			t.Errorf("%s: a practice render was accepted", rule)
			continue
		}
		if got := rules(err); len(got) != 1 || got[0] != rule || !strings.Contains(err.Error(), "practice edition is not checked") {
			t.Errorf("%s: rules = %v, err = %v; want the refusal of the seat * under %s", rule, got, err, rule)
		}
	}
}

// The validator does not trust what it is given: a Spec made by hand (Version 1 and the slots of
// a parsed one, with no implied decoy, so nothing says where the decoys are), a mark of a slot
// that edition.yaml does not declare, and a question with no attempts (a floor of 0 passes
// anything) are refused.
func TestSpreadRules_RefuseInputsTheyCannotTrust(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	seats := []*edition.Bundle{rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...)}

	hand := &edition.Spec{Version: edition.SpecVersion, Fixed: spec.Fixed, Slots: spec.Slots}
	err := rdDecoySpread(demoCID, hand, rdHexQ, tmpl, seats)
	specWantRules(t, err, "B7")
	if !strings.Contains(err.Error(), "ParseSpec") {
		t.Errorf("a spec made by hand: %v", err)
	}

	undeclared := []edition.BundleFile{{Name: "a.txt", Data: append(slices.Clone(tmpl[0].Data), "z={{ctf:nope}}\n"...)}}
	err = rdDecoySpread(demoCID, spec, rdHexQ, undeclared, seats)
	specWantRules(t, err, "B7")
	if !strings.Contains(err.Error(), "does not declare") {
		t.Errorf("a mark of an undeclared slot: %v", err)
	}

	noAttempts := []catalog.Question{{ID: "hx", Format: answerformat.HexID, Params: answerformat.Params{Length: ip(12)}, Attempts: 0}}
	for rule, run := range map[string]func() error{
		"B7": func() error { return rdDecoySpread(demoCID, spec, noAttempts, tmpl, seats) },
		"B8": func() error { return edition.CheckOutputSpace(demoCID, noAttempts, seats) },
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "attempts") {
			t.Errorf("%s: a question with no attempts: %v", rule, err)
		}
	}
}

// Which seat is named when two share a token does not depend on the order the caller lists
// them in: the one that comes later in byte order is.
func TestCheckDecoySpread_TheLaterSeatInByteOrderIsNamedWhateverTheListOrder(t *testing.T) {
	spec, tmpl := rdHexSpec(t)
	a := rdHexSeat("seat-a", rdHex(1), rdHexRange(10, rdHexDecoys)...)
	b := rdHexSeat("seat-b", rdHex(1), rdHexRange(20, rdHexDecoys)...)
	for _, seats := range [][]*edition.Bundle{{a, b}, {b, a}} {
		vs := rdViolations(rdDecoySpread(demoCID, spec, rdHexQ, tmpl, seats))
		if len(vs) != 1 || vs[0].Seat != "seat-b" {
			t.Errorf("violations = %+v, want one, of seat-b, for the order %s, %s", vs, seats[0].Seat, seats[1].Seat)
		}
	}
}
