package edition

// cluekind.go is E2's (e8) (ADR-0056 amendment 34, A7-x PR 4f, with the conditions of its R1 and
// its review): the kind of the words of a clue column. A clue column holds an identifier with no
// order and no size (a random hex id, a name), so that the order, the spacing, the extremes or the
// kind of its words say nothing of which is the answer's. For each block and each clue column of it
// (E2 (e3)), the K+1 words at that column on the block's clue lines (the answer's and its decoys',
// E2 (e2)) are held to these checks, in this order (one violation a column, the first it breaks):
//
//   - (1) a time: no word holds a time or a date (holdsTimeOrDate): a run of 4 digits followed by
//     YYYY-MM-DD or YYYY/MM/DD's separators and runs of 2 digits (every spelling of RFC 3339 holds
//     one), a run of 1 or 2 digits followed by ":" and a run of exactly 2 digits (H:MM, which
//     RFC 3339's time and offset hold too), or a run of exactly 8 digits followed by T (or t) and a
//     run of 2 digits or more (ISO 8601's basic form, 20261021T172059Z). A run of digits is a whole
//     run: "the boundary is not a digit" on both sides (112:34 and 12:345 are not a time). Any
//     digits count (25:99 is a time, the wider side);
//   - a column of fewer than 2 words is refused (it cannot be one of K+1 >= 2: defensive);
//   - a column all of whose words are IPv4 addresses is held to the checks of an address column
//     (clueaddress.go) in place of the ones below; a column that holds an IPv4 address among words
//     that are not is refused (partAddressFault, fix F-M2: kinds of mixed words), and so is one
//     some of whose words, not all, are IPv6 addresses or carry a port (partEndpointFault);
//   - an empty variable part (variableParts: the words without the longest prefix all of them
//     share, then without the longest suffix all of the rests share; a word that is that prefix
//     and suffix alone, as in a column of one word repeated) is refused: the words do not differ;
//   - (2) a number: half of the variable parts or more (2 x numbers >= K+1) are decimal numbers
//     (isDecimalNumber: digits and the separators ._:/- holding a digit, then 0 to 3 ASCII letters,
//     a unit; a letter followed by anything but letters makes it no number, so an exponent, 1e5 or
//     2.5E-3, is none);
//   - (3) a stepped hex id: every variable part is hex digits (upper or lower case), and the
//     shortest is under 8 digits, or, read as integers, they are evenly spaced (stepped: sorted,
//     every difference the same; fewer than 3 are), or they are once one of them is left out
//     (leave-one-out: the decoys stepped and the answer off the step; so a column of fewer than 4
//     words is refused, which K >= 4 never makes);
//   - (3') a repeated step (amendment 36, A7-x PR 4g), of a column that (3) passes: the variable
//     parts read as integers, two different pairs of them (any two words, not only neighbours) are
//     the same positive distance apart (repeatedStep: {a, b} and {c, d} with b - a = d - c > 0;
//     so three words evenly spaced, a, a+d, a+2d, are refused: {a, a+d} and {a+d, a+2d}); or two
//     different pairs of variable parts of one length differ digit by digit (mod 16) in the same
//     way, either way round (repeatedDigitStep: a stair written digit by digit, whose integers
//     carry and so are not evenly spaced). It is a function of the column alone: it takes no answer
//     and no rank (security-engineer's condition, 2026-12-01). A column of random hex ids of m
//     digits is refused by chance about 2.2e4 x 3 x 16^-m of the time (about 1e-5 for m = 8);
//   - (4) the kind (clueKind: a number, else hex digits, else other): with the question
//     (CheckClueGroups, called beside CheckBlocksAndClues: mixedKindsFault), a column of two kinds
//     or more is refused, whichever kind the answer is of (amendment 37, the CTO's decision of
//     2026-12-02, which narrowed the MED of security's review of the diff of PR 710: 19 names and 2
//     hex ids, the answer one of these, is found in 2 tries; but a public bound on the answer's
//     kind tells a reader which kind to leave out too). One kind narrows nothing, and is not
//     asked. Here, with no question (CheckBlocksAndClues, which blockSpreadOf calls alone too),
//     the floor stays: the answer's variable part is of a kind no other word of the column is of,
//     as one number among hex ids, one hex word among names, or one name among numbers.
//
// What it does not see (D12 (v1), (v6), the content's R1): ids with a time in them (UUIDv7, ULID,
// ObjectId), an outlier of rank (the one value far from the others), an order of the names other
// than the bytes' (their length, their meaning), an answer that stands out by its meaning (a name
// of another family, another TLD), and a bias of the answer's rank (the answer often at an end or
// in the middle: one edition cannot tell it from chance; the values are drawn uniformly by the
// tool of amendment 36 (4h), and the content's review of an event's edition holds that they are
// its output).
//
// It is pure (a function of the words; no file, no clock, no randomness), as E2 is: the renderer
// and `edition check` both call it. A message names the rule and the check, never a word.

import (
	"math/big"
	"slices"
)

// The texts of (e8)'s refusals of a clue column, one per check (msgClueKindMixedKinds is (4) with
// the question, CheckClueGroups's).
const (
	msgClueKindFew        = "a clue column of the block has fewer than two words (E2 (e8): its words are told apart by kind, which one word cannot be)"
	msgClueKindNoAnswer   = "the answer's clue line is not a line of the clue column of the block (E2 (e8): the column is not looked at without it, fail-closed)"
	msgClueKindTime       = "a word of a clue column of the block holds a time or a date (E2 (e8) (1): a clue column holds identifiers with no order, and a time orders the lines)"
	msgClueKindEmpty      = "the words of a clue column of the block do not differ in a part of their own (a word is the prefix and the suffix that all of them share, or every word is one word; E2 (e8))"
	msgClueKindNumber     = "half or more of the variable parts of a clue column of the block (the words without the prefix and the suffix all of them share) are decimal numbers (E2 (e8) (2): a clue column holds identifiers with no order or size)"
	msgClueKindShortHex   = "the variable parts of a clue column of the block are all hex digits and the shortest has fewer than 8 (E2 (e8) (3): a short hex id is a counter)"
	msgClueKindSteppedHex = "the variable parts of a clue column of the block are all hex digits and, read as integers, evenly spaced (E2 (e8) (3): a stepped id orders the lines)"
	msgClueKindStepButOne = "the variable parts of a clue column of the block are all hex digits and, read as integers, evenly spaced once one of them is left out (E2 (e8) (3): the decoys on a step and the answer off it)"
	msgClueKindSameStep   = "the variable parts of a clue column of the block are all hex digits and, read as integers, two pairs of them are the same distance apart (E2 (e8) (3'), the step of the integers: a stair or siblings among the words orders the lines)"
	msgClueKindSameDigits = "the variable parts of a clue column of the block are all hex digits and two pairs of them of one length differ digit by digit (mod 16) in the same way (E2 (e8) (3'), the step of the digits: a stair written digit by digit orders the lines)"
	msgClueKindAnswerKind = "the answer's word in a clue column of the block is of a kind (a number, hex digits, or other) that no other word of the column is of (E2 (e8) (4): the kind alone would tell the answer)"
	msgClueKindMixedKinds = "the variable parts of a clue column of the block are of two kinds or more (a number, hex digits, or other) (E2 (e8) (4), amendment 37: a kind of a public rule tells the side of the answer, so a clue column is of one kind)"
)

// clueColumnWords is the words at clue column col on the clue lines of block bc, in the order of
// bc.lines (so the answer's is the bc.f.answer-th), or false when one of them is not a literal (a
// mark, or no word at that index: (e4) refuses it).
func clueColumnWords(bc *blockClue, col int) ([]string, bool) {
	words := make([]string, 0, len(bc.lines))
	for _, l := range bc.lines {
		if col >= len(l.toks) || len(l.toks[col].slots) > 0 {
			return nil, false
		}
		words = append(words, string(l.toks[col].lit))
	}
	return words, true
}

// checkClueKinds is (e8) for the clue columns of one block: for each clue column (bc.cols), the
// words at it on the block's clue lines (clueColumnWords), held by clueColumnFault with the index of
// the answer's and the number of the block's clue columns. A column that is not all literals is not
// looked at: (e4) refuses it. One violation a column; it names the file of the answer's clue line
// and the block (flag's), no line and no word.
func checkClueKinds(bc *blockClue, flag func(string, fileLine)) {
	at := fileLine{bc.lines[bc.f.answer].at.file, 0}
	for _, col := range bc.cols {
		words, ok := clueColumnWords(bc, col)
		if !ok {
			continue
		}
		if msg := clueColumnFault(words, bc.f.answer, len(bc.cols)); msg != "" {
			flag(msg, at)
		}
	}
}

// clueColumnFault is the text of (e8)'s refusal of the words of one clue column (answer: the index
// of the answer's; clues: the number of the clue columns of its block), or "", in the order of the
// header.
func clueColumnFault(words []string, answer, clues int) string {
	for _, w := range words {
		if holdsTimeOrDate(w) {
			return msgClueKindTime
		}
	}
	switch {
	case len(words) < 2:
		return msgClueKindFew
	case answer < 0 || answer >= len(words):
		return msgClueKindNoAnswer
	}
	if isAddress, msg := addressColumnFault(words, clues); isAddress {
		return msg
	}
	if msg := partAddressFault(words); msg != "" {
		return msg
	}
	if msg := partEndpointFault(words); msg != "" {
		return msg
	}
	vars := variableParts(words)
	numbers := 0
	for _, v := range vars {
		if v == "" {
			return msgClueKindEmpty
		}
		if isDecimalNumber(v) {
			numbers++
		}
	}
	if 2*numbers >= len(vars) {
		return msgClueKindNumber
	}
	if msg := hexColumnFault(vars); msg != "" {
		return msg
	}
	return answerKindFault(vars, answer)
}

// isDigit reports whether b is an ASCII decimal digit.
func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// isASCIILetter reports whether b is an ASCII letter.
func isASCIILetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

// holdsTimeOrDate reports whether w holds a date (a run of 4 digits, then - or /, 2 digits, - or /,
// 2 digits, the run of each of exactly that length), a time (a run of 1 or 2 digits, then ":" and a
// run of exactly 2 digits), or ISO 8601's basic form (a run of exactly 8 digits, then T or t and a
// run of 2 digits or more): (e8) (1). A run is all the digits between two bytes that are no digit
// (or an end of w).
func holdsTimeOrDate(w string) bool {
	// run is the length of the run of digits from i (0 when w[i] is no digit or i is past the end).
	run := func(i int) int {
		j := i
		for j < len(w) && isDigit(w[j]) {
			j++
		}
		return j - i
	}
	sep := func(i int) bool { return i < len(w) && (w[i] == '-' || w[i] == '/') }
	for i := 0; i < len(w); i++ {
		if !isDigit(w[i]) || (i > 0 && isDigit(w[i-1])) {
			continue
		}
		n := run(i)
		j := i + n
		switch {
		case n == 4 && sep(j) && run(j+1) == 2 && sep(j+3) && run(j+4) == 2:
			return true
		case (n == 1 || n == 2) && j < len(w) && w[j] == ':' && run(j+1) == 2:
			return true
		case n == 8 && j < len(w) && (w[j] == 'T' || w[j] == 't') && run(j+1) >= 2:
			return true
		}
	}
	return false
}

// variableParts is the words without the longest prefix that all of them share, then without the
// longest suffix that all of what is left shares (the two never overlap). words is not empty.
func variableParts(words []string) []string {
	prefix := words[0]
	for _, w := range words[1:] {
		n := 0
		for n < len(prefix) && n < len(w) && prefix[n] == w[n] {
			n++
		}
		prefix = prefix[:n]
	}
	rest := make([]string, len(words))
	for i, w := range words {
		rest[i] = w[len(prefix):]
	}
	suffix := rest[0]
	for _, r := range rest[1:] {
		n := 0
		for n < len(suffix) && n < len(r) && suffix[len(suffix)-1-n] == r[len(r)-1-n] {
			n++
		}
		suffix = suffix[len(suffix)-n:]
	}
	out := make([]string, len(rest))
	for i, r := range rest {
		out[i] = r[:len(r)-len(suffix)]
	}
	return out
}

// isDecimalNumber reports whether v is a decimal number of (e8) (2): bytes of 0-9 and ._:/- that
// hold a digit, then at most 3 ASCII letters (a unit) and nothing after them. An exponent (a letter
// followed by a digit or a sign) is no number. The empty v is one (clueColumnFault refuses an empty
// variable part before it counts).
func isDecimalNumber(v string) bool {
	if v == "" {
		return true
	}
	i := 0
	digit := false
	for ; i < len(v) && !isASCIILetter(v[i]); i++ {
		switch {
		case isDigit(v[i]):
			digit = true
		case v[i] == '.' || v[i] == '_' || v[i] == ':' || v[i] == '/' || v[i] == '-':
		default:
			return false
		}
	}
	if !digit || len(v)-i > 3 {
		return false
	}
	for ; i < len(v); i++ {
		if !isASCIILetter(v[i]) {
			return false
		}
	}
	return true
}

// isHexDigits reports whether v is hex digits of either case, one at least.
func isHexDigits(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !isDigit(b) && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
			return false
		}
	}
	return true
}

// hexColumnFault is (e8) (3) and (3') for the variable parts of a column: "" unless all of them are
// hex digits; then the refusal when the shortest is under 8 digits, when, as integers, they are
// evenly spaced, or when they are once one of them is left out ((3)); then when two pairs of them
// are the same distance apart as integers (repeatedStep), or differ digit by digit in the same way
// (repeatedDigitStep) ((3')).
func hexColumnFault(vars []string) string {
	for _, v := range vars {
		if !isHexDigits(v) {
			return ""
		}
	}
	vals := make([]*big.Int, 0, len(vars))
	for _, v := range vars {
		if len(v) < 8 {
			return msgClueKindShortHex
		}
		x, ok := new(big.Int).SetString(v, 16)
		if !ok {
			// A run of 8 or more hex digits always parses; refused all the same (fail-closed).
			return msgClueKindShortHex
		}
		vals = append(vals, x)
	}
	slices.SortFunc(vals, func(a, b *big.Int) int { return a.Cmp(b) })
	if evenlySpaced(vals) {
		return msgClueKindSteppedHex
	}
	for i := range vals {
		rest := append(slices.Clone(vals[:i]), vals[i+1:]...)
		if evenlySpaced(rest) {
			return msgClueKindStepButOne
		}
	}
	if repeatedStep(vals) {
		return msgClueKindSameStep
	}
	if repeatedDigitStep(vars) {
		return msgClueKindSameDigits
	}
	return ""
}

// repeatedStep reports whether two different pairs of the integers are the same positive distance
// apart: {a, b} and {c, d} with |b - a| = |d - c| > 0, over every pair (not only neighbours; the
// two pairs may share a word, so three evenly spaced integers are a repeated step). A distance of 0
// (equal integers) is not counted; an integer twice and a third make two pairs one distance apart
// (the wider side).
func repeatedStep(vals []*big.Int) bool {
	seen := make(map[string]bool, len(vals)*(len(vals)-1)/2)
	d := new(big.Int)
	for i := range vals {
		for j := i + 1; j < len(vals); j++ {
			d.Sub(vals[j], vals[i])
			if d.Sign() == 0 {
				continue
			}
			key := new(big.Int).Abs(d).Text(16)
			if seen[key] {
				return true
			}
			seen[key] = true
		}
	}
	return false
}

// repeatedDigitStep reports whether two different pairs of the hex strings of one length differ
// digit by digit in the same way: the differences (mod 16) of their digits, position by position,
// are one sequence, read either way round (a pair {a, b} is the sequence of b - a or of a - b; the
// key is the lesser of the two, byte by byte). Upper and lower case are one digit. A pair of one
// word twice is no step (as repeatedStep). Every string is hex digits (hexColumnFault holds it).
func repeatedDigitStep(vars []string) bool {
	seen := make(map[string]bool)
	for i := range vars {
		for j := i + 1; j < len(vars); j++ {
			a, b := vars[i], vars[j]
			if len(a) != len(b) {
				continue
			}
			fwd := make([]byte, len(a))
			back := make([]byte, len(a))
			zero := true
			for k := 0; k < len(a); k++ {
				x := (hexDigitValue(b[k]) - hexDigitValue(a[k]) + 16) % 16
				fwd[k] = x
				back[k] = (16 - x) % 16
				if x != 0 {
					zero = false
				}
			}
			if zero {
				continue
			}
			key := string(fwd)
			if string(back) < key {
				key = string(back)
			}
			if seen[key] {
				return true
			}
			seen[key] = true
		}
	}
	return false
}

// hexDigitValue is the value of the hex digit c (0-9, a-f, A-F), 0 to 15; c is a hex digit.
func hexDigitValue(c byte) byte {
	switch {
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return c - '0'
}

// evenlySpaced reports whether the sorted integers have one difference between each two next to
// each other. Fewer than 3 are (any two are evenly spaced: the wider side).
func evenlySpaced(sorted []*big.Int) bool {
	if len(sorted) < 3 {
		return true
	}
	step := new(big.Int).Sub(sorted[1], sorted[0])
	d := new(big.Int)
	for i := 2; i < len(sorted); i++ {
		if d.Sub(sorted[i], sorted[i-1]).Cmp(step) != 0 {
			return false
		}
	}
	return true
}

// The kinds of a variable part ((e8) (4)).
const (
	clueKindOther = iota
	clueKindNumber
	clueKindHex
)

// clueKind is the kind of a variable part: a decimal number (isDecimalNumber, first: digits alone
// are a number, not hex), else hex digits, else other.
func clueKind(v string) int {
	switch {
	case isDecimalNumber(v):
		return clueKindNumber
	case isHexDigits(v):
		return clueKindHex
	}
	return clueKindOther
}

// answerKindFault is (e8) (4): the refusal when the answer's variable part (vars[answer]) is of a
// kind that no other variable part is of, or "".
func answerKindFault(vars []string, answer int) string {
	k := clueKind(vars[answer])
	for i, v := range vars {
		if i != answer && clueKind(v) == k {
			return ""
		}
	}
	return msgClueKindAnswerKind
}

// clueGroupFault is the part of (e8) that is asked with the question (its threshold, 2 x
// attempts), for the words of one clue column (answer: the index of the answer's; clues: the
// number of the clue columns of its block): an address column's groups (addressGroupFault,
// whatever E2 says of it, as before (4) joined), or, for any other column that E2 passes
// (clueColumnFault is ""), its kinds (mixedKindsFault). A column that E2 refuses is E2's (one
// defect, one violation): "" here.
func clueGroupFault(words []string, answer, clues, threshold int) string {
	if isAddress, _ := addressColumnFault(words, 1); isAddress {
		return addressGroupFault(words, answer, threshold)
	}
	if clueColumnFault(words, answer, clues) != "" {
		return ""
	}
	return mixedKindsFault(variableParts(words))
}

// clueGroupAsked reports whether clueGroupFault asks anything of the column, so whether it needs the
// question's threshold: an address column, or a column that E2 passes and whose words are of two
// kinds or more. A column of one kind tells nothing of the answer by kind (as a partition whose
// groups each hold one word, addressGroupFault), and a column that E2 refuses is E2's.
func clueGroupAsked(words []string, answer, clues int) bool {
	if isAddress, _ := addressColumnFault(words, 1); isAddress {
		return true
	}
	if clueColumnFault(words, answer, clues) != "" {
		return false
	}
	vars := variableParts(words)
	for _, v := range vars {
		if clueKind(v) != clueKind(vars[0]) {
			return true
		}
	}
	return false
}

// mixedKindsFault is (e8) (4) with the question (amendment 37): the refusal when the variable parts
// are of two kinds or more (clueKind), whichever kind the answer's is, or "". A column all of one
// kind passes: its kind narrows nothing (that a block has fewer lines than 2 x attempts is E1's K
// and B7's, not (4)'s). The other partition that tells nothing, every word of a kind of its own,
// needs a column of three words at most, whose answer is then alone of its kind: E2's floor
// (answerKindFault) refuses it before this is asked, so it is not passed here.
func mixedKindsFault(vars []string) string {
	for _, v := range vars {
		if clueKind(v) != clueKind(vars[0]) {
			return msgClueKindMixedKinds
		}
	}
	return ""
}
