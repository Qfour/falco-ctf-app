package edition

// cluekind.go is E2's (e8) (ADR-0056 amendment 34, A7-x PR 4f): the kind of the words of a clue
// column. A clue column holds an identifier with no order and no size (a random hex id, a name), so
// that the order, the spacing or the extremes of its words say nothing of which is the answer's.
// For each block and each clue column of it (E2 (e3)), the K+1 words at that column on the block's
// clue lines (the answer's and its decoys', E2 (e2)) are held to three checks:
//
//   - (1) a time: no word holds a time or a date (holdsTimeOrDate): a run of 4 digits followed by
//     YYYY-MM-DD or YYYY/MM/DD's separators and runs of 2 digits (every spelling of RFC 3339 holds
//     one), or a run of 1 or 2 digits followed by ":" and a run of exactly 2 digits (H:MM, which
//     RFC 3339's time and offset hold too). A run of digits is a whole run: "the boundary is not a
//     digit" on both sides (112:34 and 12:345 are not a time). Any digits count (25:99 is a time,
//     the wider side);
//   - (2) a number: the variable parts (variableParts: the words without the longest prefix all of
//     them share, then without the longest suffix all of the rests share) are decimal numbers
//     (isDecimalNumber) for half of them or more (2 x numbers >= K+1). A number is digits and the
//     separators ._:/- holding a digit, then 0 to 3 ASCII letters (a unit); a letter followed by
//     anything but letters makes it no number, so an exponent (1e5, 2.5E-3) is none. An empty
//     variable part (the word is the shared prefix and suffix alone) counts as a number (the wider
//     side);
//   - (3) a stepped hex id: every variable part is hex digits (upper or lower case; an empty one
//     counts, as hex of no digit) and the shortest is under 8 digits, or, read as integers, they
//     are evenly spaced (stepped: sorted, every difference the same; a column of fewer than 3 words
//     is evenly spaced, the wider side).
//
// A column of fewer than 2 words is refused (it cannot be one of K+1 >= 2: defensive). A column all
// of whose words are IPv4 addresses (clueaddress.go) is held to (1) and to the checks of an address
// column in place of (2) and (3) (the CoS's provisional decision of 2026-11-30, security-engineer's
// judgment pending at PR 4f's R1).
//
// What it does not see (D12 (v1), the content's R1): ids with a time in them (UUIDv7, ULID,
// ObjectId), an outlier of rank (the one value far from the others), and an address alone in a
// range of addresses.
//
// It is pure (a function of the words; no file, no clock, no randomness), as E2 is: the renderer
// and `edition check` both call it. A message names the rule and the check, never a word.

import (
	"math/big"
	"slices"
)

// The texts of (e8)'s refusals of a clue column, one per check.
const (
	msgClueKindFew        = "a clue column of the block has fewer than two words (E2 (e8): its words are told apart by kind, which one word cannot be)"
	msgClueKindTime       = "a word of a clue column of the block holds a time or a date (E2 (e8) (1): a clue column holds identifiers with no order, and a time orders the lines)"
	msgClueKindNumber     = "half or more of the variable parts of a clue column of the block (the words without the prefix and the suffix all of them share) are decimal numbers (E2 (e8) (2): a clue column holds identifiers with no order or size)"
	msgClueKindShortHex   = "the variable parts of a clue column of the block are all hex digits and the shortest has fewer than 8 (E2 (e8) (3): a short hex id is a counter)"
	msgClueKindSteppedHex = "the variable parts of a clue column of the block are all hex digits and, read as integers, evenly spaced (E2 (e8) (3): a stepped id orders the lines)"
)

// checkClueKinds is (e8) for the clue columns of one block: for each clue column (bc.cols), the
// words at it on the block's clue lines (bc.lines), held by clueColumnFault. A column with a word
// that is not a literal (a mark, or no word at that index) is not looked at: (e4) refuses it. One
// violation a column; it names the file of the answer's clue line and the block (flag's), no line
// and no word.
func checkClueKinds(bc *blockClue, flag func(string, fileLine)) {
	at := fileLine{bc.lines[bc.f.answer].at.file, 0}
	for _, col := range bc.cols {
		words := make([]string, 0, len(bc.lines))
		for _, l := range bc.lines {
			if col >= len(l.toks) || len(l.toks[col].slots) > 0 {
				words = nil
				break
			}
			words = append(words, string(l.toks[col].lit))
		}
		if words == nil {
			continue
		}
		if msg := clueColumnFault(words); msg != "" {
			flag(msg, at)
		}
	}
}

// clueColumnFault is the text of (e8)'s refusal of the words of one clue column, or "": (1), then
// an address column's checks (addressColumnFault), else (2) and (3).
func clueColumnFault(words []string) string {
	for _, w := range words {
		if holdsTimeOrDate(w) {
			return msgClueKindTime
		}
	}
	if len(words) < 2 {
		return msgClueKindFew
	}
	if isAddress, msg := addressColumnFault(words); isAddress {
		return msg
	}
	vars := variableParts(words)
	numbers := 0
	for _, v := range vars {
		if isDecimalNumber(v) {
			numbers++
		}
	}
	if 2*numbers >= len(vars) {
		return msgClueKindNumber
	}
	return hexColumnFault(vars)
}

// isDigit reports whether b is an ASCII decimal digit.
func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// isASCIILetter reports whether b is an ASCII letter.
func isASCIILetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

// holdsTimeOrDate reports whether w holds a date (a run of 4 digits, then - or /, 2 digits, - or /,
// 2 digits, the run of each of exactly that length) or a time (a run of 1 or 2 digits, then ":" and
// a run of exactly 2 digits): (e8) (1). A run is all the digits between two bytes that are no digit
// (or an end of w).
func holdsTimeOrDate(w string) bool {
	// run is the length of the run of digits from i (i itself a digit).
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
		case n == 4 && sep(j) && j+1 < len(w) && isDigit(w[j+1]) && run(j+1) == 2 &&
			sep(j+3) && j+4 < len(w) && isDigit(w[j+4]) && run(j+4) == 2:
			return true
		case (n == 1 || n == 2) && j < len(w) && w[j] == ':' && j+1 < len(w) && isDigit(w[j+1]) && run(j+1) == 2:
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
// followed by a digit or a sign) is no number. The empty v is one (the wider side).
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

// isHexDigits reports whether every byte of v is a hex digit, of either case (the empty v is: the
// wider side).
func isHexDigits(v string) bool {
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !isDigit(b) && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
			return false
		}
	}
	return true
}

// hexColumnFault is (e8) (3) for the variable parts of a column: "" unless all of them are hex
// digits; then the refusal when the shortest is under 8 digits, or when, as integers, they are
// evenly spaced (evenlySpaced).
func hexColumnFault(vars []string) string {
	vals := make([]*big.Int, 0, len(vars))
	for _, v := range vars {
		if !isHexDigits(v) {
			return ""
		}
	}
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
	if evenlySpaced(vals) {
		return msgClueKindSteppedHex
	}
	return ""
}

// evenlySpaced reports whether the integers, sorted, have one difference between each two next to
// each other. Fewer than 3 are (any two are evenly spaced: the wider side).
func evenlySpaced(vals []*big.Int) bool {
	if len(vals) < 3 {
		return true
	}
	s := slices.Clone(vals)
	slices.SortFunc(s, func(a, b *big.Int) int { return a.Cmp(b) })
	step := new(big.Int).Sub(s[1], s[0])
	d := new(big.Int)
	for i := 2; i < len(s); i++ {
		if d.Sub(s[i], s[i-1]).Cmp(step) != 0 {
			return false
		}
	}
	return true
}
