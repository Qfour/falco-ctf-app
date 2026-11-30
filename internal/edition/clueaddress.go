package edition

// clueaddress.go is the address column of E2's (e8) (ADR-0056 amendment 34, A7-x PR 4f): the
// CoS's provisional decision of 2026-11-30, from the plan of challenge 51 (a clue column of the
// addresses of DNS answers, matched in full against the refused destinations of the gateway).
// security-engineer's judgment is pending at PR 4f's R1; this file and its one call
// (clueColumnFault, cluekind.go) are what to take out if it is refused (its tests are
// clueaddress_internal_test.go and clueaddress_test.go).
//
// An address is a name written in digits: its size and order mean nothing in the story, so it is
// not a number of (e8) (2). A column ALL of whose words are IPv4 dotted quads (parseIPv4: four
// octets 0 to 255 in decimal, no leading zero) is an address column; one with a word that is not
// (another word, an IPv6 address, an octet with a leading zero or over 255) is none, and is held to
// (2) and (3) as any column. An address column is held to (1) (cluekind.go: a dotted quad holds no
// H:MM nor date) and, in place of (2) and (3), refused when:
//
//   - (b) one address is in it twice;
//   - (a) its addresses, read as 32-bit integers and sorted, are evenly spaced; a column of fewer
//     than 3 words is (c: the wider side, as (3)).
//
// An address alone in a range of the others (the answer's the one address of a /24, say) is not
// looked at by a machine: D12 (v1), the content's R1.

import "slices"

// The texts of the refusals of an address column.
const (
	msgClueKindAddressTwice   = "a clue column of the block is of IPv4 addresses and holds one of them twice (E2 (e8), the address column: a security-engineer's judgment pending)"
	msgClueKindAddressStepped = "a clue column of the block is of IPv4 addresses that, read as 32-bit integers, are evenly spaced, or are fewer than three (E2 (e8), the address column: a security-engineer's judgment pending)"
)

// addressColumnFault reports whether the words are an address column (every one parseIPv4's), and,
// when they are, the text of its refusal or "".
func addressColumnFault(words []string) (bool, string) {
	vals := make([]uint32, 0, len(words))
	for _, w := range words {
		a, ok := parseIPv4(w)
		if !ok {
			return false, ""
		}
		vals = append(vals, a)
	}
	s := slices.Clone(vals)
	slices.Sort(s)
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			return true, msgClueKindAddressTwice
		}
	}
	if len(s) < 3 {
		return true, msgClueKindAddressStepped
	}
	step := s[1] - s[0]
	for i := 2; i < len(s); i++ {
		if s[i]-s[i-1] != step {
			return true, ""
		}
	}
	return true, msgClueKindAddressStepped
}

// parseIPv4 is the 32-bit value of an IPv4 dotted quad: four octets separated by ".", each 1 to 3
// decimal digits of 0 to 255 with no leading zero ("0" itself is one), and nothing else.
func parseIPv4(w string) (uint32, bool) {
	var out uint32
	octets := 0
	for i := 0; i <= len(w); {
		j := i
		for j < len(w) && isDigit(w[j]) {
			j++
		}
		n := j - i
		if n == 0 || n > 3 || (n > 1 && w[i] == '0') {
			return 0, false
		}
		v := 0
		for k := i; k < j; k++ {
			v = v*10 + int(w[k]-'0')
		}
		if v > 255 {
			return 0, false
		}
		out = out<<8 | uint32(v)
		octets++
		switch {
		case j == len(w):
			return out, octets == 4
		case w[j] != '.' || octets == 4:
			return 0, false
		}
		i = j + 1
	}
	return 0, false
}
