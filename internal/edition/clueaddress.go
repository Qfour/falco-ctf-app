package edition

// clueaddress.go is the address column of E2's (e8) (ADR-0056 amendment 34, A7-x PR 4f): from the
// plan of challenge 51 (a clue column of the addresses of DNS answers, matched in full against the
// refused destinations of the gateway), the CoS's provisional decision of 2026-11-30, and
// security-engineer's judgment (2026-12-01, PR 710): an address column is allowed on the condition
// of the group check below. The other way (an id put between the address and the clue) was not
// taken: the address would no longer be held to (e8) at all. This file and its two calls
// (clueColumnFault in cluekind.go; CheckClueGroups at the four places that hold an edition to E2)
// are the address column (its tests: clueaddress_internal_test.go and clueaddress_test.go).
// CheckClueGroups is here too: it holds an address column's groups and any other column's kinds
// ((e8) (4), cluekind.go's mixedKindsFault) to partitions that tell nothing (amendment 37).
//
// An address is a name written in digits: its size and order mean nothing in the story, so it is
// not a number of (e8) (2). A column ALL of whose words are IPv4 dotted quads (parseIPv4: four
// octets 0 to 255 in decimal, no leading zero) is an address column; one with a word that is not
// (another word, an IPv6 address, an octet with a leading zero or over 255) is none. A column that
// is none but holds a dotted quad all the same is refused (partAddressFault, fix F-M2: 20 addresses
// and a name, or a name and 20 addresses, are not told apart by (e8)'s kinds); one with no dotted
// quad is held to the rest of (e8) as any column. An address column is held to (1) (cluekind.go: a dotted quad holds
// no time nor date) and, in place of the rest of (e8), refused when:
//
//   - it is a clue column of a block that declares more than one clue (c >= 2): two addresses
//     cannot be one, so B19 and (b17-3) (ii), which count the rows that share a word of a column,
//     would read a column of distinct words; an address column is the one clue of its block;
//   - (b) one address is in it twice;
//   - (a) its addresses, read as 32-bit integers and sorted, are evenly spaced (a column of fewer
//     than 3 words is: the wider side), or are once one of them is left out (the decoys on a step
//     and the answer off it);
//   - (3') (amendment 36, A7-x PR 4g) addressProgressionMin (6) of its addresses or more, read as
//     32-bit integers, are evenly spaced (an arithmetic progression of addresses that need not be
//     neighbours: longestProgression). A run of 5 passes: 21 addresses drawn from one /24 hold a
//     run of 5 about 3% of the time and of 6 about 0.2%. A repeated distance (hexColumnFault's
//     repeatedStep) is not asked of an address column: in one /24 one distance comes 7 times or more
//     by chance about 6% of the time. Like (a), it takes no answer and no rank;
//   - (r) (amendment 38, fix F-M3) one of its addresses or more ends in a round octet
//     (roundLastOctet: 0, 1, 254, 255 or a multiple of 10): a property of the column, it takes no
//     answer and no rank. The tool draws the last octets from the others (drawableLastOctets), so a
//     column of the tool's output never ends in one, and a column written by hand that does is
//     drawn again (it is one of clueDrawRefusals);
//   - the groups (CheckClueGroups; amendment 37, the CTO's decision of 2026-12-02): each partition
//     of the addresses (/8, /16, /24, and the kind: RFC 1918, RFC 6598, RFC 5737, loopback, other)
//     is one that tells nothing: all the words in one group, or each word in a group of its own.
//     Any other partition (a /24 of 12 and other /24s of 9, say) is refused, whichever group the
//     answer is in: the rule is public, so a group that a rule would refuse to hold the answer is a
//     group a reader leaves out, and the chance of a guess goes up. It takes no answer and no rank.
//     A partition of one group holds every word, so it is held to 2 x attempts (B19's threshold),
//     which K >= 4 x attempts meets (the question's attempts: the one part that needs them). So a
//     column whose words are all in one /24, or each in a /24 of its own (and alike in the other
//     partitions), passes; an answer alone in its /24, and a column of two /24s, are refused.
//
// An answer that stands out by its range otherwise (one address of a range no other is near), the
// siblings of an address column (pairs one distance apart: a repeated distance, not asked here),
// and a bias of the answer's rank are left to D12 (v1) and (v6), the content's R1, and to the tool
// of amendment 36 (4h), which draws the values uniformly. The tool keeps each word's /24, so it
// never changes a partition: a column that the groups refuse is written again, in one /24 or in a
// /24 for each word, before it is drawn.

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// The texts of the refusals of an address column.
const (
	msgClueKindAddressClues   = "a clue column of the block is of IPv4 addresses, and the block declares more than one clue (E2 (e8), the address column: it is the one clue of its block)"
	msgClueKindAddressTwice   = "a clue column of the block is of IPv4 addresses and holds one of them twice (E2 (e8), the address column)"
	msgClueKindAddressStepped = "a clue column of the block is of IPv4 addresses that, read as 32-bit integers, are evenly spaced, or are fewer than three (E2 (e8), the address column)"
	msgClueKindAddressButOne  = "a clue column of the block is of IPv4 addresses that, read as 32-bit integers, are evenly spaced once one of them is left out (E2 (e8), the address column: the decoys on a step and the answer off it)"
	msgClueKindAddressRun     = "a clue column of the block is of IPv4 addresses six or more of which, read as 32-bit integers, are evenly spaced, neighbours or not (E2 (e8) (3'), the address column: an arithmetic progression among the addresses orders the lines)"
	msgClueKindAddressGroup   = "in a clue column of IPv4 addresses of the block, the answer's group of a partition (/8, /16, /24 or the kind of address) holds fewer words than B19's threshold, 2 x attempts (E2 (e8), the address column's groups)"
	msgClueKindAddressMixed   = "in a clue column of IPv4 addresses of the block, a partition (/8, /16, /24 or the kind of address) puts the words neither in one group nor each in a group of its own (E2 (e8), the address column's groups, amendment 37: a group of a public rule tells the side of the answer)"
	msgClueGroupNoQ           = "the answer slot of a block with clue columns names no question of the challenge, so the groups of its clue columns cannot be held to 2 x attempts (E2 (e8), the groups of an address column and (4) the answer's kind; fail-closed)"
	msgClueKindAddressPart    = "a clue column of the block holds an IPv4 address among words that are not IPv4 addresses (E2 (e8), the address column: a column with an address is of addresses only, so that no word stands out by its kind)"
	msgClueKindEndpointPart   = "a clue column of the block holds a word written as an IPv6 address or with a port (host:port, addr:port, [v6]:port) among words that are not (E2 (e8): the shape is read on the whole word, so that no word stands out by it)"
	msgClueKindAddressRound   = "a clue column of the block is of IPv4 addresses one or more of which end in a round octet (0, 1, 254, 255 or a multiple of 10) (E2 (e8), the address column, amendment 38: a round address is one placed by hand, so it stands out from the others)"
)

// partAddressFault is the refusal of a column that holds an IPv4 dotted quad (parseIPv4) among
// words that are not all dotted quads (fix F-M2), or "". Such a column is no address column, and
// (e8)'s kinds (clueKind, of the variable parts) can read an address and a name, or an address and
// an IPv6 address, as one kind: the one word of another kind would pass. A property of the column
// alone (no answer, no rank). clueColumnFault asks it right after addressColumnFault (so only of a
// column that is not all addresses). No draw changes it (the tool draws a column of one kind), so it
// is not one of clueDrawRefusals.
func partAddressFault(words []string) string {
	for _, w := range words {
		if _, ok := parseIPv4(w); ok {
			return msgClueKindAddressPart
		}
	}
	return ""
}

// partEndpointFault is the refusal of a column that is no address column and holds no dotted quad
// (clueColumnFault asks it right after partAddressFault) when some of its words, not all, are IPv6
// addresses (netip.ParseAddr), or some, not all, carry a port (hasPort), or "". (e8)'s kinds read
// the variable parts, which the prefix and the suffix the words share can cut, and read an IPv6
// address or a name with a port among names as one kind; the shape is read on the whole word here.
// A property of the column alone (no answer, no rank); not one of clueDrawRefusals (the tool draws
// a column of one kind).
func partEndpointFault(words []string) string {
	v6, port := 0, 0
	for _, w := range words {
		if a, err := netip.ParseAddr(w); err == nil && a.Is6() {
			v6++
		}
		if hasPort(w) {
			port++
		}
	}
	if (v6 > 0 && v6 < len(words)) || (port > 0 && port < len(words)) {
		return msgClueKindEndpointPart
	}
	return ""
}

// hasPort reports whether w is an address with a port (netip.ParseAddrPort: addr:port, [v6]:port),
// or a host with no ":" in it, then ":" and 1 to 5 digits (host:port).
func hasPort(w string) bool {
	if _, err := netip.ParseAddrPort(w); err == nil {
		return true
	}
	i := strings.LastIndexByte(w, ':')
	if i <= 0 || strings.ContainsAny(w[:i], ":[]") || len(w)-i-1 < 1 || len(w)-i-1 > 5 {
		return false
	}
	for j := i + 1; j < len(w); j++ {
		if !isDigit(w[j]) {
			return false
		}
	}
	return true
}

// addressColumnFault reports whether the words are an address column (every one parseIPv4's), and,
// when they are, the text of its refusal or "" (clues: the number of the clue columns of the block).
func addressColumnFault(words []string, clues int) (bool, string) {
	vals := make([]uint32, 0, len(words))
	for _, w := range words {
		a, ok := parseIPv4(w)
		if !ok {
			return false, ""
		}
		vals = append(vals, a)
	}
	if clues >= 2 {
		return true, msgClueKindAddressClues
	}
	s := slices.Clone(vals)
	slices.Sort(s)
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			return true, msgClueKindAddressTwice
		}
	}
	if steppedUint32(s) {
		return true, msgClueKindAddressStepped
	}
	for i := range s {
		if steppedUint32(append(slices.Clone(s[:i]), s[i+1:]...)) {
			return true, msgClueKindAddressButOne
		}
	}
	if longestProgression(s) >= addressProgressionMin {
		return true, msgClueKindAddressRun
	}
	for _, a := range s {
		if roundLastOctet(a) {
			return true, msgClueKindAddressRound
		}
	}
	return true, ""
}

// roundLastOctet reports whether the last octet of the IPv4 address a is a round value (ADR-0056
// amendment 38, fix F-M3): 0, 1, 254, 255 or a multiple of 10. An address placed by hand (a
// gateway, a server of the infrastructure) is put on such a value more often than a drawn one is,
// so a round octet tells a word from the others by a meaning of its own. It is the ONE definition
// of the set: E2 (e8) refuses an address column with such a word (addressColumnFault, a property
// of the column: no answer, no rank), and the tool draws from the other octets (drawableLastOctets).
func roundLastOctet(a uint32) bool {
	o := a & 0xff
	return o == 1 || o == 254 || o == 255 || o%10 == 0
}

// drawableLastOctets is the last octets the tool draws an address's from (cluedraw.go's value): 0
// to 255 but the round ones (roundLastOctet), in increasing order (227 of them).
func drawableLastOctets() []uint32 {
	out := make([]uint32, 0, 256)
	for o := uint32(0); o <= 0xff; o++ {
		if !roundLastOctet(o) {
			out = append(out, o)
		}
	}
	return out
}

// addressProgressionMin is the shortest arithmetic progression of addresses that (e8) (3') refuses
// in an address column (Signpost 21: 7 if columns drawn at random are refused twice running).
const addressProgressionMin = 6

// longestProgression is the length of the longest arithmetic progression of positive difference
// among the sorted, distinct values (its terms need not be next to each other in sorted): 1 for
// one value, 0 for none. Every pair is tried as the first two terms (n(n-1)/2 pairs of a column of
// K + 1 words), and the progression is followed while its next term is a value; a term past
// 2^32 - 1 ends it.
func longestProgression(sorted []uint32) int {
	if len(sorted) < 2 {
		return len(sorted)
	}
	in := make(map[uint32]bool, len(sorted))
	for _, v := range sorted {
		in[v] = true
	}
	longest := 2
	for i := range sorted {
		for j := i + 1; j < len(sorted); j++ {
			d := uint64(sorted[j]) - uint64(sorted[i])
			if d == 0 {
				continue
			}
			n := 2
			for next := uint64(sorted[j]) + d; next <= math.MaxUint32 && in[uint32(next)]; next += d {
				n++
			}
			longest = max(longest, n)
		}
	}
	return longest
}

// steppedUint32 reports whether the sorted values have one difference between each two next to
// each other. Fewer than 3 do (the wider side).
func steppedUint32(sorted []uint32) bool {
	if len(sorted) < 3 {
		return true
	}
	step := sorted[1] - sorted[0]
	for i := 2; i < len(sorted); i++ {
		if sorted[i]-sorted[i-1] != step {
			return false
		}
	}
	return true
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

// The kinds of an address (the partition of the groups by kind).
const (
	addressOther = iota
	addressPrivate
	addressShared
	addressDocumentation
	addressLoopback
)

// addressKind is the kind of an IPv4 address: RFC 1918 (10/8, 172.16/12, 192.168/16), RFC 6598
// (100.64/10), RFC 5737 (192.0.2/24, 198.51.100/24, 203.0.113/24), loopback (127/8), or other.
func addressKind(a uint32) int {
	in := func(prefix uint32, bits uint) bool { return a>>(32-bits) == prefix>>(32-bits) }
	switch {
	case in(0x0a000000, 8), in(0xac100000, 12), in(0xc0a80000, 16):
		return addressPrivate
	case in(0x64400000, 10):
		return addressShared
	case in(0xc0000200, 24), in(0xc6336400, 24), in(0xcb007100, 24):
		return addressDocumentation
	case in(0x7f000000, 8):
		return addressLoopback
	}
	return addressOther
}

// addressGroupFault is the group check of an address column (amendment 37): each partition (/8,
// /16, /24 and addressKind) puts every word in a group of its own, or every word in one group of
// threshold words or more; any other partition is refused (msgClueKindAddressMixed), whichever
// group the answer is in. It is "" for words that are not all addresses (no address column), and
// the refusal (msgClueKindAddressGroup) when answer is not an index of words (fail-closed).
func addressGroupFault(words []string, answer, threshold int) string {
	addrs := make([]uint32, 0, len(words))
	for _, w := range words {
		a, ok := parseIPv4(w)
		if !ok {
			return ""
		}
		addrs = append(addrs, a)
	}
	if answer < 0 || answer >= len(addrs) {
		return msgClueKindAddressGroup
	}
	partitions := []func(uint32) uint32{
		func(a uint32) uint32 { return a >> 24 },
		func(a uint32) uint32 { return a >> 16 },
		func(a uint32) uint32 { return a >> 8 },
		func(a uint32) uint32 { return uint32(addressKind(a)) },
	}
	for _, key := range partitions {
		groups := make(map[uint32]int)
		for _, a := range addrs {
			groups[key(a)]++
		}
		switch {
		case len(groups) == len(addrs):
			// every group holds one word
		case len(groups) > 1:
			return msgClueKindAddressMixed
		case len(addrs) < threshold:
			// one group of every word, fewer than the threshold
			return msgClueKindAddressGroup
		}
	}
	return ""
}

// CheckClueGroups is the part of E2 (e8) that is asked with the questions (security-engineer's
// conditions, 2026-12-01: the address column's groups, and the MED of the review of the diff of PR
// 710: (4) the answer's kind; narrowed by amendment 37, 2026-12-02) for the edition of challenge
// cid (qs: its questions; template: its template/): for each block and each of its clue columns
// that is asked (clueGroupAsked), clueGroupFault: an address column's every partition puts the
// words all in one group of at least 2 x attempts (clueSpaceThreshold, B19's, of the question of
// the block's answer slot) or each in a group of its own; a column of two kinds or more is
// refused. A column of one kind is not asked. It needs the questions, which CheckBlocksAndClues
// does not take, so it is called beside it wherever an edition is held to E2 (the renderer,
// `edition check`, `edition render`, and readRows; cluegroups_source_test.go holds that every
// caller of CheckBlocksAndClues but blockSpreadOf calls it too). An edition whose blocks or clue
// lines cannot be read is CheckBlocksAndClues's to refuse, and gives nothing here; a column that is
// asked, of a block whose answer slot's question is not in qs, is refused (fail-closed; a column
// that is not asked needs no question, and CheckQuestions refuses the slot all the same). It
// returns nil, or an errors.Join of *Violation (E2, RuleSpecQuestion), one a column, naming the
// file of the answer's clue line and the block, no line and no word. It reads no file.
func (s *Spec) CheckClueGroups(cid string, qs []catalog.Question, template []BundleFile) error {
	if s == nil {
		return errors.New("edition: the spec is missing")
	}
	if len(s.Blocks) == 0 {
		return nil
	}
	forms, err := s.blockForms(template)
	if err != nil {
		return nil
	}
	x, badFile := newRowIndex(template, forms)
	if badFile != "" {
		return nil
	}
	gi := s.newGroupIndex()
	clues, ok := blockCluesOf(forms, gi, x)
	if !ok {
		return nil
	}
	var c collector
	for i, bc := range clues {
		f := bc.f
		flag := func(msg string) {
			v := newSpecViolation(RuleSpecQuestion, msg, 0, cid, f.qid, f.group, fmt.Sprintf("blocks[%d]", i), nil)
			v.File = shownName(bc.lines[f.answer].at.file)
			c.add(v)
		}
		var q catalog.Question
		found := false
		if sl := gi.decl[f.group]; sl != nil {
			q, found = findQuestion(qs, sl.Question)
		}
		for _, col := range bc.cols {
			words, ok := clueColumnWords(bc, col)
			if !ok {
				continue
			}
			if !clueGroupAsked(words, f.answer, len(bc.cols)) {
				continue
			}
			if !found {
				flag(msgClueGroupNoQ)
				continue
			}
			if msg := clueGroupFault(words, f.answer, len(bc.cols), clueSpaceThreshold(q)); msg != "" {
				flag(msg)
			}
		}
	}
	return c.err()
}
