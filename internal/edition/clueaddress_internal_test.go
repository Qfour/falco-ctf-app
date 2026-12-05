package edition

// ADR-0056 E2 (e8), the address column (amendment 34, A7-x PR 4f; security-engineer's judgment of
// 2026-12-01: allowed on the condition of the group check): a column all of whose words are IPv4
// dotted quads is not held to the rest of (e8), and is refused when its block declares more than
// one clue, when an address is in it twice, when the addresses are evenly spaced (or are once one is
// left out), and when a partition puts the words neither in one group (of the threshold or more)
// nor each in a group of its own (amendment 37). This file goes with
// clueaddress.go. Every address is a placeholder (private and documentation ranges).

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// caIrregular are 21 addresses of no step (not even with one left out) and no repeat, some of them
// in one /24 (the kind of column challenge 51's plan holds). (2) alone would refuse them: every
// word is a number.
var caIrregular = []string{
	"10.4.17.203", "172.16.9.41", "192.168.3.77", "10.88.0.5", "203.0.113.42", "198.51.100.7",
	"10.4.17.9", "172.16.200.3", "100.64.12.251", "10.0.0.17", "10.0.0.203", "192.0.2.55",
	"172.31.4.128", "10.12.7.66", "198.18.0.91", "203.0.113.8", "10.200.1.13", "172.20.33.14",
	"192.168.77.2", "100.64.0.199", "10.9.250.31",
}

// caWith is caIrregular's first five with word i replaced.
func caWith(i int, w string) []string {
	out := append([]string(nil), caIrregular[:5]...)
	out[i] = w
	return out
}

// caWithAll is caIrregular (all 21) with word i replaced.
func caWithAll(i int, w string) []string {
	out := append([]string(nil), caIrregular...)
	out[i] = w
	return out
}

// caRun is the addresses 10.0.0.3, 10.0.0.<x> for each x of lasts, and 10.0.0.77 (the answer's the
// first).
func caRun(lasts ...int) []string {
	out := []string{"10.0.0.3"}
	for _, x := range lasts {
		out = append(out, fmt.Sprintf("10.0.0.%d", x))
	}
	return append(out, "10.0.0.77")
}

// longestProgression, at its bounds: the terms need not be neighbours, and a term past 2^32 - 1
// ends a progression (it does not wrap to a small address).
func TestClueAddress_LongestProgression(t *testing.T) {
	for _, c := range []struct {
		name string
		vals []uint32
		want int
	}{
		{"none", nil, 0},
		{"one", []uint32{7}, 1},
		{"two", []uint32{7, 9}, 2},
		{"1 to 13 by 2, with 2 among them", []uint32{1, 2, 3, 5, 7, 9, 11, 13}, 7},
		{"no wrap past 2^32 - 1", []uint32{0, 2, 0x80000001}, 2},
		{"up to 2^32 - 1 itself", []uint32{1, 0x80000000, 0xffffffff}, 3},
	} {
		if got := longestProgression(c.vals); got != c.want {
			t.Errorf("longestProgression (%s) = %d; want %d", c.name, got, c.want)
		}
	}
	if got := longestProgression(caValues(t, caIrregular)); got >= addressProgressionMin {
		t.Errorf("longestProgression of the fixture's irregular 21 = %d; want under %d", got, addressProgressionMin)
	}
	if addressProgressionMin != 6 {
		t.Errorf("addressProgressionMin = %d; want 6 (amendment 36; Signpost 21 moves it to 7)", addressProgressionMin)
	}
	if !strings.Contains(msgClueKindAddressRun, "(e8) (3')") {
		t.Errorf("the refusal %q does not say (e8) (3')", msgClueKindAddressRun)
	}
}

// caValues is the sorted 32-bit values of the addresses.
func caValues(t *testing.T, words []string) []uint32 {
	t.Helper()
	out := make([]uint32, 0, len(words))
	for _, w := range words {
		a, ok := parseIPv4(w)
		if !ok {
			t.Fatalf("parseIPv4(%q): not an address", w)
		}
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

func TestClueAddress_Columns(t *testing.T) {
	cases := []struct {
		name  string
		words []string
		clues int
		want  string
	}{
		{"21 irregular addresses: accepted", caIrregular, 1, ""},
		{"an address column in a block of two clues", caIrregular, 2, msgClueKindAddressClues},
		{"evenly spaced in the last octet", []string{"10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40", "10.0.0.50"}, 1, msgClueKindAddressStepped},
		{"evenly spaced across an octet (as 32-bit integers)", []string{"10.0.1.14", "10.0.0.250", "10.0.1.4"}, 1, msgClueKindAddressStepped},
		{"the decoys evenly spaced, the answer off the step (leave-one-out)", []string{"172.16.9.41", "10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40"}, 1, msgClueKindAddressButOne},
		{"one address twice", []string{"10.4.17.203", "172.16.9.41", "10.4.17.203", "192.168.3.77"}, 1, msgClueKindAddressTwice},
		{"two addresses (fewer than three: evenly spaced, the wider side)", []string{"10.4.17.203", "172.16.9.41"}, 1, msgClueKindAddressStepped},
		// (3') (amendment 36, A7-x PR 4g): .12 to .67 by 11, with .15 and .33 among them and .3 and
		// .77 outside, so (a) passes (not evenly spaced, not even with one left out). No last octet
		// is round (amendment 38).
		{"(3') six addresses evenly spaced, not neighbours", caRun(12, 15, 23, 33, 34, 45, 56, 67), 1, msgClueKindAddressRun},
		{"(3') five addresses evenly spaced: accepted", caRun(12, 15, 23, 33, 34, 45, 56), 1, ""},
		// (r) (amendment 38, fix F-M3): one round last octet in an otherwise accepted column.
		{"(r) one address ends in .1", caWithAll(5, "10.0.0.1"), 1, msgClueKindAddressRound},
		{"(r) one address ends in .254", caWithAll(5, "10.0.0.254"), 1, msgClueKindAddressRound},
		{"(r) one address ends in .255", caWithAll(5, "10.0.0.255"), 1, msgClueKindAddressRound},
		{"(r) one address ends in .0", caWithAll(5, "10.0.0.0"), 1, msgClueKindAddressRound},
		{"(r) one address ends in a multiple of 10", caWithAll(5, "10.0.0.130"), 1, msgClueKindAddressRound},
		// Not an address column, but addresses in it (fix F-M2): refused before (2), whichever word
		// is not an address (these were (2)'s before: every word here is a number).
		{"addresses and a number", caWith(3, "4096"), 1, msgClueKindAddressPart},
		{"an octet with a leading zero is no address, among addresses", caWith(1, "172.16.09.41"), 1, msgClueKindAddressPart},
		{"an octet over 255 is no address, among addresses", caWith(1, "10.0.256.1"), 1, msgClueKindAddressPart},
		// No address in it: held to (2) as before.
		{"numbers with no address: (2)", []string{"4096", "172.16.09.41", "10.0.256.1", "8192", "77"}, 1, msgClueKindNumber},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clueColumnFault(c.words, 0, c.clues); got != c.want {
				t.Errorf("clueColumnFault = %q; want %q", got, c.want)
			}
		})
	}
}

// caNames are 21 host names (RFC 2606's example.net) whose variable parts are names (a letter
// outside a-f in each: no hex id), so a column of them passes (e8).
var caNames = []string{
	"golf.example.net", "hotel.example.net", "india.example.net", "juliet.example.net", "kilo.example.net",
	"lima.example.net", "mike.example.net", "november.example.net", "oscar.example.net", "papa.example.net",
	"quebec.example.net", "romeo.example.net", "sierra.example.net", "tango.example.net", "uniform.example.net",
	"victor.example.net", "whiskey.example.net", "xray.example.net", "yankee.example.net", "zulu.example.net",
	"alpha.example.net",
}

// fix F-M2: a column of kinds mixed with IPv4 addresses (20 addresses and one host name, or one
// IPv6 address; one address among 20 host names) is refused whichever line is the answer's, and
// the refusal is not one a draw changes. A column all of addresses or all of names is not.
func TestClueAddress_MixedWithOtherWords(t *testing.T) {
	quads := caIrregular[:20]
	for _, c := range []struct {
		name  string
		words []string
		want  string
	}{
		{"20 addresses and a host name", append(append([]string(nil), quads...), "golf.example.net"), msgClueKindAddressPart},
		{"20 addresses and an IPv6 address", append(append([]string(nil), quads...), "2001:db8::7"), msgClueKindAddressPart},
		{"a host name and 20 addresses, the name first", append([]string{"golf.example.net"}, quads...), msgClueKindAddressPart},
		{"one address among 20 host names", append(append([]string(nil), caNames[:20]...), "192.0.2.55"), msgClueKindAddressPart},
		{"21 addresses (control)", caIrregular, ""},
		{"21 host names (control)", caNames, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			for answer := range c.words {
				if got := clueColumnFault(c.words, answer, 1); got != c.want {
					t.Fatalf("clueColumnFault (the answer's line %d) = %q; want %q", answer, got, c.want)
				}
			}
		})
	}
	if slices.Contains(clueDrawRefusals, msgClueKindAddressPart) {
		t.Error("a column of mixed kinds is listed as a refusal a draw changes; the tool draws a column of one kind only")
	}
	if !strings.Contains(msgClueKindAddressPart, "(e8)") {
		t.Errorf("the refusal %q does not say (e8)", msgClueKindAddressPart)
	}
}

// The review's LOW after fix F-M2: a column with no dotted quad, some of whose words, not all, are
// IPv6 addresses or carry a port, is refused whichever line is the answer's (the kinds of (e8) read
// these as names); a column all of host names, or all of IPv6 addresses, is not refused for it.
// The refusal is not one a draw changes.
func TestClueAddress_EndpointAmongNames(t *testing.T) {
	with := func(w string) []string { return append(append([]string(nil), caNames[:20]...), w) }
	var v6 []string
	for i := range 21 {
		v6 = append(v6, fmt.Sprintf("2001:db8:c%02x::%x", 3+i, 5+7*i))
	}
	for _, c := range []struct {
		name  string
		words []string
	}{
		{"20 host names and an IPv6 address", with("2001:db8::7")},
		{"20 host names and a host name with a port", with("zone.example.net:443")},
		{"20 host names and an IPv6 address with a port", with("[2001:db8::1]:443")},
		{"20 host names and an IPv4 address with a port", with("192.0.2.55:443")},
		{"20 IPv6 addresses and a host name", append(append([]string(nil), v6[:20]...), "golf.example.net")},
	} {
		t.Run(c.name, func(t *testing.T) {
			for answer := range c.words {
				if got := clueColumnFault(c.words, answer, 1); got != msgClueKindEndpointPart {
					t.Fatalf("clueColumnFault (the answer's line %d) = %q; want %q", answer, got, msgClueKindEndpointPart)
				}
			}
		})
	}
	for name, words := range map[string][]string{"21 host names": caNames, "21 IPv6 addresses": v6} {
		if got := partEndpointFault(words); got != "" {
			t.Errorf("partEndpointFault (%s) = %q; want \"\"", name, got)
		}
	}
	for w, want := range map[string]bool{
		"a.example:443": true, "a.example:65535": true, "a.example:123456": false, "a.example:": false,
		":443": false, "a.example:44x": false, "2001:db8::1": false, "[2001:db8::1]:443": true,
	} {
		if got := hasPort(w); got != want {
			t.Errorf("hasPort(%q) = %v; want %v", w, got, want)
		}
	}
	if slices.Contains(clueDrawRefusals, msgClueKindEndpointPart) {
		t.Error("a column of mixed shapes is listed as a refusal a draw changes; the tool draws a column of one kind only")
	}
}

// The round octets (amendment 38, fix F-M3) are one set: 0, 1, 254, 255 and the multiples of 10;
// the tool draws from the rest (227 octets), and E2's refusal of them is one a draw changes.
func TestClueAddress_RoundLastOctets(t *testing.T) {
	round := 0
	for o := uint32(0); o <= 0xff; o++ {
		want := o == 0 || o == 1 || o == 254 || o == 255 || o%10 == 0
		if got := roundLastOctet(0x0a000000 | o); got != want {
			t.Errorf("roundLastOctet(10.0.0.%d) = %v; want %v", o, got, want)
		}
		if want {
			round++
		}
	}
	drawable := drawableLastOctets()
	if len(drawable) != 256-round || len(drawable) != 227 {
		t.Fatalf("drawableLastOctets has %d octets; want %d (256 - %d round)", len(drawable), 227, round)
	}
	for i, o := range drawable {
		if roundLastOctet(o) || (i > 0 && drawable[i-1] >= o) {
			t.Fatalf("drawableLastOctets is not the octets that are not round, in increasing order (at %d)", i)
		}
	}
	if !slices.Contains(clueDrawRefusals, msgClueKindAddressRound) {
		t.Error("the round octet's refusal is not one a draw changes (clueDrawRefusals)")
	}
	if !strings.Contains(msgClueKindAddressRound, "(e8)") || !strings.Contains(msgClueKindAddressRound, "amendment 38") {
		t.Errorf("the refusal %q does not say (e8) and amendment 38", msgClueKindAddressRound)
	}
}

// (1) is asked of an address column first, and no dotted quad holds a time or a date.
func TestClueAddress_NoDottedQuadIsATime(t *testing.T) {
	for _, w := range append(append([]string(nil), caIrregular...), "12.34.56.78", "0.0.0.0", "255.255.255.255", "20.26.10.21") {
		if holdsTimeOrDate(w) {
			t.Errorf("holdsTimeOrDate(%q) = true; want a dotted quad read as no time", w)
		}
		if _, ok := parseIPv4(w); !ok {
			t.Errorf("parseIPv4(%q) refused an address", w)
		}
	}
}

func TestClueAddress_ParseIPv4(t *testing.T) {
	good := map[string]uint32{"0.0.0.0": 0, "255.255.255.255": 0xffffffff, "10.0.1.4": 0x0a000104, "192.168.3.77": 0xc0a8034d}
	for w, want := range good {
		if got, ok := parseIPv4(w); !ok || got != want {
			t.Errorf("parseIPv4(%q) = %#x, %v; want %#x", w, got, ok, want)
		}
	}
	for _, w := range []string{"", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.00", "1.2.3.256", "1..3.4", "1.2.3.4.", ".1.2.3", "a.b.c.d", "1234.1.1.1", "1.2.3.4a", "2001:db8::1"} {
		if _, ok := parseIPv4(w); ok {
			t.Errorf("parseIPv4(%q) accepted it; want it refused", w)
		}
	}
}

func TestClueAddress_Kind(t *testing.T) {
	for w, want := range map[string]int{
		"10.1.2.3": addressPrivate, "172.16.0.1": addressPrivate, "172.31.255.255": addressPrivate, "172.32.0.1": addressOther,
		"192.168.1.1": addressPrivate, "100.64.0.1": addressShared, "100.127.255.255": addressShared, "100.128.0.1": addressOther,
		"100.63.255.255": addressOther, "192.0.2.1": addressDocumentation, "198.51.100.1": addressDocumentation,
		"203.0.113.1": addressDocumentation, "127.0.0.1": addressLoopback, "1.2.3.4": addressOther,
	} {
		a, ok := parseIPv4(w)
		if !ok {
			t.Fatalf("parseIPv4(%q) refused it", w)
		}
		if got := addressKind(a); got != want {
			t.Errorf("addressKind(%s) = %d; want %d", w, got, want)
		}
	}
}

// caIn is n addresses <prefix>.<x>, x of an irregular sequence (no step, not even with one left out).
func caIn(prefix string, n int) []string {
	last := []int{3, 17, 29, 41, 52, 66, 71, 88, 93, 104, 119, 127, 138, 146, 159, 163, 177, 185, 201, 214, 230}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s.%d", prefix, last[i])
	}
	return out
}

// The group check (security-engineer's condition, narrowed by amendment 37): every partition puts
// the words all in one group (of the threshold or more) or each in a group of its own; any other
// partition is refused, whichever group the answer is in. Threshold 10 (5 attempts), the answer
// first unless a case says otherwise.
func TestClueAddress_Groups(t *testing.T) {
	ownKind := []string{"100.64.3.9"}
	for i := 1; i <= 20; i++ {
		ownKind = append(ownKind, fmt.Sprintf("100.%d.%d.%d", i, 7*i%251, 13*i%241+1))
	}
	ownSlash24 := []string{}
	for i := 1; i <= 21; i++ {
		ownSlash24 = append(ownSlash24, fmt.Sprintf("10.0.%d.%d", i, 11*i%239+2))
	}
	ownSlash8 := []string{}
	for i := 1; i <= 21; i++ {
		ownSlash8 = append(ownSlash8, fmt.Sprintf("%d.%d.%d.%d", 20+3*i, 7*i%251, 13*i%241, 17*i%233+1))
	}
	twoSlash16 := []string{}
	for i := 1; i <= 21; i++ {
		twoSlash16 = append(twoSlash16, fmt.Sprintf("10.%d.%d.%d", i%2, i, 11*i%239+2))
	}
	cases := []struct {
		name      string
		words     []string
		answer    int
		threshold int
		want      string
	}{
		{"the answer alone in another /24", append([]string{"10.0.9.77"}, caIn("10.0.5", 20)...), 0, 10, msgClueKindAddressMixed},
		{"the answer alone of another kind (RFC 6598 among others)", ownKind, 0, 10, msgClueKindAddressMixed},
		{"a /24 of 11 and one of 10, the answer in the larger", append(caIn("10.0.5", 11), caIn("10.0.6", 10)...), 0, 10, msgClueKindAddressMixed},
		{"a /24 of 11 and one of 10, the answer in the smaller", append(caIn("10.0.5", 11), caIn("10.0.6", 10)...), 20, 10, msgClueKindAddressMixed},
		{"a /24 of 12 and nine of one word each", append(caIn("192.0.2", 12), ownSlash24[:9]...), 0, 2, msgClueKindAddressMixed},
		{"two /24s of two words each (groups all of one size above one)", []string{"10.0.5.3", "10.0.5.9", "10.0.7.1", "10.0.7.20"}, 0, 3, msgClueKindAddressMixed},
		{"two /16s, each word in a /24 of its own", twoSlash16, 0, 10, msgClueKindAddressMixed},
		{"every word in a /24 of its own, of one /16 and one kind", ownSlash24, 0, 10, ""},
		{"every word in a /8 of its own, of one kind", ownSlash8, 0, 10, ""},
		{"every word in one /24", caIn("192.0.2", 21), 0, 10, ""},
		{"one /24 of the threshold exactly", caIn("10.0.5", 10), 0, 10, ""},
		{"one /24 of one word fewer than the threshold", caIn("10.0.5", 9), 0, 10, msgClueKindAddressGroup},
		{"not an address column: nothing to say", []string{"10.0.5.3", "4096", "10.0.7.1"}, 0, 10, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := addressGroupFault(c.words, c.answer, c.threshold); got != c.want {
				t.Errorf("addressGroupFault = %q; want %q", got, c.want)
			}
		})
	}
	// The refusal takes no answer: a mixed column is refused with the answer's word at any line.
	mixed := append(caIn("10.0.5", 11), caIn("10.0.6", 10)...)
	for i := range mixed {
		if got := addressGroupFault(mixed, i, 2); got != msgClueKindAddressMixed {
			t.Errorf("addressGroupFault of two /24s, the answer's line %d = %q; want %q", i, got, msgClueKindAddressMixed)
		}
	}
	if got := addressGroupFault(caIrregular, len(caIrregular), 2); got != msgClueKindAddressGroup {
		t.Errorf("addressGroupFault with no answer's word = %q; want the refusal (fail-closed)", got)
	}
}
