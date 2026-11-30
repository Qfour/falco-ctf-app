package edition

// ADR-0056 E2 (e8), the address column (amendment 34, A7-x PR 4f; the CoS's provisional decision of
// 2026-11-30, security-engineer's judgment pending at PR 4f's R1): a column all of whose words are
// IPv4 dotted quads is not held to (2) and (3), and is refused when an address is in it twice or
// the addresses are evenly spaced. This file goes with clueaddress.go if the decision is refused.
// Every address is a placeholder (private and documentation ranges).

import "testing"

// caIrregular are 21 addresses of no step and no repeat, some of them in one /24 (the kind of
// column challenge 51's plan holds). (2) alone would refuse them: every word is a number.
var caIrregular = []string{
	"10.4.17.203", "172.16.9.41", "192.168.3.77", "10.88.0.5", "203.0.113.42", "198.51.100.7",
	"10.4.17.9", "172.16.200.3", "100.64.12.250", "10.0.0.17", "10.0.0.203", "192.0.2.55",
	"172.31.4.128", "10.12.7.66", "198.18.0.91", "203.0.113.8", "10.200.1.1", "172.20.33.14",
	"192.168.77.2", "100.64.0.199", "10.9.250.31",
}

// caWith is caIrregular's first five with word i replaced.
func caWith(i int, w string) []string {
	out := append([]string(nil), caIrregular[:5]...)
	out[i] = w
	return out
}

func TestClueAddress_Columns(t *testing.T) {
	cases := []struct {
		name  string
		words []string
		want  string
	}{
		{"21 irregular addresses: accepted", caIrregular, ""},
		{"evenly spaced in the last octet", []string{"10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40", "10.0.0.50"}, msgClueKindAddressStepped},
		{"evenly spaced across an octet (as 32-bit integers)", []string{"10.0.1.14", "10.0.0.250", "10.0.1.4"}, msgClueKindAddressStepped},
		{"one address twice", []string{"10.4.17.203", "172.16.9.41", "10.4.17.203", "192.168.3.77"}, msgClueKindAddressTwice},
		{"two addresses (fewer than three: evenly spaced, the wider side)", []string{"10.4.17.203", "172.16.9.41"}, msgClueKindAddressStepped},
		// Not an address column: held to (2), where every word here is a number.
		{"addresses and a number: (2)", caWith(3, "4096"), msgClueKindNumber},
		{"an octet with a leading zero is no address: (2)", caWith(1, "172.16.09.41"), msgClueKindNumber},
		{"an octet over 255 is no address: (2)", caWith(1, "10.0.256.1"), msgClueKindNumber},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clueColumnFault(c.words); got != c.want {
				t.Errorf("clueColumnFault = %q; want %q", got, c.want)
			}
		})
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
