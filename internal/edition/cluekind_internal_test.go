package edition

// ADR-0056 E2 (e8) (amendment 34, A7-x PR 4f), V115: the kind of the words of one clue column, as
// clueColumnFault judges it. One case, one defect; the bounds the design left open are fixed here
// (half exactly, 8 hex digits exactly, an empty variable part, one word, upper-case hex, two hex
// words). The address column is clueaddress_internal_test.go's. Every word is a placeholder.

import "testing"

// ckRandomHex are 21 hex ids of 12 digits with no prefix, suffix or step in common (the kind of
// clue a column should hold: K + 1 = 21 for K = 20).
var ckRandomHex = []string{
	"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "b06f3e2a9d84", "48e7c1b5f02a", "f2d90a6c3e71",
	"1b5e7f2c09ad", "9e03c6b1d7f4", "c4a1f8e20b6d", "6f2b9d0e4a13", "d81c3a5f7e02", "0e7b4d9a2c6f",
	"a5c2e0f71b98", "5d9f1b3e8c40", "8b4e6a2d0f1c", "2f6c8e1a4d5b", "e9a7d3c5b108", "4c0d2f9b6e7a",
	"b7f5a1e3c92d", "1e8a6c4f2b0d", "c39b7e5d1a64",
}

// ckWithDigitsOnly is ckRandomHex with one id of digits only (a random hex id is one 0.4% of the
// time): one number of 21, under half.
func ckWithDigitsOnly() []string {
	w := append([]string(nil), ckRandomHex...)
	w[3] = "509183726450"
	return w
}

func TestClueKind_Refusals(t *testing.T) {
	cases := []struct {
		name  string
		words []string
		want  string
	}{
		// (1): one word of the column is enough.
		{"(1) a time of RFC 3339", []string{"alpha", "beta", "2026-10-21T16:28:00Z", "gamma", "delta"}, msgClueKindTime},
		{"(1) H:MM:SS", []string{"alpha", "beta", "17:20:59", "gamma", "delta"}, msgClueKindTime},
		{"(1) H:MM with a fraction of a second", []string{"alpha", "beta", "17:20:59.125", "gamma", "delta"}, msgClueKindTime},
		{"(1) H:MM inside a word", []string{"alpha", "beta", "run-9:05", "gamma", "delta"}, msgClueKindTime},
		{"(1) an offset alone", []string{"alpha", "beta", "x+09:00", "gamma", "delta"}, msgClueKindTime},
		{"(1) a date YYYY-MM-DD", []string{"alpha", "beta", "2026-10-21", "gamma", "delta"}, msgClueKindTime},
		{"(1) a date YYYY/MM/DD inside a word", []string{"alpha", "beta", "log-2026/10/21.gz", "gamma", "delta"}, msgClueKindTime},
		// (2)
		{"(2) a counter with a shared prefix (proc-0017)", []string{"proc-0017", "proc-0018", "proc-0023", "proc-0031", "proc-0042"}, msgClueKindNumber},
		{"(2) bare numbers (pid=1234 is split at =)", []string{"1234", "5678", "911", "20431", "77"}, msgClueKindNumber},
		{"(2) sizes with a unit", []string{"4.2K", "17M", "880K", "1.5G", "12KiB"}, msgClueKindNumber},
		{"(2) half exactly", []string{"17ms", "alpha", "42ms", "beta"}, msgClueKindNumber},
		{"(2) an empty variable part counts as a number (the wider side)", []string{"web", "web-a", "web-b", "web-1"}, msgClueKindNumber},
		// (3)
		{"(3) short hex ids", []string{"a3f9c1", "0b7e2d", "f41c8a", "9d2b6e", "c07f3a"}, msgClueKindShortHex},
		{"(3) hex ids of 7 digits", []string{"a3f9c1e", "0b7e2d4", "f41c8a9", "9d2b6e0", "c07f3a5"}, msgClueKindShortHex},
		{"(3) upper-case hex ids count as hex", []string{"A3F9C1", "0B7E2D", "F41C8A", "9D2B6E", "C07F3A"}, msgClueKindShortHex},
		{"(3) stepped hex ids (a step of 0x101010101010 under a shared suffix)", []string{"0a1b2c3d4e5f", "1a2b3c4d5e6f", "2a3b4c5d6e7f", "3a4b5c6d7e8f", "4a5b6c7d8e9f"}, msgClueKindSteppedHex},
		{"(3) two hex ids are evenly spaced (the wider side)", []string{"7c1e9a04b3d2", "e52b8f0d6a17"}, msgClueKindSteppedHex},
		// a column of one word (defensive: K + 1 >= 2)
		{"one word", []string{"alpha"}, msgClueKindFew},
		{"no word", nil, msgClueKindFew},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clueColumnFault(c.words); got != c.want {
				t.Errorf("clueColumnFault = %q; want %q", got, c.want)
			}
		})
	}
}

func TestClueKind_Accepts(t *testing.T) {
	cases := []struct {
		name  string
		words []string
	}{
		{"random hex ids of 12 digits (21)", ckRandomHex},
		{"random hex ids, one of them digits only", ckWithDigitsOnly()},
		{"hex ids of 8 digits exactly", []string{"a3f9c1e7", "0b7e2d41", "f41c8a92", "9d2b6e03", "c07f3a5d"}},
		{"names", []string{"alpha", "beta", "alpha", "beta", "gamma"}},
		{"names of processes", []string{"nginx", "sshd", "cron", "bash", "python3"}},
		{"UUID v4", []string{"f47ac10b-58cc-4372-a567-0e02b2c3d479", "9b2e6d1a-3c4f-4a8b-9e7d-2f1c5b6a8e03", "1c8e4f2a-6b9d-4e3c-8a7f-5d2b0e9c1a46", "6d3a9b7e-1f2c-4c5d-b8e6-7a0f3c2d9b51", "b5f02c8d-9e4a-4b1f-a3c6-8d7e1f0a2c94"}},
		{"(2) under half", []string{"17ms", "alpha", "42ms", "beta", "gamma"}},
		{"(2) exponents are no numbers", []string{"1.5e3", "2.5e-3", "7E9", "alpha"}},
		{"(1) a run of digits is whole: 112:34, 12:345 and 12026-10-21 are no time", []string{"x112:34a", "q12:345b", "k12026-10-21", "zz-ab", "mm-ef"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clueColumnFault(c.words); got != "" {
				t.Errorf("clueColumnFault = %q; want the column accepted", got)
			}
		})
	}
}

// The parts the checks read, at their bounds.
func TestClueKind_Parts(t *testing.T) {
	vp := variableParts([]string{"proc-0017", "proc-0018", "proc-0123"})
	if want := []string{"017", "018", "123"}; len(vp) != 3 || vp[0] != want[0] || vp[1] != want[1] || vp[2] != want[2] {
		t.Errorf("variableParts = %q; want %q", vp, want)
	}
	vp = variableParts([]string{"ab", "abb"})
	if len(vp) != 2 || vp[0] != "" || vp[1] != "b" {
		t.Errorf("variableParts of a word that is the prefix = %q; want an empty part and b", vp)
	}
	for _, c := range []struct {
		v    string
		want bool
	}{
		{"", true}, {"17", true}, {"0017", true}, {"1.5", true}, {"10.0.3.17", true}, {"-1", true},
		{"4.2K", true}, {"12KiB", true}, {"12KiBs", false}, {"1e5", false}, {"2.5e-3", false},
		{"e5", false}, {"x1", false}, {".", false}, {"4k2", false},
	} {
		if got := isDecimalNumber(c.v); got != c.want {
			t.Errorf("isDecimalNumber(%q) = %v; want %v", c.v, got, c.want)
		}
	}
	for _, c := range []struct {
		w    string
		want bool
	}{
		{"9:05", true}, {"09:05", true}, {"a9:05b", true}, {"109:05", false}, {"9:051", false}, {"9:5", false},
		{"2026-10-21", true}, {"2026/10/21", true}, {"2026-10/21", true}, {"12026-10-21", false},
		{"2026-10-211", false}, {"2026-1-21", false}, {"7c1e9a04b3d2", false}, {"10.0.12.34", false},
	} {
		if got := holdsTimeOrDate(c.w); got != c.want {
			t.Errorf("holdsTimeOrDate(%q) = %v; want %v", c.w, got, c.want)
		}
	}
}
