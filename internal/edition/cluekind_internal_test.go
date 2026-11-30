package edition

// ADR-0056 E2 (e8) (amendment 34, A7-x PR 4f), V115: the kind of the words of one clue column, as
// clueColumnFault judges it. One case, one defect; the bounds the design left open are fixed here
// (half exactly, 8 hex digits exactly, an empty variable part, one word, upper-case hex, two and
// three hex words, the answer's kind). The address column is clueaddress_internal_test.go's. Every
// word is a placeholder.

import (
	"strings"
	"testing"
)

// ckRandomHex are 21 hex ids of 12 digits with no prefix, suffix or step in common, not even with
// one of them left out (the kind of clue a column should hold: K + 1 = 21 for K = 20).
var ckRandomHex = []string{
	"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5", "b06f3e2a9d84", "48e7c1b5f02a", "f2d90a6c3e71",
	"1b5e7f2c09ad", "9e03c6b1d7f4", "c4a1f8e20b6d", "6f2b9d0e4a13", "d81c3a5f7e02", "0e7b4d9a2c6f",
	"a5c2e0f71b98", "5d9f1b3e8c40", "8b4e6a2d0f1c", "2f6c8e1a4d5b", "e9a7d3c5b108", "4c0d2f9b6e7a",
	"b7f5a1e3c92d", "1e8a6c4f2b0d", "c39b7e5d1a64",
}

// ckDigitsOnly is a hex id of digits only (a random hex id is one 0.4% of the time), a plainly
// synthetic one (a repeated run).
const ckDigitsOnly = "123412341234"

// ckWithDigitsOnly is ckRandomHex with word i ckDigitsOnly.
func ckWithDigitsOnly(i int) []string {
	w := append([]string(nil), ckRandomHex...)
	w[i] = ckDigitsOnly
	return w
}

// ckFault is clueColumnFault of a column whose answer's word is the first, in a block of one clue.
func ckFault(words []string) string { return clueColumnFault(words, 0, 1) }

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
		{"(1) ISO 8601's basic form", []string{"alpha", "beta", "20261021T172059Z", "gamma", "delta"}, msgClueKindTime},
		// the words do not differ
		{"a variable part that is empty (a word is the shared prefix and suffix alone)", []string{"web", "web-a", "web-b", "web-c"}, msgClueKindEmpty},
		{"one word repeated", []string{"node-x", "node-x", "node-x", "node-x", "node-x"}, msgClueKindEmpty},
		// (2)
		{"(2) a counter with a shared prefix (proc-0017)", []string{"proc-0017", "proc-0018", "proc-0023", "proc-0031", "proc-0042"}, msgClueKindNumber},
		{"(2) bare numbers (pid=1234 is split at =)", []string{"1234", "5678", "911", "20431", "77"}, msgClueKindNumber},
		{"(2) sizes with a unit", []string{"4.2K", "17M", "880K", "1.5G", "12KiB"}, msgClueKindNumber},
		{"(2) half exactly", []string{"17ms", "alpha", "42ms", "beta"}, msgClueKindNumber},
		// (3)
		{"(3) short hex ids", []string{"a3f9c1", "0b7e2d", "f41c8a", "9d2b6e", "c07f3a"}, msgClueKindShortHex},
		{"(3) hex ids of 7 digits", []string{"a3f9c1e", "0b7e2d4", "f41c8a9", "9d2b6e0", "c07f3a5"}, msgClueKindShortHex},
		{"(3) upper-case hex ids count as hex", []string{"A3F9C1", "0B7E2D", "F41C8A", "9D2B6E", "C07F3A"}, msgClueKindShortHex},
		{"(3) stepped hex ids (a step of 0x101010101010 under a shared suffix)", []string{"0a1b2c3d4e5f", "1a2b3c4d5e6f", "2a3b4c5d6e7f", "3a4b5c6d7e8f", "4a5b6c7d8e9f"}, msgClueKindSteppedHex},
		{"(3) two hex ids are evenly spaced (the wider side)", []string{"7c1e9a04b3d2", "e52b8f0d6a17"}, msgClueKindSteppedHex},
		{"(3) the decoys stepped, the answer off the step (leave-one-out)", []string{"7c1e9a04b3d2", "0a1b2c3d4e5f", "1a2b3c4d5e6f", "2a3b4c5d6e7f", "3a4b5c6d7e8f"}, msgClueKindStepButOne},
		{"(3) three hex ids: two are left, evenly spaced (the wider side)", []string{"7c1e9a04b3d2", "e52b8f0d6a17", "3a9d04c7e1f5"}, msgClueKindStepButOne},
		// (4)
		{"(4) the answer's word alone a number among hex ids", ckWithDigitsOnly(0), msgClueKindAnswerKind},
		{"(4) the answer's word alone hex among names", []string{"cafe", "nginx", "sshd", "cron", "bash"}, msgClueKindAnswerKind},
		{"(4) the answer's word alone a name among hex ids", append([]string{"nginx"}, ckRandomHex[1:]...), msgClueKindAnswerKind},
		// a column of one word (defensive: K + 1 >= 2)
		{"one word", []string{"alpha"}, msgClueKindFew},
		{"no word", nil, msgClueKindFew},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ckFault(c.words); got != c.want {
				t.Errorf("clueColumnFault = %q; want %q", got, c.want)
			}
		})
	}
	if got := clueColumnFault(ckRandomHex, len(ckRandomHex), 1); got != msgClueKindNoAnswer {
		t.Errorf("clueColumnFault with no answer's word = %q; want %q (fail-closed)", got, msgClueKindNoAnswer)
	}
}

func TestClueKind_Accepts(t *testing.T) {
	cases := []struct {
		name  string
		words []string
	}{
		{"random hex ids of 12 digits (21)", ckRandomHex},
		{"random hex ids, a decoy's of digits only", ckWithDigitsOnly(3)},
		{"hex ids of 8 digits exactly", []string{"a3f9c1e7", "0b7e2d41", "f41c8a92", "9d2b6e03", "c07f3a5d"}},
		{"names", []string{"alpha", "beta", "alpha", "beta", "gamma"}},
		{"names of processes", []string{"nginx", "sshd", "cron", "bash", "python3"}},
		{"UUID v4", []string{"f47ac10b-58cc-4372-a567-0e02b2c3d479", "9b2e6d1a-3c4f-4a8b-9e7d-2f1c5b6a8e03", "1c8e4f2a-6b9d-4e3c-8a7f-5d2b0e9c1a46", "6d3a9b7e-1f2c-4c5d-b8e6-7a0f3c2d9b51", "b5f02c8d-9e4a-4b1f-a3c6-8d7e1f0a2c94"}},
		{"(2) under half, the answer's kind not alone", []string{"17ms", "alpha", "42ms", "beta", "gamma"}},
		{"(2) exponents are no numbers", []string{"1.5e3", "2.5e-3", "7E9", "alpha"}},
		{"(1) a run of digits is whole: 112:34, 12:345, 12026-10-21 and a run of 9 before T are no time", []string{"x112:34a", "q12:345b", "k12026-10-21", "zz-ab", "mm-ef", "n120261021T17"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ckFault(c.words); got != "" {
				t.Errorf("clueColumnFault = %q; want the column accepted", got)
			}
		})
	}
}

// ckNames are 19 names of processes, each with a letter that is no hex digit (so each is of the
// kind other), with no prefix or suffix in common with each other or with ckRandomHex.
var ckNames = []string{
	"nginx", "sshd", "cron", "bash", "python", "redis", "postgres", "kubelet", "etcd", "containerd",
	"runc", "journald", "rsyslog", "chronyd", "dockerd", "coredns", "haproxy", "envoy", "vault",
}

// ckMixed is a column of the first hex words of ckRandomHex (the answer's the first of them), then
// the first names words of ckNames.
func ckMixed(hex, names int) []string {
	return append(append([]string(nil), ckRandomHex[:hex]...), ckNames[:names]...)
}

// (e8) (4) with the question's threshold (the MED of security's review of the diff of PR 710):
// the words of the answer's kind, the answer's counted, are at least 2 x attempts. clueGroupFault
// is what CheckClueGroups asks of each clue column, the answer's word the first.
func TestClueKind_AnswerKindAtTheThreshold(t *testing.T) {
	// E2 without the questions passes the column of the MED (the answer's kind is not alone), so
	// the bound is the threshold's alone.
	if got := ckFault(ckMixed(2, 19)); got != "" {
		t.Fatalf("clueColumnFault of 2 hex ids and 19 names = %q; want E2 to pass it (the case of the MED)", got)
	}
	cases := []struct {
		name      string
		words     []string
		threshold int
		want      string
	}{
		{"(4) 19 names and 2 hex ids, the answer hex, 5 attempts (10)", ckMixed(2, 19), 10, msgClueKindAnswerFew},
		{"(4) 11 names and 10 hex ids, the answer hex, 5 attempts (10): at the threshold", ckMixed(10, 11), 10, ""},
		{"(4) 12 names and 9 hex ids, the answer hex, 5 attempts (10): one below", ckMixed(9, 12), 10, msgClueKindAnswerFew},
		{"(4) 21 hex ids, 5 attempts (10): one kind", ckRandomHex, 10, ""},
		{"(4) 5 names, 5 attempts (10): one kind, fewer words than the threshold (not (4)'s)", ckNames[:5], 10, ""},
		{"(4) 5 hex ids, 5 attempts (10): one kind, fewer words than the threshold (not (4)'s)", ckRandomHex[:5], 10, ""},
		{"(4) 19 names and 2 hex ids, 1 attempt (2): the old floor", ckMixed(2, 19), 2, ""},
		{"(4) 1 name and 6 hex ids, the answer hex, 3 attempts (6): at the threshold", ckMixed(6, 1), 6, ""},
		{"(4) 2 names and 5 hex ids, the answer hex, 3 attempts (6): one below", ckMixed(5, 2), 6, msgClueKindAnswerFew},
		{"(4) the answer a name, 10 names and 11 hex ids, 5 attempts (10)", append(append([]string(nil), ckNames[:10]...), ckRandomHex[:11]...), 10, ""},
		{"(4) the answer a name, 9 names and 12 hex ids, 5 attempts (10)", append(append([]string(nil), ckNames[:9]...), ckRandomHex[:12]...), 10, msgClueKindAnswerFew},
		// A column E2 refuses is E2's (one defect, one violation).
		{"the answer's word alone a number among hex ids: E2's (4), not here", ckWithDigitsOnly(0), 10, ""},
		{"a time word: E2's (1), not here", []string{"alpha", "beta", "17:20:59", "gamma", "delta"}, 10, ""},
		// An address column is held to its groups, whatever E2 says of it.
		{"an address column, the answer alone in its /24", []string{"10.0.9.77", "10.0.5.3", "10.0.5.77", "10.0.5.140", "10.0.5.201"}, 2, msgClueKindAddressGroup},
		{"an address column, the answer's /24 of 2", []string{"10.0.5.3", "10.0.5.77", "10.0.6.9", "10.0.6.140", "10.0.7.31"}, 2, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clueGroupFault(c.words, 0, 1, c.threshold); got != c.want {
				t.Errorf("clueGroupFault = %q; want %q", got, c.want)
			}
		})
	}
	// clueGroupAsked: what needs the question (so is refused without one, fail-closed).
	for _, c := range []struct {
		name  string
		words []string
		want  bool
	}{
		{"two kinds", ckMixed(2, 19), true},
		{"one kind (hex ids)", ckRandomHex, false},
		{"one kind (names)", ckNames[:5], false},
		{"an address column", []string{"10.0.5.3", "10.0.5.77", "10.0.6.9", "10.0.6.140", "10.0.7.31"}, true},
		{"a column E2 refuses", ckWithDigitsOnly(0), false},
	} {
		if got := clueGroupAsked(c.words, 0, 1); got != c.want {
			t.Errorf("clueGroupAsked of %s = %v; want %v", c.name, got, c.want)
		}
	}
	for _, msg := range []string{msgClueKindAnswerFew, msgClueGroupNoQ} {
		for _, part := range []string{"(e8)", "(4)", "2 x attempts"} {
			if !strings.Contains(msg, part) {
				t.Errorf("the refusal %q does not say %q", msg, part)
			}
		}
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
		{"17", true}, {"0017", true}, {"1.5", true}, {"10.0.3.17", true}, {"-1", true},
		{"4.2K", true}, {"12KiB", true}, {"12KiBs", false}, {"1e5", false}, {"2.5e-3", false},
		{"e5", false}, {"x1", false}, {".", false}, {"4k2", false},
	} {
		if got := isDecimalNumber(c.v); got != c.want {
			t.Errorf("isDecimalNumber(%q) = %v; want %v", c.v, got, c.want)
		}
	}
	for _, c := range []struct {
		v    string
		want int
	}{
		{ckDigitsOnly, clueKindNumber}, {"17ms", clueKindNumber}, {"7c1e9a04b3d2", clueKindHex}, {"CAFE", clueKindHex},
		{"cafe", clueKindHex}, {"nginx", clueKindOther}, {"7c1e-9a04", clueKindOther},
	} {
		if got := clueKind(c.v); got != c.want {
			t.Errorf("clueKind(%q) = %d; want %d", c.v, got, c.want)
		}
	}
	for _, c := range []struct {
		w    string
		want bool
	}{
		{"9:05", true}, {"09:05", true}, {"a9:05b", true}, {"109:05", false}, {"9:051", false}, {"9:5", false},
		{"2026-10-21", true}, {"2026/10/21", true}, {"2026-10/21", true}, {"12026-10-21", false},
		{"2026-10-211", false}, {"2026-1-21", false}, {"7c1e9a04b3d2", false}, {"10.0.12.34", false},
		{"20261021T172059Z", true}, {"x20261021t0930", true}, {"20261021T1", false}, {"120261021T17", false},
		{"2026102T1720", false},
	} {
		if got := holdsTimeOrDate(c.w); got != c.want {
			t.Errorf("holdsTimeOrDate(%q) = %v; want %v", c.w, got, c.want)
		}
	}
}
