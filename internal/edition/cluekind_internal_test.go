package edition

// ADR-0056 E2 (e8) (amendment 34, A7-x PR 4f), V115: the kind of the words of one clue column, as
// clueColumnFault judges it. One case, one defect; the bounds the design left open are fixed here
// (half exactly, 8 hex digits exactly, an empty variable part, one word, upper-case hex, two and
// three hex words, the answer's kind). (3') (amendment 36, A7-x PR 4g) is TestClueKind_RepeatedStep
// and TestClueKind_RepeatedStepParts. The address column is clueaddress_internal_test.go's. Every
// word is a placeholder (synthetic: built in the test, never the values of a past clue).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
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

// (e8) (4) with the question (amendment 37, narrowing the MED of security's review of the diff of
// PR 710): a column of two kinds or more is refused, whatever the threshold and whichever kind the
// answer is of; a column of one kind passes. clueGroupFault is what CheckClueGroups asks of each
// clue column, the answer's word the first.
func TestClueKind_MixedKinds(t *testing.T) {
	// E2 without the questions passes the column of the MED (the answer's kind is not alone), so
	// the refusal is the groups' alone.
	if got := ckFault(ckMixed(2, 19)); got != "" {
		t.Fatalf("clueColumnFault of 2 hex ids and 19 names = %q; want E2 to pass it (the case of the MED)", got)
	}
	answerName := func(names, hex int) []string {
		return append(append([]string(nil), ckNames[:names]...), ckRandomHex[:hex]...)
	}
	cases := []struct {
		name      string
		words     []string
		threshold int
		want      string
	}{
		{"(4) 19 names and 2 hex ids, the answer hex, 5 attempts (10)", ckMixed(2, 19), 10, msgClueKindMixedKinds},
		{"(4) 19 names and 2 hex ids, the answer hex, 1 attempt (2): no threshold lets it pass", ckMixed(2, 19), 2, msgClueKindMixedKinds},
		{"(4) 11 names and 10 hex ids, the answer hex (the larger side was the threshold's before)", ckMixed(10, 11), 10, msgClueKindMixedKinds},
		{"(4) 1 name and 6 hex ids, the answer hex, 3 attempts (6)", ckMixed(6, 1), 6, msgClueKindMixedKinds},
		{"(4) 12 names and 9 hex ids, the answer a name (the larger side)", answerName(12, 9), 2, msgClueKindMixedKinds},
		{"(4) 9 names and 12 hex ids, the answer a name (the smaller side)", answerName(9, 12), 2, msgClueKindMixedKinds},
		{"(4) 21 hex ids, 5 attempts (10): one kind", ckRandomHex, 10, ""},
		{"(4) 5 names, 5 attempts (10): one kind, fewer words than the threshold (not (4)'s)", ckNames[:5], 10, ""},
		{"(4) 5 hex ids, 5 attempts (10): one kind, fewer words than the threshold (not (4)'s)", ckRandomHex[:5], 10, ""},
		// A column E2 refuses is E2's (one defect, one violation).
		{"the answer's word alone a number among hex ids: E2's (4), not here", ckWithDigitsOnly(0), 10, ""},
		{"a time word: E2's (1), not here", []string{"alpha", "beta", "17:20:59", "gamma", "delta"}, 10, ""},
		// An address column is held to its groups, whatever E2 says of it.
		{"an address column, the answer alone in its /24", []string{"10.0.9.77", "10.0.5.3", "10.0.5.77", "10.0.5.140", "10.0.5.201"}, 2, msgClueKindAddressMixed},
		{"an address column of three /24s, the answer's /24 of 2", []string{"10.0.5.3", "10.0.5.77", "10.0.6.9", "10.0.6.140", "10.0.7.31"}, 2, msgClueKindAddressMixed},
		{"an address column of one /24", []string{"10.0.5.3", "10.0.5.77", "10.0.5.9", "10.0.5.140", "10.0.5.31"}, 2, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clueGroupFault(c.words, 0, 1, c.threshold); got != c.want {
				t.Errorf("clueGroupFault = %q; want %q", got, c.want)
			}
		})
	}
	// The refusal takes no answer: a mixed column is refused with the answer's word at any line.
	mixed := ckMixed(9, 12)
	for i := range mixed {
		if got := clueGroupFault(mixed, i, 1, 2); got != msgClueKindMixedKinds {
			t.Errorf("clueGroupFault of 9 hex ids and 12 names, the answer's line %d = %q; want %q", i, got, msgClueKindMixedKinds)
		}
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
	for msg, parts := range map[string][]string{
		msgClueKindMixedKinds:   {"(e8) (4)", "two kinds", "amendment 37"},
		msgClueKindAddressMixed: {"(e8)", "groups", "neither in one group nor each in a group of its own", "amendment 37"},
		msgClueGroupNoQ:         {"(e8)", "(4)", "2 x attempts"},
	} {
		for _, part := range parts {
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

// ckSHA256Hex is n hex ids of the given number of digits, each the first digits of the SHA-256 of
// "clue-<i>": random-looking, synthetic, and the same on every run.
func ckSHA256Hex(n, digits int) []string {
	out := make([]string, n)
	for i := range out {
		sum := sha256.Sum256([]byte(fmt.Sprintf("clue-%d", i)))
		out[i] = hex.EncodeToString(sum[:])[:digits]
	}
	return out
}

// ckAdd is the hex id x + d (hex both), written in as many digits as x.
func ckAdd(t *testing.T, x, d string) string {
	t.Helper()
	a, ok1 := new(big.Int).SetString(x, 16)
	b, ok2 := new(big.Int).SetString(d, 16)
	if !ok1 || !ok2 {
		t.Fatalf("ckAdd(%q, %q): not hex", x, d)
	}
	return fmt.Sprintf("%0*x", len(x), a.Add(a, b))
}

// ckStair is n hex ids from base, each step more than the one before (an integer stair; its digits
// carry where they pass f).
func ckStair(t *testing.T, base, step string, n int) []string {
	t.Helper()
	out := []string{base}
	for len(out) < n {
		out = append(out, ckAdd(t, out[len(out)-1], step))
	}
	return out
}

// ckOnceEach are 5 hex ids of 8 digits that differ in their first and last digits only, chosen so
// that no two pairs are the same distance apart as integers, nor differ digit by digit in the same
// way (either way round), and (3) passes: the green bound of (3').
var ckOnceEach = []string{"17e3a9d2", "37e3a9d7", "67e3a9d1", "a7e3a9dc", "d7e3a9d4"}

// (e8) (3') (amendment 36, A7-x PR 4g), V115: a repeated step among the hex ids of a column that (3)
// passes. A step is any pair, not only neighbours, so exactly two pairs one distance apart (three
// words a, a+d, a+2d: {a, a+d} and {a+d, a+2d}) are refused, and a column every distance of which is
// held by one pair passes. Every column here passes (3) (none is evenly spaced, not even with one
// word left out).
func TestClueKind_RepeatedStep(t *testing.T) {
	stair := append(ckStair(t, "3c5a17e9b204", "111", 14), ckRandomHex[:7]...)
	var siblings []string
	for _, w := range ckRandomHex[:7] {
		siblings = append(siblings, w, ckAdd(t, w, "10"))
	}
	siblings = append(siblings, ckRandomHex[7:14]...)
	refused := []struct {
		name  string
		words []string
		want  string
	}{
		{"a stair of 14 (one integer step, its digits carrying) and 7 random ids", stair, msgClueKindSameStep},
		{"7 siblings (7 pairs one step apart) and 7 random ids", siblings, msgClueKindSameStep},
		// 0, 1, 2, 6 and 13 times 0x10000001 above a base: the distance 0x10000001 is held by
		// exactly two pairs, every other distance by one.
		{"exactly two pairs one step apart: three evenly spaced among five", []string{"2b5c7d90", "3b5c7d91", "4b5c7d92", "8b5c7d96", "fb5c7d9d"}, msgClueKindSameStep},
		// 0, 1, 5, 6 and 13 times 0x10000001: {0, 1} and {5, 6}, {0, 5} and {1, 6}, no word shared.
		{"two pairs one step apart, no word shared", []string{"2b5c7d90", "3b5c7d91", "7b5c7d95", "8b5c7d96", "fb5c7d9d"}, msgClueKindSameStep},
		// The first digits 2, 5, 8, c, e and the last a, d, 0, 7, 2: the first three words step by
		// 3 in both digits, the last digit wrapping past f (so their integers are not evenly
		// spaced, and no two pairs are the same distance apart).
		{"a stair written digit by digit (its integers carry)", []string{"24c9e1ba", "54c9e1bd", "84c9e1b0", "c4c9e1b7", "e4c9e1b2"}, msgClueKindSameDigits},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			if got := hexColumnFault(variableParts(c.words)); got != c.want {
				t.Errorf("hexColumnFault = %q; want %q", got, c.want)
			}
		})
	}
	for _, c := range []struct {
		name  string
		words []string
	}{
		{"every distance held by one pair", ckOnceEach},
		{"21 random ids of 12 digits (SHA-256)", ckSHA256Hex(21, 12)},
		{"21 random ids of 8 digits (SHA-256; refused by chance about 1e-5 of the time)", ckSHA256Hex(21, 8)},
		{"21 random ids of 12 digits (the fixture's)", ckRandomHex},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := hexColumnFault(variableParts(c.words)); got != "" {
				t.Errorf("hexColumnFault = %q; want the column accepted", got)
			}
		})
	}
	// Through clueColumnFault: (3') comes after (3), and before (4).
	if got := ckFault([]string{"2b5c7d90", "3b5c7d91", "4b5c7d92", "8b5c7d96", "fb5c7d9d"}); got != msgClueKindSameStep {
		t.Errorf("clueColumnFault of three evenly spaced among five = %q; want %q", got, msgClueKindSameStep)
	}
	if got := ckFault([]string{"0a1b2c3d4e5f", "1a2b3c4d5e6f", "2a3b4c5d6e7f", "3a4b5c6d7e8f", "4a5b6c7d8e9f"}); got != msgClueKindSteppedHex {
		t.Errorf("clueColumnFault of a stair (3) refuses = %q; want (3)'s %q", got, msgClueKindSteppedHex)
	}
	if got := ckFault(ckOnceEach); got != "" {
		t.Errorf("clueColumnFault of every distance held once = %q; want the column accepted", got)
	}
	for _, msg := range []string{msgClueKindSameStep, msgClueKindSameDigits} {
		if !strings.Contains(msg, "(e8) (3')") {
			t.Errorf("the refusal %q does not say (e8) (3')", msg)
		}
	}
}

// The two counts of (3'), at their bounds.
func TestClueKind_RepeatedStepParts(t *testing.T) {
	ints := func(xs ...int64) []*big.Int {
		out := make([]*big.Int, len(xs))
		for i, x := range xs {
			out[i] = big.NewInt(x)
		}
		return out
	}
	for _, c := range []struct {
		name string
		vals []*big.Int
		want bool
	}{
		{"three evenly spaced: two pairs share the step", ints(10, 17, 24), true},
		{"two pairs one step apart, no value shared", ints(10, 13, 40, 43), true},
		{"every distance once", ints(0, 1, 4, 6), false},
		{"two values: one distance", ints(5, 9), false},
		{"a value twice is no step of its own (distance 0)", ints(5, 5), false},
		{"a value twice and a third: two pairs one distance apart (the wider side)", ints(5, 5, 9), true},
	} {
		if got := repeatedStep(c.vals); got != c.want {
			t.Errorf("repeatedStep (%s) = %v; want %v", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		name string
		vars []string
		want bool
	}{
		{"three words stepping digit by digit", []string{"a0", "b1", "c2"}, true},
		{"upper and lower case are one digit", []string{"a0", "B1", "c2"}, true},
		{"the same step either way round (the words out of order)", []string{"11", "00", "22"}, true},
		{"a wrap past f is one step", []string{"e0", "f1", "02"}, true},
		{"words of another length are not paired", []string{"00", "11", "22f"}, false},
		{"every pair differs in its own way", []string{"00", "13", "27"}, false},
		{"a word twice is no step of its own", []string{"5a", "5a"}, false},
		{"a word twice and a third: two pairs one step apart (the wider side)", []string{"5a", "5a", "c3"}, true},
	} {
		if got := repeatedDigitStep(c.vars); got != c.want {
			t.Errorf("repeatedDigitStep (%s) = %v; want %v", c.name, got, c.want)
		}
	}
}
