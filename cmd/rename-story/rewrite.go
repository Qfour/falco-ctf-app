package main

import (
	"bytes"
	"sort"
)

// oldWord is the word the rename removes. Residue is every place it is left (ASCII case
// folded), outside the keep literals of the file.
const oldWord = "scenario"

// change is one replacement: the rule (index into renameMap.words) and the 1-based line.
type change struct {
	rule int
	line int
}

// rewrite replaces the word rows in src and returns the result and the replacements made.
// At each position the longest matching old word that sits on word boundaries wins (the
// rows are sorted longest first). Bytes inside an occurrence of a keep literal are copied as
// they are. A replacement never adds or removes a line, so line numbers stay valid.
func rewrite(src []byte, words []wordRule, keeps []string) ([]byte, []change) {
	return rewriteIn(src, words, keeps, notDisplay)
}

// rewriteIn is rewrite in a file of display kind display (in a display path the display
// words of displayword.go are copied as they are, too).
func rewriteIn(src []byte, words []wordRule, keeps []string, display displayKind) ([]byte, []change) {
	protected := guard(src, keeps, display)
	out := make([]byte, 0, len(src))
	var changes []change
	line := 1
	for i := 0; i < len(src); {
		if !protected[i] {
			if r, ok := matchWord(src, i, words, protected); ok {
				out = append(out, words[r].new...)
				changes = append(changes, change{rule: r, line: line})
				line += bytes.Count([]byte(words[r].old), []byte{'\n'})
				i += len(words[r].old)
				continue
			}
		}
		if src[i] == '\n' {
			line++
		}
		out = append(out, src[i])
		i++
	}
	return out, changes
}

// matchWord is the first rule (longest first) whose old word starts at i, lies outside the
// protected bytes and sits on word boundaries.
func matchWord(src []byte, i int, words []wordRule, protected []bool) (int, bool) {
	for r, w := range words {
		end := i + len(w.old)
		if end > len(src) || !bytes.Equal(src[i:end], []byte(w.old)) {
			continue
		}
		if anyTrue(protected[i:end]) || !onBoundary(src, i, end, w.old) {
			continue
		}
		return r, true
	}
	return 0, false
}

// onBoundary decides whether old, found at src[start:end], is a word of its own. It looks at
// the case of the first and the last letter of old:
//
//   - left: a lowercase first letter (scenario) or an all-capitals word (SCENARIO) must not
//     follow a letter or a digit; a capitalised one (Scenario) starts a camelCase word and
//     may follow anything (loadScenario, hasScenario).
//   - right: a lowercase last letter must not be followed by a lowercase letter (so
//     `scenario` does not match inside `scenarios`, but does in `scenarioFile`); an upper-
//     case last letter must not be followed by a letter (SCENARIO_FILE yes, SCENARIOS no).
//
// An edge that is not a letter (`--scenario`, `scenario:`) is not checked on that side.
func onBoundary(src []byte, start, end int, old string) bool {
	first, last := old[0], old[len(old)-1]
	if start > 0 && isLetter(first) {
		prev := src[start-1]
		capitalised := isUpper(first) && !allUpper(old)
		if !capitalised && (isLetter(prev) || isDigit(prev)) {
			return false
		}
	}
	if end < len(src) && isLetter(last) {
		next := src[end]
		if isLower(last) && isLower(next) {
			return false
		}
		if isUpper(last) && isLetter(next) {
			return false
		}
	}
	return true
}

// protect marks the bytes of every occurrence of a keep literal (longest literal first, an
// occurrence that overlaps a marked one is not marked again).
func protect(src []byte, keeps []string) []bool {
	marked := make([]bool, len(src))
	sorted := append([]string(nil), keeps...)
	sort.SliceStable(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	for _, k := range sorted {
		if k == "" {
			continue
		}
		lit := []byte(k)
		for off := 0; ; {
			j := bytes.Index(src[off:], lit)
			if j < 0 {
				break
			}
			s := off + j
			if !anyTrue(marked[s : s+len(lit)]) {
				for x := s; x < s+len(lit); x++ {
					marked[x] = true
				}
			}
			off = s + 1
		}
	}
	return marked
}

// residue is each 1-based line of src where the old word is left (ASCII case folded),
// outside the keep literals, once per occurrence.
func residue(src []byte, keeps []string) []int {
	return residueIn(src, keeps, notDisplay)
}

// residueIn is residue in a file of display kind display (in a display path the display
// words are not residue).
func residueIn(src []byte, keeps []string, display displayKind) []int {
	protected := guard(src, keeps, display)
	lower := asciiLower(src) // byte for byte, so every offset stays the same
	var lines []int
	for off := 0; ; {
		j := bytes.Index(lower[off:], []byte(oldWord))
		if j < 0 {
			break
		}
		s := off + j
		if !anyTrue(protected[s : s+len(oldWord)]) {
			lines = append(lines, 1+bytes.Count(src[:s], []byte{'\n'}))
		}
		off = s + 1
	}
	return lines
}

// keepUsed reports whether literal occurs in src (a keep row that matches nothing is stale).
func keepUsed(src []byte, literal string) bool {
	return bytes.Contains(src, []byte(literal))
}

func anyTrue(b []bool) bool {
	for _, v := range b {
		if v {
			return true
		}
	}
	return false
}

func isLower(b byte) bool  { return 'a' <= b && b <= 'z' }
func isUpper(b byte) bool  { return 'A' <= b && b <= 'Z' }
func isLetter(b byte) bool { return isLower(b) || isUpper(b) }
func isDigit(b byte) bool  { return '0' <= b && b <= '9' }

// allUpper reports whether s has letters and none of them is lowercase (SCENARIO_FILE).
func allUpper(s string) bool {
	seen := false
	for i := 0; i < len(s); i++ {
		if isLower(s[i]) {
			return false
		}
		if isUpper(s[i]) {
			seen = true
		}
	}
	return seen
}

// asciiLower lowers A-Z only. bytes.ToLower is not used: it folds non-ASCII letters too, and
// some of them change length, which would move the offsets residue reads.
func asciiLower(src []byte) []byte {
	out := make([]byte, len(src))
	for i, b := range src {
		if isUpper(b) {
			b += 'a' - 'A'
		}
		out[i] = b
	}
	return out
}

// isBinary is the heuristic git uses: a NUL byte in the first 8000 bytes.
func isBinary(src []byte) bool {
	n := len(src)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(src[:n], 0) >= 0
}
