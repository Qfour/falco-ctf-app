package main

import "bytes"

// The display word (ADR-0057 追補 5). On the participant's screen a single challenge is
// called "Scenario" (CEO 2026-12-02, C7), while in the code paths the old word is held to
// zero (D1 / V2), so that the old word cannot come back as an identifier with the opposite
// meaning (the composition). In a display path (a `display` row of rename-map.tsv) and only
// there, the two spellings below are left as they are, and only as a word of a sentence:
// a capital S then lowercase letters, with neither neighbour an identifier byte
// [A-Za-z0-9_$] nor one of `-` `.` `/` `:` (which join a word into a name, a path, a key or
// a template field: data-scenario, {{.Scenario}}, scenario/, Scenario:). As a regular
// expression:
//
//	(^|[^A-Za-z0-9_$./:-])Scenarios?([^A-Za-z0-9_$./:-]|$)
//
// A neighbour is only looked at, never consumed, so "Scenario Scenarios" is two words.
// The lowercase word, the all-capitals word, any mixed case and every identifier form stay
// failures in a display path too.
//
// A display path that is a Go file (a generated fragment, a golden, each on a literal row)
// holds the text in Go string literals, where a line break or a tab before the word is the
// escape `\n` / `\t` / `\r`: there, and only there, such an escape before the word is a
// boundary, when the backslash is itself unescaped (an odd run of backslashes: `\\nScenario`
// is a backslash then a literal n, and stays a failure). In a template, YAML or Markdown
// file `\n` is two literal bytes and is not read this way. (`\"` needs no rule: `"` is not a
// byte that joins a word.)

// displayKind is what a path is to the display word.
type displayKind int

const (
	// notDisplay is not a display path: the display word is a failure.
	notDisplay displayKind = iota
	// displayText is a display path of text (template, YAML, Markdown).
	displayText
	// displayGo is a display path that is a Go file: an escape before the word is a boundary.
	displayGo
)

// displayWords are the two spellings, the longer first.
var displayWords = [][]byte{[]byte("Scenarios"), []byte("Scenario")}

// displayMarks marks the bytes of every display word of src, a file of kind k (not
// notDisplay).
func displayMarks(src []byte, k displayKind) []bool {
	marked := make([]bool, len(src))
	for i := range src {
		if i > 0 && joinsWord(src[i-1]) && !(k == displayGo && afterGoEscape(src, i)) {
			continue
		}
		for _, w := range displayWords {
			end := i + len(w)
			if !bytes.HasPrefix(src[i:], w) || (end < len(src) && joinsWord(src[end])) {
				continue
			}
			for x := i; x < end; x++ {
				marked[x] = true
			}
			break
		}
	}
	return marked
}

// joinsWord reports whether b, next to the word, makes it part of a name rather than a
// word of a sentence.
func joinsWord(b byte) bool {
	return isLetter(b) || isDigit(b) || b == '_' || b == '$' || b == '-' || b == '.' || b == '/' || b == ':'
}

// afterGoEscape reports whether src[i] follows a Go escape of a line break or a tab
// (`\n`, `\t`, `\r`) whose backslash is not itself escaped: an odd number of backslashes
// right before the letter.
func afterGoEscape(src []byte, i int) bool {
	if i < 2 {
		return false
	}
	switch src[i-1] {
	case 'n', 't', 'r':
	default:
		return false
	}
	n := 0
	for j := i - 2; j >= 0 && src[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// guard is the bytes a rewrite and the residue leave alone: the keep literals, and in a
// display path (k not notDisplay) the display words.
func guard(src []byte, keeps []string, k displayKind) []bool {
	marked := protect(src, keeps)
	if k != notDisplay {
		for i, d := range displayMarks(src, k) {
			if d {
				marked[i] = true
			}
		}
	}
	return marked
}
