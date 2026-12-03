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

// displayWords are the two spellings, the longer first.
var displayWords = [][]byte{[]byte("Scenarios"), []byte("Scenario")}

// displayMarks marks the bytes of every display word of src.
func displayMarks(src []byte) []bool {
	marked := make([]bool, len(src))
	for i := range src {
		if i > 0 && joinsWord(src[i-1]) {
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

// guard is the bytes a rewrite and the residue leave alone: the keep literals, and in a
// display path the display words.
func guard(src []byte, keeps []string, display bool) []bool {
	marked := protect(src, keeps)
	if display {
		for i, d := range displayMarks(src) {
			if d {
				marked[i] = true
			}
		}
	}
	return marked
}
