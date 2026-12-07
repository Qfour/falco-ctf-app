package editiontest

import "regexp"

// hexIDs is the hex ids that a render's output and its messages carry by their grammar, and that
// are random (the run id, 128 bits of crypto/rand; the suffix of a temporary name, 64 bits) or
// derived from the key (the fingerprint and the scope digest): a run id (`run=` of the one line of
// a render, `run-id TAB` of the render record) is 32 lower-case hex digits, a fingerprint
// (`key-fingerprint=` or `key-fingerprint TAB`) and a scope digest (`scope TAB`) are 64, and a
// temporary name beside an output (`.tmp-` or `.old-`) ends in 16. Each is matched whole: the
// closing \b means a run of hex digits longer than the grammar is not an id, so a value written
// next to an id (glued before or after it) is not scrubbed with it.
var hexIDs = regexp.MustCompile(`(run=|run-id\t)[0-9a-f]{32}\b|(key-fingerprint[=\t]|scope\t)[0-9a-f]{64}\b|(\.(?:tmp|old)-)[0-9a-f]{16}\b`)

// WithoutHexIDs is text with the hex digits of each id that hexIDs describes replaced by `<id>`
// (what names the id is kept).
//
// A test that asks "is this value (a short random token of the render: 4 hex digits is one) in
// this output?" with a substring search of the whole text is wrong when the text holds an id: a
// run id of 32 random hex digits holds a given 4-digit value by chance about once in 2,200
// renders (29 places of 1/65,536), and the test is red for no reason a product has. Ask it of
// WithoutHexIDs(text): the ids are not values, and a value anywhere else in the text (a field of
// its own, a line of its own, glued to an id) is still found.
func WithoutHexIDs(text string) string {
	return hexIDs.ReplaceAllString(text, "${1}${2}${3}<id>")
}
