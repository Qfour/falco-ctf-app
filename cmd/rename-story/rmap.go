package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

// The kinds of row rename-map.tsv holds. Each row is `kind<TAB>a<TAB>b`, with an optional
// fourth column that is a note for the reader (never read by the tool).
const (
	kindPathFile  = "path-file"  // a file path pattern (`*` = part of one segment) -> its new path
	kindPathDir   = "path-dir"   // a directory prefix (ends with `/`) -> its new prefix
	kindWord      = "word"       // a case-sensitive word -> its replacement, at word boundaries
	kindExclude   = "exclude"    // a glob of listed paths the tool neither renames nor rewrites
	kindGenerated = "generated"  // a glob of generated files and the policy for them
	kindKeep      = "keep"       // a path and a literal of an old name the stop mechanisms need
	kindScope     = "scope"      // a glob of the code paths --mode check holds to zero old words
	kindScopeSkip = "scope-skip" // a glob inside the scope that --mode check does not read
	kindDisplay   = "display"    // a glob of text the participant reads: the display word Scenario(s) stays there
)

// The policies of a `generated` row.
const (
	genRewrite  = "rewrite"   // renamed and rewritten; regenerating must reproduce the bytes
	genPathOnly = "path-only" // renamed only; the contents are left for the generator
)

// pathRule is one path-file or path-dir row.
type pathRule struct {
	kind string
	old  string
	new  string
	line int
	re   *regexp.Regexp // path-file only: the pattern, anchored, one group per `*`
}

// wordRule is one word row.
type wordRule struct {
	old  string
	new  string
	line int
}

// keepRule is one keep row: in the file at path (a glob), the literal is left as it is.
type keepRule struct {
	path    string
	literal string
	line    int
}

// globRule is one exclude / generated / scope / scope-skip / display row.
type globRule struct {
	glob   string
	policy string // generated only
	line   int
}

// renameMap is rename-map.tsv as the tool uses it.
type renameMap struct {
	paths     []pathRule // in file order: the first rule that matches a path wins
	words     []wordRule // longest old first, then file order
	excludes  []globRule
	generated []globRule
	keeps     []keepRule
	scopes    []globRule
	scopeSkip []globRule
	displays  []globRule
}

// loadMap reads and checks rename-map.tsv. Any row it does not understand is an error: a
// map that is half read would rename half the tree.
func loadMap(file string) (*renameMap, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return parseMap(raw)
}

func parseMap(raw []byte) (*renameMap, error) {
	if bytes.IndexByte(raw, '\r') >= 0 {
		return nil, errors.New("rename map: a CR byte (the map is LF only)")
	}
	m := &renameMap{}
	seenWord := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 3 && len(cols) != 4 {
			return nil, fmt.Errorf("rename map:%d: want kind<TAB>a<TAB>b[<TAB>note], got %d column(s)", n, len(cols))
		}
		kind, a, b := cols[0], cols[1], cols[2]
		for _, c := range []string{kind, a, b} {
			if c == "" || c != strings.TrimSpace(c) {
				return nil, fmt.Errorf("rename map:%d: an empty column or one with spaces at an edge", n)
			}
		}
		switch kind {
		case kindPathFile, kindPathDir:
			r, err := newPathRule(kind, a, b, n)
			if err != nil {
				return nil, err
			}
			m.paths = append(m.paths, r)
		case kindWord:
			if a == b {
				return nil, fmt.Errorf("rename map:%d: word %q maps to itself", n, a)
			}
			if prev, dup := seenWord[a]; dup {
				return nil, fmt.Errorf("rename map:%d: word %q is already mapped on line %d", n, a, prev)
			}
			seenWord[a] = n
			m.words = append(m.words, wordRule{old: a, new: b, line: n})
		case kindExclude, kindScope, kindScopeSkip, kindDisplay:
			if b != "-" {
				return nil, fmt.Errorf("rename map:%d: %s takes `-` in the third column", n, kind)
			}
			if err := checkGlob(a); err != nil {
				return nil, fmt.Errorf("rename map:%d: %w", n, err)
			}
			g := globRule{glob: a, line: n}
			switch kind {
			case kindExclude:
				m.excludes = append(m.excludes, g)
			case kindScope:
				m.scopes = append(m.scopes, g)
			case kindDisplay:
				if err := checkDisplayGlob(a); err != nil {
					return nil, fmt.Errorf("rename map:%d: %w", n, err)
				}
				m.displays = append(m.displays, g)
			default:
				m.scopeSkip = append(m.scopeSkip, g)
			}
		case kindGenerated:
			if b != genRewrite && b != genPathOnly {
				return nil, fmt.Errorf("rename map:%d: generated takes %q or %q, got %q", n, genRewrite, genPathOnly, b)
			}
			if err := checkGlob(a); err != nil {
				return nil, fmt.Errorf("rename map:%d: %w", n, err)
			}
			m.generated = append(m.generated, globRule{glob: a, policy: b, line: n})
		case kindKeep:
			if err := checkGlob(a); err != nil {
				return nil, fmt.Errorf("rename map:%d: %w", n, err)
			}
			m.keeps = append(m.keeps, keepRule{path: a, literal: b, line: n})
		default:
			return nil, fmt.Errorf("rename map:%d: unknown kind %q", n, kind)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("rename map: %w", err)
	}
	if len(m.words) == 0 {
		return nil, errors.New("rename map: no word row (a map that renames nothing is a misread map)")
	}
	if err := checkShadowing(m.paths); err != nil {
		return nil, err
	}
	// Longest first, so `scenarios` is tried before `scenario` at the same position.
	sort.SliceStable(m.words, func(i, j int) bool { return len(m.words[i].old) > len(m.words[j].old) })
	return m, nil
}

// newPathRule checks one path row. A path-dir row is a prefix that ends with `/` and has no
// `*`; a path-file row is a file pattern whose `*` stands for part of one segment, and its
// new side has the same number of `*`, filled in the same order.
func newPathRule(kind, old, new string, line int) (pathRule, error) {
	r := pathRule{kind: kind, old: old, new: new, line: line}
	for _, p := range []string{old, new} {
		if strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.Contains(p, "**") || strings.Contains(p, "\\") {
			return r, fmt.Errorf("rename map:%d: %q is not a relative repository path", line, p)
		}
	}
	if old == new {
		return r, fmt.Errorf("rename map:%d: %s %q maps to itself", line, kind, old)
	}
	if kind == kindPathDir {
		if !strings.HasSuffix(old, "/") || !strings.HasSuffix(new, "/") {
			return r, fmt.Errorf("rename map:%d: a path-dir row ends with / on both sides", line)
		}
		if strings.Contains(old+new, "*") {
			return r, fmt.Errorf("rename map:%d: a path-dir row has no *", line)
		}
		return r, nil
	}
	if strings.HasSuffix(old, "/") || strings.HasSuffix(new, "/") {
		return r, fmt.Errorf("rename map:%d: a path-file row names a file, not a directory", line)
	}
	if strings.Count(old, "*") != strings.Count(new, "*") {
		return r, fmt.Errorf("rename map:%d: %q and %q have a different number of *", line, old, new)
	}
	pieces := strings.Split(old, "*")
	for i := range pieces {
		pieces[i] = regexp.QuoteMeta(pieces[i])
	}
	r.re = regexp.MustCompile("^" + strings.Join(pieces, "([^/]*)") + "$")
	return r, nil
}

// checkShadowing refuses a path-file row that an earlier path-dir row always wins over: the
// first matching row decides, so `scenarios/` before `scenarios/*/scenario.yaml` would move
// the generated file to stories/<id>/scenario.yaml instead of stories/<id>/story.gen.yaml
// (ADR-0057 D9: the file rule goes first, or the generated name collides with S5's source).
func checkShadowing(rules []pathRule) error {
	for j, f := range rules {
		if f.kind != kindPathFile {
			continue
		}
		lit, _, _ := strings.Cut(f.old, "*")
		for _, d := range rules[:j] {
			if d.kind == kindPathDir && strings.HasPrefix(lit, d.old) {
				return fmt.Errorf("rename map:%d: path-file %q comes after path-dir %q (line %d), which always wins: put the file row first", f.line, f.old, d.old, d.line)
			}
		}
	}
	return nil
}

// renamePath is the new path of p, or p when no row matches. The first matching row wins.
func (m *renameMap) renamePath(p string) (string, *pathRule) {
	for i := range m.paths {
		r := &m.paths[i]
		if r.kind == kindPathDir {
			if strings.HasPrefix(p, r.old) {
				return r.new + strings.TrimPrefix(p, r.old), r
			}
			continue
		}
		sub := r.re.FindStringSubmatch(p)
		if sub == nil {
			continue
		}
		out := r.new
		for _, s := range sub[1:] {
			out = strings.Replace(out, "*", s, 1)
		}
		return out, r
	}
	return p, nil
}

// excluded is the exclude row that p matches, or nil.
func (m *renameMap) excluded(p string) *globRule {
	return firstGlob(m.excludes, p)
}

// generatedPolicy is the generated row that p (the listed path or its new path) matches.
func (m *renameMap) generatedPolicy(old, new string) *globRule {
	if g := firstGlob(m.generated, old); g != nil {
		return g
	}
	return firstGlob(m.generated, new)
}

// keepsFor are the literals kept in the file at p.
func (m *renameMap) keepsFor(p string) []string {
	var out []string
	for _, k := range m.keeps {
		if matchGlob(k.path, p) {
			out = append(out, k.literal)
		}
	}
	return out
}

// inScope reports whether --mode check reads p.
func (m *renameMap) inScope(p string) bool {
	return firstGlob(m.scopes, p) != nil && firstGlob(m.scopeSkip, p) == nil
}

// isDisplay reports whether p is text the participant reads (a display row matches it):
// there, the display word Scenario / Scenarios (displayword.go) is neither rewritten nor
// residue. Every other spelling and every identifier form stays a failure there too.
func (m *renameMap) isDisplay(p string) bool {
	return firstGlob(m.displays, p) != nil
}

// displayKindOf is what p is to the display word: not a display path, a display path of
// text, or a display path that is a Go file (where a Go escape before the word is a
// boundary, displayword.go).
func (m *renameMap) displayKindOf(p string) displayKind {
	switch {
	case !m.isDisplay(p):
		return notDisplay
	case strings.HasSuffix(p, ".go"):
		return displayGo
	default:
		return displayText
	}
}

// checkDisplayGlob refuses a display row that names Go sources by a pattern: in Go code the
// display word's form (a word between spaces) is also an identifier (`type Scenario struct`),
// so a Go file is a display path only when a row names it literally (a generated fragment).
// A row that ends with `**` is held to the same rule by --mode check, on the files it matches.
func checkDisplayGlob(g string) error {
	segs := strings.Split(g, "/")
	last := segs[len(segs)-1]
	if last == "**" || !hasMeta(last) {
		return nil
	}
	for _, name := range []string{"a.go", "a_test.go", "a_gen.go"} {
		if ok, _ := path.Match(last, name); ok {
			return fmt.Errorf("display glob %q matches Go sources: name each Go file on a row of its own", g)
		}
	}
	return nil
}

// hasMeta reports whether a glob (or one segment of it) is a pattern rather than a literal.
func hasMeta(g string) bool {
	return strings.ContainsAny(g, `*?[\`)
}

func firstGlob(rules []globRule, p string) *globRule {
	for i := range rules {
		if matchGlob(rules[i].glob, p) {
			return &rules[i]
		}
	}
	return nil
}

// checkGlob refuses a glob matchGlob would read in a way nobody meant: `**` is a whole
// segment, every other segment is a path.Match pattern.
func checkGlob(g string) error {
	if strings.HasPrefix(g, "/") || strings.HasSuffix(g, "/") || strings.Contains(g, "//") {
		return fmt.Errorf("glob %q: a relative path without a leading or trailing /", g)
	}
	for _, seg := range strings.Split(g, "/") {
		if seg == "**" {
			continue
		}
		if strings.Contains(seg, "**") {
			return fmt.Errorf("glob %q: ** is a whole segment", g)
		}
		if _, err := path.Match(seg, "x"); err != nil {
			return fmt.Errorf("glob %q: %w", g, err)
		}
	}
	return nil
}

// matchGlob matches a slash path against a glob: `**` is zero or more segments, any other
// segment is matched by path.Match against one segment.
func matchGlob(glob, p string) bool {
	return matchSegs(strings.Split(glob, "/"), strings.Split(p, "/"))
}

func matchSegs(g, p []string) bool {
	for len(g) > 0 {
		if g[0] == "**" {
			for i := 0; i <= len(p); i++ {
				if matchSegs(g[1:], p[i:]) {
					return true
				}
			}
			return false
		}
		if len(p) == 0 {
			return false
		}
		if ok, _ := path.Match(g[0], p[0]); !ok {
			return false
		}
		g, p = g[1:], p[1:]
	}
	return len(p) == 0
}
