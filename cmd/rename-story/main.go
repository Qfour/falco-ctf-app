// Command rename-story is the mechanical rename of ADR-0057 D1 (stage S4): the composition
// of an event is no longer called `scenario` in the repository, it is called `story`.
// Everything it renames is data, in rename-map.tsv next to this file (see its header).
//
//	rename-story --root <repo> --map <rename-map.tsv> --mode plan    --files <list> [--lines]
//	rename-story --root <repo> --map <rename-map.tsv> --mode apply   --files <list> [--lines] [--out <dir>]
//	rename-story --root <repo> --map <rename-map.tsv> --mode list-ja --files <list>
//	rename-story --root <repo> --map <rename-map.tsv> --mode check
//
// plan prints what apply would do and writes nothing: each path it moves, each file it
// rewrites with the number of replacements, the old word left after the rewrite (residue),
// the files it skips and why, and a count per word row. apply does the same and then moves
// the files (os.Rename, so the caller's `git add -A` sees the renames) and rewrites them.
// With --out it touches nothing under --root and writes only the rewritten files under <dir>
// (for a container that cannot bind-mount the tree: `docker build --output`); a move cannot be
// written that way, so apply --out refuses a plan that moves a path.
// list-ja prints every line that holds the Japanese word for "scenario" (シナリオ), with
// path:line, and changes nothing: those lines are decided by a person (ADR-0057 D9).
// check walks the code paths the map's scope rows name and fails when the old word is left
// in one of them outside the map's keep literals (ADR-0057 D1 / V2), and, in the display
// paths the map's display rows name, outside the display word Scenario / Scenarios of a
// sentence (displayword.go, ADR-0057 追補 5). plan and apply leave that word as it is there.
//
// The files plan, apply and list-ja read are the ones listed in <list> (one repository-
// relative path per line, or NUL-separated as `git ls-files -z` writes them): the tool does
// not run git, so it runs in a container that has no git.
//
// Exit status: 0 done / 1 a conflict, an I/O failure, or (check) an old word left / 2 usage,
// an unreadable or malformed map or list.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	exitOK       = 0
	exitFailed   = 1
	exitUsage    = 2
	modePlan     = "plan"
	modeApply    = "apply"
	modeListJA   = "list-ja"
	modeCheck    = "check"
	japaneseWord = "シナリオ"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the command; it returns the exit status.
func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("rename-story", flag.ContinueOnError)
	fl.SetOutput(stderr)
	root := fl.String("root", "", "the repository root")
	mapFile := fl.String("map", "", "rename-map.tsv")
	mode := fl.String("mode", "", "plan, apply, list-ja or check")
	filesFile := fl.String("files", "", "the list of repository-relative paths (plan, apply, list-ja)")
	lines := fl.Bool("lines", false, "plan / apply: also print path:line and the row of each replacement")
	outDir := fl.String("out", "", "apply: write the rewritten files under this new directory instead of in place (no path may move)")
	if err := fl.Parse(args); err != nil {
		return exitUsage
	}
	if fl.NArg() != 0 {
		fmt.Fprintln(stderr, "rename-story: no positional argument is taken")
		return exitUsage
	}
	if *root == "" || *mapFile == "" {
		fmt.Fprintln(stderr, "rename-story: --root and --map are required")
		return exitUsage
	}
	switch *mode {
	case modePlan, modeApply, modeListJA:
		if *filesFile == "" {
			fmt.Fprintf(stderr, "rename-story: --mode %s needs --files\n", *mode)
			return exitUsage
		}
	case modeCheck:
		if *filesFile != "" || *lines {
			fmt.Fprintln(stderr, "rename-story: --mode check walks the map's scope; it takes neither --files nor --lines")
			return exitUsage
		}
	default:
		fmt.Fprintln(stderr, "rename-story: --mode is plan, apply, list-ja or check")
		return exitUsage
	}
	if *lines && *mode == modeListJA {
		fmt.Fprintln(stderr, "rename-story: --lines is for plan and apply")
		return exitUsage
	}
	if *outDir != "" && *mode != modeApply {
		fmt.Fprintln(stderr, "rename-story: --out is for apply")
		return exitUsage
	}
	m, err := loadMap(*mapFile)
	if err != nil {
		fmt.Fprintln(stderr, "rename-story:", err)
		return exitUsage
	}
	if *mode == modeCheck {
		return runCheck(*root, m, stdout, stderr)
	}
	list, err := readList(*filesFile)
	if err != nil {
		fmt.Fprintln(stderr, "rename-story:", err)
		return exitUsage
	}
	if *mode == modeListJA {
		return runListJA(*root, m, list, stdout, stderr)
	}
	return runRename(*root, m, list, renameOpts{apply: *mode == modeApply, lines: *lines, out: *outDir}, stdout, stderr)
}

// renameOpts are the switches of plan and apply.
type renameOpts struct {
	apply bool   // change files (else plan only)
	lines bool   // print each replacement
	out   string // apply: write the rewritten files under this directory, not in place
}

// readList reads the file list: NUL-separated when it holds a NUL byte, else one path per
// line. Every entry is a clean repository-relative slash path; a git-quoted entry ("...")
// is refused (list it with `git ls-files -z`), and so is a duplicate.
func readList(file string) ([]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	sep := []byte{'\n'}
	if bytes.IndexByte(raw, 0) >= 0 {
		sep = []byte{0}
	}
	seen := map[string]bool{}
	var out []string
	for i, f := range bytes.Split(raw, sep) {
		p := string(f)
		if p == "" {
			continue
		}
		switch {
		case strings.HasPrefix(p, `"`):
			return nil, fmt.Errorf("file list entry %d is quoted by git: list the files with `git ls-files -z`", i+1)
		case strings.ContainsRune(p, '\r'):
			return nil, fmt.Errorf("file list entry %d holds a CR", i+1)
		case !validRel(p):
			return nil, fmt.Errorf("file list entry %d (%q) is not a clean repository-relative path", i+1, p)
		case seen[p]:
			return nil, fmt.Errorf("file list entry %d (%q) is listed twice", i+1, p)
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("the file list is empty (an empty list renames nothing and proves nothing)")
	}
	sort.Strings(out)
	return out, nil
}

func validRel(p string) bool {
	return !strings.HasPrefix(p, "/") && path.Clean(p) == p && p != "." && p != ".." && !strings.HasPrefix(p, "../")
}

// fileResult is what plan decided for one listed path.
type fileResult struct {
	old, new  string
	byRule    *pathRule // the path row that moves it, or nil
	skip      string    // why the contents are not rewritten ("" = they are read)
	generated *globRule
	changes   []change
	out       []byte // the rewritten contents, when there is a change
	residue   []int
}

// planRename decides, for every listed path, its new path and its new contents.
func planRename(root string, m *renameMap, list []string) ([]fileResult, error) {
	var res []fileResult
	for _, p := range list {
		r := fileResult{old: p, new: p}
		if g := m.excluded(p); g != nil {
			r.skip = fmt.Sprintf("excluded (map:%d %s)", g.line, g.glob)
			res = append(res, r)
			continue
		}
		r.new, r.byRule = m.renamePath(p)
		r.generated = m.generatedPolicy(r.old, r.new)
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			return nil, fmt.Errorf("%s is listed but cannot be read (list the files again): %w", p, err)
		}
		switch {
		case info.IsDir():
			return nil, fmt.Errorf("%s is listed but is a directory", p)
		case info.Mode()&fs.ModeSymlink != 0:
			r.skip = "symlink (moved by the path rows only; its target is not read)"
		case !info.Mode().IsRegular():
			return nil, fmt.Errorf("%s is listed but is not a regular file", p)
		}
		if r.skip == "" && r.generated != nil && r.generated.policy == genPathOnly {
			r.skip = fmt.Sprintf("generated, path only (map:%d): the generator writes the contents", r.generated.line)
		}
		if r.skip == "" {
			src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", p, err)
			}
			if isBinary(src) {
				r.skip = "binary"
			} else {
				keeps, display := m.keepsFor(r.new), m.displayKindOf(r.new)
				out, changes := rewriteIn(src, m.words, keeps, display)
				r.changes = changes
				if len(changes) > 0 {
					r.out = out
				}
				r.residue = residueIn(out, keeps, display)
			}
		}
		res = append(res, r)
	}
	return res, nil
}

// conflicts lists every move that cannot be made: two paths onto one, a path onto a listed
// path that stays, or (apply) onto something that is already there.
func conflicts(root string, res []fileResult, onDisk bool) []string {
	var out []string
	target := map[string]string{}
	stays := map[string]bool{}
	for _, r := range res {
		if r.new == r.old {
			stays[r.old] = true
		}
	}
	for _, r := range res {
		if r.new == r.old {
			continue
		}
		if prev, dup := target[r.new]; dup {
			out = append(out, fmt.Sprintf("%s and %s both move to %s", prev, r.old, r.new))
			continue
		}
		target[r.new] = r.old
		if stays[r.new] {
			out = append(out, fmt.Sprintf("%s moves onto %s, which is listed and stays", r.old, r.new))
			continue
		}
		if onDisk {
			if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(r.new))); err == nil {
				out = append(out, fmt.Sprintf("%s moves onto %s, which already exists", r.old, r.new))
			}
		}
	}
	sort.Strings(out)
	return out
}

// runRename is plan and apply.
func runRename(root string, m *renameMap, list []string, o renameOpts, stdout, stderr io.Writer) int {
	res, err := planRename(root, m, list)
	if err != nil {
		fmt.Fprintln(stderr, "rename-story:", err)
		return exitUsage
	}
	if c := conflicts(root, res, o.apply && o.out == ""); len(c) > 0 {
		for _, s := range c {
			fmt.Fprintln(stderr, "rename-story: conflict:", s)
		}
		fmt.Fprintln(stderr, "rename-story: nothing was changed")
		return exitFailed
	}
	if o.out != "" {
		return writeOut(root, o.out, m, res, o.lines, stdout, stderr)
	}
	report(stdout, m, res, o.lines, o.apply)
	if !o.apply {
		return exitOK
	}
	if err := applyRename(root, res); err != nil {
		fmt.Fprintln(stderr, "rename-story: apply stopped part way:", err)
		fmt.Fprintln(stderr, "rename-story: the tree is half renamed; restore it from git before running again")
		return exitFailed
	}
	fmt.Fprintln(stdout, "applied")
	return exitOK
}

// writeOut is apply with --out: the rewritten files only, at their paths under out (a new or
// empty directory), with their modes; the tree under root is not touched. A move cannot be
// written as files, so a plan that moves a path is refused: move the paths first (the plan's
// `path` lines, with git mv), list the files again, then write the words. This is the way
// back out of a container that cannot bind-mount the tree (docker build --output).
func writeOut(root, out string, m *renameMap, res []fileResult, lines bool, stdout, stderr io.Writer) int {
	if n := countMoved(res); n > 0 {
		fmt.Fprintf(stderr, "rename-story: --out writes contents only, and %d path(s) would move: move them first (the plan's path lines), list the files again, and run apply --out on the moved tree\n", n)
		return exitFailed
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		fmt.Fprintf(stderr, "rename-story: --out %s is not empty\n", out)
		return exitUsage
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintln(stderr, "rename-story:", err)
		return exitUsage
	}
	report(stdout, m, res, lines, true)
	for _, r := range res {
		if r.out == nil {
			continue
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(r.old)))
		if err != nil {
			fmt.Fprintln(stderr, "rename-story:", err)
			return exitFailed
		}
		dst := filepath.Join(out, filepath.FromSlash(r.new))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			fmt.Fprintln(stderr, "rename-story:", err)
			return exitFailed
		}
		if err := os.WriteFile(dst, r.out, info.Mode().Perm()); err != nil {
			fmt.Fprintln(stderr, "rename-story:", err)
			return exitFailed
		}
		// WriteFile's mode is cut by the umask; the copy keeps the source's exactly.
		if err := os.Chmod(dst, info.Mode().Perm()); err != nil {
			fmt.Fprintln(stderr, "rename-story:", err)
			return exitFailed
		}
	}
	fmt.Fprintf(stdout, "written under %s\n", out)
	return exitOK
}

// applyRename moves every file first, then writes the rewritten contents at the new paths,
// then removes the directories the moves left empty.
func applyRename(root string, res []fileResult) error {
	abs := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	emptied := map[string]bool{}
	for _, r := range res {
		if r.new == r.old {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(abs(r.new)), 0o755); err != nil {
			return err
		}
		if err := os.Rename(abs(r.old), abs(r.new)); err != nil {
			return err
		}
		for d := path.Dir(r.old); d != "."; d = path.Dir(d) {
			emptied[d] = true
		}
	}
	for _, r := range res {
		if r.out == nil {
			continue
		}
		// The file exists (moved or not), so WriteFile keeps its mode (an executable stays one).
		if err := os.WriteFile(abs(r.new), r.out, 0o644); err != nil {
			return err
		}
	}
	dirs := make([]string, 0, len(emptied))
	for d := range emptied {
		dirs = append(dirs, d)
	}
	// Deepest first, so a parent is looked at after its children went.
	sort.Slice(dirs, func(i, j int) bool { return strings.Count(dirs[i], "/") > strings.Count(dirs[j], "/") })
	for _, d := range dirs {
		entries, err := os.ReadDir(abs(d))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		if len(entries) == 0 {
			if err := os.Remove(abs(d)); err != nil {
				return err
			}
		}
	}
	return nil
}

// report prints the plan. Every line is TAB-separated and starts with its kind.
func report(w io.Writer, m *renameMap, res []fileResult, lines, applied bool) {
	verb := "would"
	if applied {
		verb = "will"
	}
	fmt.Fprintf(w, "# rename-story: %s rename %d path(s) and rewrite %d file(s) of %d listed\n", verb, countMoved(res), countRewritten(res), len(res))
	perRule := make([]int, len(m.words))
	var renamed, rewritten, residues, skips []string
	total := 0
	for _, r := range res {
		if r.new != r.old {
			renamed = append(renamed, fmt.Sprintf("path\t%s\t%s\tmap:%d", r.old, r.new, r.byRule.line))
		}
		if strings.Contains(string(asciiLower([]byte(r.new))), oldWord) && r.skip == "" {
			residues = append(residues, fmt.Sprintf("residue-path\t%s", r.new))
		}
		if r.skip != "" {
			skips = append(skips, fmt.Sprintf("skip\t%s\t%s", r.old, r.skip))
			continue
		}
		if len(r.changes) > 0 {
			gen := ""
			if r.generated != nil {
				gen = fmt.Sprintf("\tgenerated:%s (map:%d): regenerating must give these bytes", r.generated.policy, r.generated.line)
			}
			rewritten = append(rewritten, fmt.Sprintf("file\t%s\t%d%s", r.new, len(r.changes), gen))
			if lines {
				for _, c := range r.changes {
					rewritten = append(rewritten, fmt.Sprintf("line\t%s:%d\t%s -> %s", r.new, c.line, m.words[c.rule].old, m.words[c.rule].new))
				}
			}
		}
		for _, c := range r.changes {
			perRule[c.rule]++
			total++
		}
		for _, l := range r.residue {
			residues = append(residues, fmt.Sprintf("residue\t%s:%d", r.new, l))
		}
	}
	for _, block := range [][]string{renamed, rewritten, residues, skips} {
		for _, s := range block {
			fmt.Fprintln(w, s)
		}
	}
	order := make([]int, len(m.words))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return m.words[order[i]].line < m.words[order[j]].line })
	for _, i := range order {
		fmt.Fprintf(w, "rule\t%s\t%s\t%d\tmap:%d\n", m.words[i].old, m.words[i].new, perRule[i], m.words[i].line)
	}
	fmt.Fprintf(w, "total\tlisted=%d\trenamed=%d\trewritten=%d\treplacements=%d\tresidue=%d\tskipped=%d\n",
		len(res), len(renamed), countRewritten(res), total, len(residues), len(skips))
}

func countMoved(res []fileResult) int {
	n := 0
	for _, r := range res {
		if r.new != r.old {
			n++
		}
	}
	return n
}

func countRewritten(res []fileResult) int {
	n := 0
	for _, r := range res {
		if len(r.changes) > 0 {
			n++
		}
	}
	return n
}

// runListJA prints path:line, the scope (target = the tool reads the file, excluded = the
// map leaves it alone) and the line, for every line that holds the Japanese word.
func runListJA(root string, m *renameMap, list []string, stdout, stderr io.Writer) int {
	files, hits := 0, 0
	for _, p := range list {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			fmt.Fprintf(stderr, "rename-story: %s is listed but cannot be read: %v\n", p, err)
			return exitUsage
		}
		if !info.Mode().IsRegular() {
			continue
		}
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			fmt.Fprintf(stderr, "rename-story: read %s: %v\n", p, err)
			return exitFailed
		}
		if isBinary(src) || !bytes.Contains(src, []byte(japaneseWord)) {
			continue
		}
		scope := "target"
		if m.excluded(p) != nil {
			scope = "excluded"
		}
		files++
		for i, l := range strings.Split(string(src), "\n") {
			if strings.Contains(l, japaneseWord) {
				hits++
				fmt.Fprintf(stdout, "%s:%d\t%s\t%s\n", p, i+1, scope, clip(strings.TrimSpace(l), 160))
			}
		}
	}
	fmt.Fprintf(stdout, "total\tfiles=%d\tlines=%d\n", files, hits)
	return exitOK
}

// clip cuts s to n runes.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// runCheck is --mode check: under root, every regular file a scope row names (and no
// scope-skip row) is read; the old word left in its contents (outside its keep literals,
// and in a display path outside the display words) or in its path, a path a path row would
// still move, a keep row that matches nothing in the scope, a display row that matches no
// file in the scope, and a Go file a display pattern matches are failures. Reading no file
// at all is a failure too: a scope that names nothing proves nothing.
func runCheck(root string, m *renameMap, stdout, stderr io.Writer) int {
	if len(m.scopes) == 0 {
		fmt.Fprintln(stderr, "rename-story: the map has no scope row")
		return exitUsage
	}
	var scanned []string
	contents := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !m.inScope(rel) {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if isBinary(src) {
			return nil
		}
		scanned = append(scanned, rel)
		contents[rel] = src
		return nil
	})
	if err != nil {
		fmt.Fprintln(stderr, "rename-story: check:", err)
		return exitFailed
	}
	sort.Strings(scanned)
	failures := 0
	for _, rel := range scanned {
		src := contents[rel]
		keeps, display := m.keepsFor(rel), m.displayKindOf(rel)
		for _, l := range residueIn(src, keeps, display) {
			fmt.Fprintf(stdout, "hit\t%s:%d\n", rel, l)
			failures++
		}
		if strings.Contains(string(asciiLower([]byte(rel))), oldWord) {
			fmt.Fprintf(stdout, "hit-path\t%s\n", rel)
			failures++
		}
		if to, r := m.renamePath(rel); r != nil {
			fmt.Fprintf(stdout, "hit-move\t%s\t%s\tmap:%d\n", rel, to, r.line)
			failures++
		}
		if _, changes := rewriteIn(src, m.words, keeps, display); len(changes) > 0 {
			fmt.Fprintf(stdout, "hit-rewrite\t%s\t%d\n", rel, len(changes))
			failures++
		}
	}
	for _, k := range m.keeps {
		used := false
		for _, rel := range scanned {
			if matchGlob(k.path, rel) && keepUsed(contents[rel], k.literal) {
				used = true
				break
			}
		}
		if !used {
			fmt.Fprintf(stdout, "stale-keep\tmap:%d\t%s\t%s\n", k.line, k.path, k.literal)
			failures++
		}
	}
	// A display row is checked on the files, not on the word: none is written yet when the
	// row is added, so a row is stale only when its glob matches no file the check reads. A
	// Go file is a display path only by a row that names it literally (checkDisplayGlob).
	for _, g := range m.displays {
		matched := false
		for _, rel := range scanned {
			if !matchGlob(g.glob, rel) {
				continue
			}
			matched = true
			if strings.HasSuffix(rel, ".go") && hasMeta(g.glob) {
				fmt.Fprintf(stdout, "display-go\tmap:%d\t%s\t%s\n", g.line, g.glob, rel)
				failures++
			}
		}
		if !matched {
			fmt.Fprintf(stdout, "stale-display\tmap:%d\t%s\n", g.line, g.glob)
			failures++
		}
	}
	fmt.Fprintf(stdout, "total\tscanned=%d\tfailures=%d\n", len(scanned), failures)
	if len(scanned) == 0 {
		fmt.Fprintln(stderr, "rename-story: check read no file: the scope rows or --root are wrong")
		return exitFailed
	}
	if failures > 0 {
		return exitFailed
	}
	return exitOK
}
