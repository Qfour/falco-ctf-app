// Command gen-stories is the generator of ADR-0055 D5 (stages S2b and S2c) and ADR-0057 D3
// (stage S5a). It writes each stories/<id>/story.gen.yaml from that directory's story.yaml,
// read by internal/catalog's strict parser and composed by catalog.Compose over the story
// pool (every story.yaml under stories/, which an act's from takes from) and the challenge
// pool challenges/ (catalog.Load): the code the runtime uses, not a second copy. Before a
// file is generated it also checks what the scoreboard does not read: each format's playbook
// is a file of the story directory, and the story's narrative.yaml overrides its ranked
// challenges only (catalog.NarrativeOverrideIDs and catalog.CheckNarrativeScope, ADR-0055
// C8, and catalog.CheckNarrativeInherit, the boundary rule of narrative: inherit, ADR-0057
// addendum 13 (3); the overrides are read for their challengeIds only and applied nowhere
// here, ADR-0056 V89), and the checks of ADR-0057 D3 that read the cards (catalog.LoadCards over the
// embedded ATT&CK table, then catalog.CheckCards: C2 and the prologue's, and
// catalog.CheckRequiresOrder: C3, each challenge a card requires is in the story before it).
//
// Usage:
//
//	gen-stories [--check] [--out <dir>] <repo-root>
//
// Without --check it writes <dir>/stories/<id>/story.gen.yaml for every source (<dir>
// is --out, default <repo-root>). With --check it writes nothing and compares the bytes
// it would write with the story.gen.yaml in <repo-root>.
//
// Exit status:
//
//	0  written; with --check, every generated story.gen.yaml is up to date
//	1  --check: a story.gen.yaml differs from what its source generates, is missing or is
//	   not a regular file (each one is named on stderr)
//	2  usage
//	3  failed: a source is invalid, a directory of stories/ holds no story.yaml, the pool
//	   or a file cannot be read, there is no source at all, or a file cannot be written
//
// All of it is generated in memory first, so an invalid source writes no file. A write
// failure stops at that file: the files written before it stay written.
//
// Every directory of stories/ holds a story.yaml (ADR-0055 D2, S2c; ADR-0057 D3): one with
// no source, a hand-written story.gen.yaml or one whose source was removed, fails both
// modes, as catalog.LoadStory refuses its story.gen.yaml at the scoreboard's start. No
// source at all is an error too, since a wrong root must not read as "nothing to generate".
// It writes nothing but stories/<id>/story.gen.yaml (ADR-0057 A3: composing a story changes
// no file of challenges/). realtree_test.go runs --check on the real tree.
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

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

const (
	exitOK    = 0
	exitStale = 1
	exitUsage = 2
	exitFail  = 3
)

const usage = "usage: gen-stories [--check] [--out <dir>] <repo-root>"

// genFile is one generated story.gen.yaml: rel is its slash path from the repo root, from
// the slash path of the source it is generated from.
type genFile struct {
	rel, from string
	data      []byte
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("gen-stories", flag.ContinueOnError)
	fl.SetOutput(stderr)
	check := fl.Bool("check", false, "compare with the story.gen.yaml files in <repo-root>; write nothing")
	out := fl.String("out", "", "write under this directory instead of <repo-root>")
	if err := fl.Parse(args); err != nil {
		return exitUsage
	}
	if fl.NArg() != 1 || (*check && *out != "") {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	root := fl.Arg(0)
	files, err := generate(root)
	if err != nil {
		fmt.Fprintf(stderr, "gen-stories: %v\n", err)
		return exitFail
	}
	if len(files) == 0 {
		fmt.Fprintf(stderr, "gen-stories: no %s under %s (a wrong root is not \"nothing to generate\")\n",
			catalog.StoryDefFile, filepath.Join(root, "stories"))
		return exitFail
	}
	if *check {
		return checkFiles(root, files, stdout, stderr)
	}
	dest := root
	if *out != "" {
		dest = *out
	}
	for _, f := range files {
		if err := writeAtomic(filepath.Join(dest, filepath.FromSlash(f.rel)), f.data); err != nil {
			fmt.Fprintf(stderr, "gen-stories: %v\n", err)
			return exitFail
		}
		fmt.Fprintf(stdout, "gen-stories: wrote %s\n", f.rel)
	}
	return exitOK
}

// generate composes every story.yaml under <root>/stories, in directory-name order. Every
// directory must hold a story.yaml (catalog.LoadStoryDefDir): one without is an error,
// whatever else it holds. The cards of challenges/ are read when there is a story to compose
// (no story is "no source", run's error).
func generate(root string) ([]genFile, error) {
	chalDir := filepath.Join(root, "challenges")
	cat, err := catalog.Load(chalDir)
	if err != nil {
		return nil, err
	}
	stories := filepath.Join(root, "stories")
	entries, err := os.ReadDir(stories) // sorted by name
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", stories, err)
	}
	type source struct {
		dir string
		def catalog.StoryDef
	}
	var sources []source
	pool := make(map[string]catalog.StoryDef)
	for _, e := range entries {
		dir := filepath.Join(stories, e.Name())
		if e.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symlink: a story directory must be a directory", dir)
		}
		if !e.IsDir() {
			continue // stories/README.md
		}
		def, err := catalog.LoadStoryDefDir(dir)
		if err != nil {
			return nil, err
		}
		pool[def.ID] = def
		sources = append(sources, source{dir: dir, def: def})
	}
	if len(sources) == 0 {
		return nil, nil
	}
	tbl, err := attack.Enterprise()
	if err != nil {
		return nil, err
	}
	cards, err := catalog.LoadCards(chalDir, cat, tbl)
	if err != nil {
		return nil, err
	}
	facts := catalog.FactsOf(cards)
	files := make([]genFile, 0, len(sources))
	for _, src := range sources {
		c, err := catalog.Compose(src.def, pool, cat)
		if err == nil {
			err = catalog.CheckCards(src.def, c, facts)
		}
		if err == nil {
			err = catalog.CheckRequiresOrder(src.def, c, facts)
		}
		if err == nil {
			err = src.def.CheckPlaybooks(src.dir)
		}
		if err == nil {
			err = checkNarrative(src.dir, src.def, c, pool, cat)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src.dir, err)
		}
		f := genFile{rel: path.Join("stories", c.ID, catalog.StoryFile), from: path.Join("stories", c.ID, catalog.StoryDefFile)}
		if f.data, err = render(c, f.from); err != nil {
			return nil, fmt.Errorf("%s: %w", f.rel, err)
		}
		files = append(files, f)
	}
	return files, nil
}

// checkNarrative is catalog.CheckNarrativeScope and catalog.CheckNarrativeInherit (ADR-0057
// addendum 13 (3): the boundary rule of an act that writes narrative: inherit) on the
// challengeIds the overlay of dir, the directory of the story d composed into c, overrides
// (none is no id). It reads the ids only (catalog.NarrativeOverrideIDs): reading the overrides
// to apply them, the inherited ones too, is catalog.LoadHintInputs's alone (ADR-0056 V89).
func checkNarrative(dir string, d catalog.StoryDef, c catalog.Story, pool map[string]catalog.StoryDef, cat catalog.Catalog) error {
	ids, err := catalog.NarrativeOverrideIDs(filepath.Join(dir, catalog.NarrativeFile))
	if err != nil {
		return err
	}
	if err := catalog.CheckNarrativeScope(ids, c); err != nil {
		return err
	}
	return catalog.CheckNarrativeInherit(d, c, ids, pool, cat)
}

// checkFiles compares each generated file with the one in root, byte for byte.
func checkFiles(root string, files []genFile, stdout, stderr io.Writer) int {
	stale := 0
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f.rel))
		info, err := os.Lstat(p)
		var have []byte
		if err == nil && info.Mode().IsRegular() {
			have, err = os.ReadFile(p)
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(stderr, "gen-stories: %s is missing: run make gen-stories\n", f.rel)
			stale++
		case err != nil:
			fmt.Fprintf(stderr, "gen-stories: read %s: %v\n", p, err)
			return exitFail
		case !info.Mode().IsRegular():
			fmt.Fprintf(stderr, "gen-stories: %s is not a regular file: run make gen-stories\n", f.rel)
			stale++
		case !bytes.Equal(have, f.data):
			fmt.Fprintf(stderr, "gen-stories: %s differs from what %s generates: edit the source, not this file, and run make gen-stories\n", f.rel, f.from)
			stale++
		}
	}
	if stale > 0 {
		fmt.Fprintf(stderr, "gen-stories: %d story.gen.yaml out of date\n", stale)
		return exitStale
	}
	fmt.Fprintf(stdout, "gen-stories: %d story.gen.yaml up to date\n", len(files))
	return exitOK
}

// writeAtomic writes data to p through a temporary file in the same directory and a
// rename, so p is never left half written (a symlink at p is replaced, not followed).
func writeAtomic(p string, data []byte) error {
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".story.gen.yaml.tmp-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	err = errors.Join(werr, cerr)
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		_ = os.Remove(tmp.Name()) // best effort: the write already failed and is reported
		return fmt.Errorf("write %s: %w", p, err)
	}
	return nil
}
