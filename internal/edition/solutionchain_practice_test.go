package edition_test

// The solution chains of the investigate challenges of the real tree (A7-x review's adopted
// finding): the README's "想定解" of 50-nimbus-desk-triage (four questions) and
// 51-nimbus-desk-egress (two, in solutionchain_egress_practice_test.go) walked in Go, over the
// practice edition's committed evidence, and judged by the scoreboard's own path over the practice
// edition's answers.tsv (edition.Parse, edition.NewJudge, Judge.Match of seat *).
//
// What the machine rules see is the form and the uniqueness of the rows (B17, B19, E2); that the
// stages of the README (record A, then record B, then the row of the answer) lead to the answer
// was checked by a person only. Each test here walks one question's stages and asserts
//
//   - (a) the count each stage has in the README (a count is a number of the README, a constant of
//     the test: never a value of an answer),
//   - (b) the last stage is exactly one row,
//   - (c) the value taken from that row is judged correct by the scoreboard's judge: the value goes
//     through the question's format normaliser (answerformat.Normalize), and Judge.Match of seat *
//     says ok and known. The judge holds the answers as MACs: the test has no plaintext to compare.
//
// The test source holds no answer value and no clue word: the practice files are read and the
// chain is walked, so the expectation is the file. The failure messages name a stage and a count,
// never a value.
//
// Every walk is a function of a map (file name to bytes), so the mutation tests give the same
// function a copy of the evidence that is broken IN MEMORY (the tree on disk is never written) and
// assert that the chain gives another count at the broken stage. A mutation either leaves the chain
// with no value (the last stage is not exactly one row: asserted as an empty value) or with another
// value, which the judge must refuse (scNotCorrect). A record that cannot be read (a line of the
// wrong shape, a bare word the log does not have, a blank line inside a JSON file, a missing file,
// a field that is not a time) fails the walk; a line is never skipped silently.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/answerformat"
	"github.com/Qfour/falco-ctf-app/internal/edition"
)

// The files of 50's bundle and the facts of the README's stages (programs and rules by name).
const (
	scTreeFile       = "process-tree.tsv"
	scAlertProcsFile = "alert-procs.tsv"
	scEventsFile     = "falco-events.jsonl"
	scWritesFile     = "file-writes.tsv"
	scCopiesFile     = "snapshot-copy.log"
	scRuleShell      = "Run shell untrusted"
	scRuleRead       = "Read sensitive file untrusted"
	scWebComm        = "nimbus-desk"
	scConfDir        = "/conf/"
	scHomePass       = "home"
)

// Synthetic words of the mutations: not in any practice file (scFresh checks it), and no answer.
const (
	scFreshAlert = "5eed00000001"
	scFreshExec  = "5eed00000002"
	scFreshFid   = "5eed00000003"
	scFreshTime  = "2000-01-01T00:00:00Z"
)

// ---- reading the practice edition ----

// scPractice is the committed practice edition of an investigate challenge: its id, its evidence
// by file name, its questions, and the Judge that the scoreboard's own path makes of its answers.tsv
// (edition.Parse, then edition.NewJudge). The judge holds the answers as MACs, so the test has no
// plaintext answer to compare: it asks the judge what the scoreboard would say of a value.
type scPractice struct {
	cid   string
	files map[string][]byte
	qs    map[string]catalog.Question
	judge *edition.Judge
}

func scLoad(t *testing.T, cid string) scPractice {
	t.Helper()
	cat, err := catalog.Load(goldenRealDir)
	if err != nil {
		t.Fatalf("catalog.Load(%s): %v", goldenRealDir, err)
	}
	ch, ok := cat[cid]
	if !ok || ch.Type != catalog.TypeInvestigate || ch.Investigate == nil {
		t.Fatalf("%s is not an investigate challenge of the catalog", cid)
	}
	pf, err := goldenOnDisk(filepath.Join(goldenRealDir, ch.Dir(), goldenEditionDir))
	if err != nil {
		t.Fatalf("%s: the committed practice/ cannot be read: %v", cid, err)
	}
	table, err := edition.Parse(pf.Answers)
	if err != nil {
		t.Fatalf("%s: answers.tsv: %v", cid, err)
	}
	judge, err := edition.NewJudge(table)
	if err != nil {
		t.Fatalf("%s: NewJudge(answers.tsv): %v", cid, err)
	}
	p := scPractice{cid: cid, files: map[string][]byte{}, qs: map[string]catalog.Question{}, judge: judge}
	for _, f := range pf.Evidence {
		p.files[f.Name] = f.Data
	}
	for _, q := range ch.Investigate.Questions {
		p.qs[q.ID] = q
	}
	return p
}

// scJudge is what the scoreboard's judge says of a value the chain ended on for question qid: the
// value goes through the question's format normaliser (answerformat.Normalize), then Judge.Match of
// seat * (the practice edition's seat). known is false when the table has no row of the question.
func scJudge(t *testing.T, p scPractice, qid, got string) (ok, known bool) {
	t.Helper()
	q, found := p.qs[qid]
	if !found {
		t.Fatalf("%s: the catalog has no such question", qid)
	}
	n, err := answerformat.Normalize(q.Format, q.Params, got)
	if err != nil {
		t.Fatalf("%s: the value the chain ends on does not fit the question's format %s: %v", qid, q.Format, err)
	}
	return p.judge.Match(edition.AnySeat, p.cid, qid, n)
}

// scAnswerIs asserts (c): the value the chain ended on is judged correct (ok and known) by the
// scoreboard's judge. An empty got is a chain that did not end on exactly one row.
func scAnswerIs(t *testing.T, p scPractice, qid, got string) {
	t.Helper()
	if got == "" {
		t.Fatalf("%s: the chain does not end on exactly one row", qid)
	}
	ok, known := scJudge(t, p, qid, got)
	if !known {
		t.Fatalf("%s: the judge has no row of the question", qid)
	}
	if !ok {
		t.Fatalf("%s: the judge says the value the chain ends on is incorrect", qid)
	}
}

// scNotCorrect asserts the mutation side of (c): a value that a broken chain still ends on is
// judged incorrect by the judge (known, so the judge does not fail for another reason).
func scNotCorrect(t *testing.T, p scPractice, qid, got string) {
	t.Helper()
	if got == "" {
		t.Fatalf("%s: the broken chain ends on no value, so there is nothing for the judge to refuse", qid)
	}
	ok, known := scJudge(t, p, qid, got)
	if !known {
		t.Fatalf("%s: the judge has no row of the question", qid)
	}
	if ok {
		t.Fatalf("%s: the judge says a value of the broken chain is correct", qid)
	}
}

// scWant asserts (a) or (b): the count of a stage.
func scWant(t *testing.T, stage string, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: %d, want %d", stage, got, want)
	}
}

// ---- the record formats (a line of another shape fails the walk) ----

func scFile(files map[string][]byte, name string) ([]byte, error) {
	data, ok := files[name]
	if !ok {
		return nil, fmt.Errorf("%s: the evidence has no such file", name)
	}
	return data, nil
}

// scTable reads a TSV of exactly cols non-empty fields a row; "#" lines and blank lines are not rows.
func scTable(files map[string][]byte, name string, cols int) ([][]string, error) {
	data, err := scFile(files, name)
	if err != nil {
		return nil, err
	}
	var out [][]string
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != cols {
			return nil, fmt.Errorf("%s:%d: %d tab-separated fields, want %d", name, i+1, len(f), cols)
		}
		if slices.Contains(f, "") {
			return nil, fmt.Errorf("%s:%d: an empty field", name, i+1)
		}
		out = append(out, f)
	}
	return out, nil
}

// scLine is a line of a log: an RFC 3339 time, then words that are bare (at most one) or key=value.
type scLine struct {
	Word string
	KV   map[string]string
}

// scLog reads a log of lines of an RFC 3339 time and then key=value words. A log that has a bare
// word (a verb) names the ones it has in words, and every line has one of them; a log that names
// none has no bare word. Any other line fails the read.
func scLog(files map[string][]byte, name string, words ...string) ([]scLine, error) {
	data, err := scFile(files, name)
	if err != nil {
		return nil, err
	}
	var out []scLine
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			return nil, fmt.Errorf("%s:%d: a blank line that is not empty", name, i+1)
		}
		if _, err := time.Parse(time.RFC3339, f[0]); err != nil {
			return nil, fmt.Errorf("%s:%d: the line does not start with an RFC 3339 time", name, i+1)
		}
		l := scLine{KV: map[string]string{}}
		for _, w := range f[1:] {
			k, v, isKV := strings.Cut(w, "=")
			switch {
			case !isKV && l.Word != "":
				return nil, fmt.Errorf("%s:%d: two bare words", name, i+1)
			case !isKV:
				l.Word = w
			case k == "":
				return nil, fmt.Errorf("%s:%d: a word that starts with =", name, i+1)
			default:
				if _, dup := l.KV[k]; dup {
					return nil, fmt.Errorf("%s:%d: a key twice", name, i+1)
				}
				l.KV[k] = v
			}
		}
		if (len(words) == 0 && l.Word != "") || (len(words) > 0 && !slices.Contains(words, l.Word)) {
			return nil, fmt.Errorf("%s:%d: a line without one of the log's bare words (or with a bare word in a log that has none)", name, i+1)
		}
		out = append(out, l)
	}
	return out, nil
}

// scJSONL reads a file of one JSON object a line: every line is an object, and only the empty
// element after the last newline is not a line (a blank line between two lines fails the read).
func scJSONL[T any](files map[string][]byte, name string) ([]T, error) {
	data, err := scFile(files, name)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var out []T
	for i, line := range lines {
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return nil, fmt.Errorf("%s:%d: not a JSON object of the expected shape: %w", name, i+1, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// scEvent is a line of 50's falco-events.jsonl (the alert store's simple export).
type scEvent struct {
	Time    string  `json:"time"`
	Rule    string  `json:"rule"`
	AlertID string  `json:"alert_id"`
	FDName  *string `json:"fd.name"`
	at      time.Time
}

func scEvents(files map[string][]byte) ([]scEvent, error) {
	evs, err := scJSONL[scEvent](files, scEventsFile)
	if err != nil {
		return nil, err
	}
	for i := range evs {
		at, err := time.Parse(time.RFC3339, evs[i].Time)
		if err != nil {
			return nil, fmt.Errorf("%s: event %d has no RFC 3339 time", scEventsFile, i+1)
		}
		if evs[i].Rule == "" || evs[i].AlertID == "" {
			return nil, fmt.Errorf("%s: event %d has no rule or no alert_id", scEventsFile, i+1)
		}
		evs[i].at = at
	}
	return evs, nil
}

// scCopy is a "copy" line of snapshot-copy.log.
type scCopy struct {
	Pass, Path string
}

// scCopies is the copy lines by fid (the start and done lines are not copies).
func scCopies(files map[string][]byte) (map[string][]scCopy, error) {
	lines, err := scLog(files, scCopiesFile, "start", "copy", "done")
	if err != nil {
		return nil, err
	}
	out := map[string][]scCopy{}
	for _, l := range lines {
		if l.Word != "copy" {
			continue
		}
		fid, pass, path := l.KV["fid"], l.KV["pass"], l.KV["path"]
		if fid == "" || pass == "" || path == "" {
			return nil, fmt.Errorf("%s: a copy line without fid, pass or path", scCopiesFile)
		}
		out[fid] = append(out[fid], scCopy{Pass: pass, Path: path})
	}
	return out, nil
}

// ---- the chain of 50 ----

// scTriage is what the walk of the four questions of 50 gives: the count of every stage the README
// states, and the value each question ends on ("" unless its last stage is exactly one row). The
// execs, the fid and the shells are what the mutations of the tests break.
//
// Every field has a comment line above it, so that no two fields share a column block.
type scTriage struct {
	// Q1: the exec_ids of the web service's sh children.
	Shells []string

	// Q1: the alert rows of those shells, the Run shell untrusted events of those alerts, and how
	// many of the events are at the earliest time.
	ShellAlerts, ShellEvents, Earliest int

	// Q1: the earliest event's time and its shell (set only when one event is the earliest).
	FirstTime, FirstExec string

	// Q2: the shells (of Q1's) with a cat and a wget child.
	ReadShells []string

	// Q2: the cat children of those shells, the Read sensitive file events of their alerts, and the
	// ones whose fd.name is not under conf/.
	Cats, CatEvents, NonConf int

	// Q2: the fd.name of the one read outside conf/ and its cat (set only when there is one).
	CredFile, CredExec string

	// Q3: the files the reading shell's children wrote (rows of file-writes.tsv), by program.
	Writers3 map[string]int

	// Q3: the tar rows among them, and the copy lines of those rows' fids.
	Tars3, Copies3 int

	// Q3: the path of the one tar's file and its tar (set only when one row and one line).
	BundleFile, BundleExec string

	// Q4: the shells that are not the reading shell.
	Others []string

	// Q4: the files their children wrote, by program.
	Writers4 map[string]int

	// Q4: the copy lines of those files in the /home pass.
	HomeLines int

	// Q4: the path of the one such line, its writer and its fid (set only when there is one line).
	SurveyFile, SurveyExec, SurveyFid string
}

// scSolveTriage walks 50's README steps over files. An error is a record that cannot be read.
func scSolveTriage(files map[string][]byte) (scTriage, error) {
	var c scTriage
	tree, err := scTable(files, scTreeFile, 5)
	if err != nil {
		return c, err
	}
	comm, parent := map[string]string{}, map[string]string{}
	var order []string
	for _, r := range tree {
		if _, dup := comm[r[0]]; dup {
			return c, fmt.Errorf("%s: an exec_id is on two rows", scTreeFile)
		}
		comm[r[0]], parent[r[0]] = r[4], r[1]
		order = append(order, r[0])
	}
	// kids are the exec_ids, in the file's order, whose parent is in parents and whose program is name.
	kids := func(parents map[string]bool, name string) []string {
		var out []string
		for _, id := range order {
			if parents[parent[id]] && comm[id] == name {
				out = append(out, id)
			}
		}
		return out
	}
	procs, err := scTable(files, scAlertProcsFile, 2)
	if err != nil {
		return c, err
	}
	alertsOf := map[string][]string{}
	for _, r := range procs {
		alertsOf[r[1]] = append(alertsOf[r[1]], r[0])
	}
	evs, err := scEvents(files)
	if err != nil {
		return c, err
	}
	byAlert := map[string][]scEvent{}
	for _, e := range evs {
		byAlert[e.AlertID] = append(byAlert[e.AlertID], e)
	}
	type hit struct {
		exec string
		ev   scEvent
	}
	// hits are the events of the rule on the alerts of the execs, and the number of those alerts.
	hits := func(execs []string, rule string) ([]hit, int) {
		var out []hit
		alerts := 0
		for _, x := range execs {
			for _, a := range alertsOf[x] {
				alerts++
				for _, e := range byAlert[a] {
					if e.Rule == rule {
						out = append(out, hit{x, e})
					}
				}
			}
		}
		return out, alerts
	}

	// Q1: the sh children of the web service, their alerts, the earliest Run shell untrusted.
	web := map[string]bool{}
	for id, cm := range comm {
		if cm == scWebComm {
			web[id] = true
		}
	}
	c.Shells = kids(web, "sh")
	h1, alerts := hits(c.Shells, scRuleShell)
	c.ShellAlerts, c.ShellEvents = alerts, len(h1)
	if len(h1) > 0 {
		first := h1[0]
		for _, h := range h1[1:] {
			if h.ev.at.Before(first.ev.at) {
				first = h
			}
		}
		for _, h := range h1 {
			if h.ev.at.Equal(first.ev.at) {
				c.Earliest++
			}
		}
		if c.Earliest == 1 {
			c.FirstTime, c.FirstExec = first.ev.Time, first.exec
		}
	}

	// Q2: the shell with a wget and a cat child, its cat children, their read alerts, the one that
	// is not the configuration.
	readSet := map[string]bool{}
	for _, s := range c.Shells {
		own := map[string]bool{}
		for _, id := range order {
			if parent[id] == s {
				own[comm[id]] = true
			}
		}
		if own["cat"] && own["wget"] {
			c.ReadShells = append(c.ReadShells, s)
			readSet[s] = true
		}
	}
	cats := kids(readSet, "cat")
	c.Cats = len(cats)
	h2, _ := hits(cats, scRuleRead)
	c.CatEvents = len(h2)
	for _, h := range h2 {
		if h.ev.FDName == nil {
			return c, fmt.Errorf("%s: a %s event without fd.name", scEventsFile, scRuleRead)
		}
		if !strings.Contains(*h.ev.FDName, scConfDir) {
			c.NonConf++
			c.CredFile, c.CredExec = *h.ev.FDName, h.exec
		}
	}
	if c.NonConf != 1 {
		c.CredFile, c.CredExec = "", ""
	}

	// Q3 and Q4: the files the children of a shell wrote (file-writes.tsv), and their copy lines.
	writes, err := scTable(files, scWritesFile, 2)
	if err != nil {
		return c, err
	}
	copies, err := scCopies(files)
	if err != nil {
		return c, err
	}
	type write struct{ fid, exec, comm string }
	writersOf := func(parents map[string]bool) ([]write, map[string]int) {
		var out []write
		byComm := map[string]int{}
		for _, r := range writes {
			if parents[parent[r[1]]] {
				out = append(out, write{r[0], r[1], comm[r[1]]})
				byComm[comm[r[1]]]++
			}
		}
		return out, byComm
	}

	// Q3: of the reading shell's children's files, the tar's.
	w3, by3 := writersOf(readSet)
	c.Writers3 = by3
	var tars []write
	var l3 []scCopy
	for _, w := range w3 {
		if w.comm == "tar" {
			tars = append(tars, w)
			l3 = append(l3, copies[w.fid]...)
		}
	}
	c.Tars3, c.Copies3 = len(tars), len(l3)
	if len(tars) == 1 && len(l3) == 1 {
		c.BundleFile, c.BundleExec = l3[0].Path, tars[0].exec
	}

	// Q4: of the other shells' children's files, the one the snapshot copied in the /home pass.
	others := map[string]bool{}
	for _, s := range c.Shells {
		if !readSet[s] {
			others[s] = true
			c.Others = append(c.Others, s)
		}
	}
	w4, by4 := writersOf(others)
	c.Writers4 = by4
	type homeLine struct {
		w write
		l scCopy
	}
	var home []homeLine
	for _, w := range w4 {
		for _, l := range copies[w.fid] {
			if l.Pass == scHomePass {
				home = append(home, homeLine{w, l})
			}
		}
	}
	c.HomeLines = len(home)
	if len(home) == 1 {
		c.SurveyFile, c.SurveyExec, c.SurveyFid = home[0].l.Path, home[0].w.exec, home[0].w.fid
	}
	return c, nil
}

func scTriageOf(t *testing.T) (scPractice, scTriage) {
	t.Helper()
	p := scLoad(t, crossIRA)
	c, err := scSolveTriage(p.files)
	if err != nil {
		t.Fatalf("%s: the practice evidence cannot be read: %v", crossIRA, err)
	}
	return p, c
}

func TestSolutionChain_Triage_FirstShell(t *testing.T) {
	p, c := scTriageOf(t)
	scWant(t, "Q1 sh children of the web service's processes", len(c.Shells), 3)
	scWant(t, "Q1 alert rows of those shells", c.ShellAlerts, 3)
	scWant(t, "Q1 Run shell untrusted events of those alerts", c.ShellEvents, 3)
	scWant(t, "Q1 events at the earliest time", c.Earliest, 1)
	scAnswerIs(t, p, "first-shell", c.FirstTime)
}

func TestSolutionChain_Triage_CredFile(t *testing.T) {
	p, c := scTriageOf(t)
	scWant(t, "Q2 shells with a wget and a cat child", len(c.ReadShells), 1)
	scWant(t, "Q2 cat children of that shell", c.Cats, 2)
	scWant(t, "Q2 Read sensitive file events of those cats", c.CatEvents, 2)
	scWant(t, "Q2 reads outside conf/", c.NonConf, 1)
	scAnswerIs(t, p, "cred-file", c.CredFile)
}

func TestSolutionChain_Triage_BundleFile(t *testing.T) {
	p, c := scTriageOf(t)
	scWant(t, "Q3 reading shells", len(c.ReadShells), 1)
	want := map[string]int{"tar": 1, "wget": 2, "tee": 1}
	if !maps.Equal(c.Writers3, want) {
		t.Fatalf("Q3 files written by the reading shell's children, by program: %v, want %v", c.Writers3, want)
	}
	scWant(t, "Q3 tar rows", c.Tars3, 1)
	scWant(t, "Q3 copy lines of the tar's file", c.Copies3, 1)
	scAnswerIs(t, p, "bundle-file", c.BundleFile)
}

func TestSolutionChain_Triage_SurveyFile(t *testing.T) {
	p, c := scTriageOf(t)
	scWant(t, "Q4 shells other than the reading one", len(c.Others), 2)
	want := map[string]int{"tee": 1, "tar": 1}
	if !maps.Equal(c.Writers4, want) {
		t.Fatalf("Q4 files written by the other shells' children, by program: %v, want %v", c.Writers4, want)
	}
	scWant(t, "Q4 copy lines in the /home pass", c.HomeLines, 1)
	scAnswerIs(t, p, "survey-file", c.SurveyFile)
}

// ---- the mutations (the same walk over a copy of the evidence that is broken in memory) ----

func scClone(files map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(files))
	for k, v := range files {
		out[k] = bytes.Clone(v)
	}
	return out
}

// scFresh fails the test if a synthetic word of a mutation is in the evidence already.
func scFresh(t *testing.T, files map[string][]byte, words ...string) {
	t.Helper()
	for name, data := range files {
		for _, w := range words {
			if bytes.Contains(data, []byte(w)) {
				t.Fatalf("%s holds the synthetic word of a mutation", name)
			}
		}
	}
}

// scAppend adds a line to the end of a file of the copy.
func scAppend(t *testing.T, files map[string][]byte, name string, fields ...string) {
	t.Helper()
	data, ok := files[name]
	if !ok || len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("%s: not a file that ends with a newline", name)
	}
	files[name] = append(data, []byte(strings.Join(fields, "\t")+"\n")...)
}

// scAppendJSON adds a JSON object as a line to the end of a file of the copy.
func scAppendJSON(t *testing.T, files map[string][]byte, name string, obj map[string]any) {
	t.Helper()
	line, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	scAppend(t, files, name, string(line))
}

// scEditRow changes the one row of a TSV file of the copy whose first field is key: f gives the new
// fields, nil drops the row. Not exactly one such row fails the test.
func scEditRow(t *testing.T, files map[string][]byte, name, key string, f func([]string) []string) {
	t.Helper()
	data, ok := files[name]
	if !ok {
		t.Fatalf("%s: no such file in the copy", name)
	}
	lines := strings.Split(string(data), "\n")
	hit := -1
	for i, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Split(line, "\t")[0] == key {
			if hit >= 0 {
				t.Fatalf("%s: the key is on two rows", name)
			}
			hit = i
		}
	}
	if hit < 0 {
		t.Fatalf("%s: the key is on no row", name)
	}
	if nf := f(strings.Split(lines[hit], "\t")); nf == nil {
		lines = append(lines[:hit], lines[hit+1:]...)
	} else {
		lines[hit] = strings.Join(nf, "\t")
	}
	files[name] = []byte(strings.Join(lines, "\n"))
}

// scBreakTriage is the walk over a copy of the practice evidence after mutate broke it. The copy
// must still be readable: a mutation changes the chain, not the format of a record.
func scBreakTriage(t *testing.T, p scPractice, mutate func(files map[string][]byte)) scTriage {
	t.Helper()
	files := scClone(p.files)
	scFresh(t, files, scFreshAlert, scFreshExec, scFreshFid)
	mutate(files)
	got, err := scSolveTriage(files)
	if err != nil {
		t.Fatalf("the broken evidence cannot be read (a mutation changes the chain, not a record's form): %v", err)
	}
	return got
}

// scNeed fails the mutation tests when the unbroken chain did not end on a row to break.
func scNeed(t *testing.T, what, id string) {
	t.Helper()
	if id == "" {
		t.Fatalf("the unbroken chain has no %s to break (the question's own test says why)", what)
	}
}

func TestSolutionChain_Triage_FirstShellBroken(t *testing.T) {
	p, c := scTriageOf(t)
	scNeed(t, "first shell", c.FirstExec)

	t.Run("the first shell is no longer a child of the web service", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scEditRow(t, f, scTreeFile, c.FirstExec, func(r []string) []string {
				r[1] = "-"
				return r
			})
		})
		scWant(t, "Q1 sh children of the web service's processes", len(got.Shells), 2)
		if got.FirstTime == c.FirstTime {
			t.Fatalf("Q1: the earliest time did not move off the shell that left the web service")
		}
		scNotCorrect(t, p, "first-shell", got.FirstTime)
	})
	t.Run("a second alert of the first shell at the same earliest time", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scAppend(t, f, scAlertProcsFile, scFreshAlert, c.FirstExec)
			scAppendJSON(t, f, scEventsFile, map[string]any{"time": c.FirstTime, "rule": scRuleShell, "alert_id": scFreshAlert, "fd.name": nil})
		})
		scWant(t, "Q1 alert rows of those shells", got.ShellAlerts, 4)
		scWant(t, "Q1 events at the earliest time", got.Earliest, 2)
		if got.FirstTime != "" {
			t.Fatalf("Q1: two events at the earliest time still end on a value")
		}
	})
}

func TestSolutionChain_Triage_CredFileBroken(t *testing.T) {
	p, c := scTriageOf(t)
	scNeed(t, "credential read", c.CredExec)

	t.Run("the cat that read the credential is another program", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scEditRow(t, f, scTreeFile, c.CredExec, func(r []string) []string {
				r[4] = "tee"
				return r
			})
		})
		scWant(t, "Q2 cat children of the reading shell", got.Cats, 1)
		scWant(t, "Q2 reads outside conf/", got.NonConf, 0)
		if got.CredFile != "" {
			t.Fatalf("Q2: a chain without the credential read still ends on a value")
		}
	})
	t.Run("a second read outside conf/ by the same cat", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scAppend(t, f, scAlertProcsFile, scFreshAlert, c.CredExec)
			scAppendJSON(t, f, scEventsFile, map[string]any{"time": scFreshTime, "rule": scRuleRead, "alert_id": scFreshAlert, "fd.name": "/srv/synthetic/extra.key"})
		})
		scWant(t, "Q2 Read sensitive file events of those cats", got.CatEvents, 3)
		scWant(t, "Q2 reads outside conf/", got.NonConf, 2)
		if got.CredFile != "" {
			t.Fatalf("Q2: two reads outside conf/ still end on a value")
		}
	})
}

func TestSolutionChain_Triage_BundleFileBroken(t *testing.T) {
	p, c := scTriageOf(t)
	scNeed(t, "bundle writer", c.BundleExec)
	if len(c.Others) == 0 || len(c.ReadShells) != 1 {
		t.Fatalf("the unbroken chain has no other shell to move the writer to")
	}

	t.Run("the tar that wrote the file is a child of the other shell", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scEditRow(t, f, scTreeFile, c.BundleExec, func(r []string) []string {
				r[1] = c.Others[0]
				return r
			})
		})
		scWant(t, "Q3 tar rows", got.Tars3, 0)
		if got.BundleFile != "" {
			t.Fatalf("Q3: a chain without the reading shell's tar still ends on a value")
		}
	})
	t.Run("a second tar of the reading shell wrote a file in /tmp", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scAppend(t, f, scTreeFile, scFreshExec, c.ReadShells[0], "nimbus-desk", "desk", "tar")
			scAppend(t, f, scWritesFile, scFreshFid, scFreshExec)
			scAppend(t, f, scCopiesFile, scFreshTime+" copy pass=tmp fid="+scFreshFid+" path=/tmp/synthetic/extra.bin")
		})
		scWant(t, "Q3 tar rows", got.Tars3, 2)
		scWant(t, "Q3 copy lines of the tars' files", got.Copies3, 2)
		if got.BundleFile != "" {
			t.Fatalf("Q3: two tar files still end on a value")
		}
	})
}

func TestSolutionChain_Triage_SurveyFileBroken(t *testing.T) {
	p, c := scTriageOf(t)
	scNeed(t, "survey writer", c.SurveyExec)
	scNeed(t, "survey fid", c.SurveyFid)
	if len(c.ReadShells) != 1 {
		t.Fatalf("the unbroken chain has no reading shell to move the writer to")
	}

	t.Run("the tee that wrote the file is a child of the reading shell", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scEditRow(t, f, scTreeFile, c.SurveyExec, func(r []string) []string {
				r[1] = c.ReadShells[0]
				return r
			})
		})
		scWant(t, "Q4 copy lines in the /home pass", got.HomeLines, 0)
		if got.SurveyFile != "" {
			t.Fatalf("Q4: a chain without the other shell's tee still ends on a value")
		}
	})
	t.Run("the snapshot copied the file twice in the /home pass", func(t *testing.T) {
		got := scBreakTriage(t, p, func(f map[string][]byte) {
			scAppend(t, f, scCopiesFile, scFreshTime+" copy pass="+scHomePass+" fid="+c.SurveyFid+" path=/home/synthetic/extra.txt")
		})
		scWant(t, "Q4 copy lines in the /home pass", got.HomeLines, 2)
		if got.SurveyFile != "" {
			t.Fatalf("Q4: two copy lines of the file still end on a value")
		}
	})
}
