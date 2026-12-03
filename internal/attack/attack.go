// Package attack is the vendored MITRE ATT&CK Enterprise table this repo pins (ADR-0057 D2):
// the tactics in the order of the matrix, the techniques the challenge cards use and the
// tactics each belongs to, and the tactics this kit excludes on purpose with a reason key.
//
// The data is two files next to this one (enterprise.tsv, excluded.tsv), embedded into the
// binary and also read by scripts/gen-attack-layer.py. The table is data, not code: the
// columns of the ATT&CK table are its tactic rows, so no list of tactics is written on a
// screen or in a generator. How to add a technique: README.md.
package attack

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed enterprise.tsv
var enterpriseTSV []byte

//go:embed excluded.tsv
var excludedTSV []byte

var (
	tacticIDRE    = regexp.MustCompile(`^TA[0-9]{4}$`)
	techniqueIDRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	reasonKeyRE   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	versionRE     = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

// Tactic is one column of the matrix.
type Tactic struct {
	ID   string // TAxxxx
	Name string // the v19 name, the value a card's `tactic:` holds
}

// Technique is one technique or sub-technique row.
type Technique struct {
	ID        string   // Txxxx or Txxxx.yyy
	Name      string   // its own name; a sub-technique's without the parent's
	TacticIDs []string // the tactics it belongs to, in the order of the row
}

// Parent is the id of a sub-technique's parent ("" for a technique that is not a
// sub-technique).
func (t Technique) Parent() string {
	if i := strings.IndexByte(t.ID, '.'); i >= 0 {
		return t.ID[:i]
	}
	return ""
}

// Table is the parsed data. It is read-only after Parse.
type Table struct {
	version      string
	tactics      []Tactic
	tacticByName map[string]int // name -> index into tactics
	tacticByID   map[string]int // id -> index into tactics
	techniques   map[string]Technique
	excluded     map[string]string // tactic id -> reason key
}

var enterprise = sync.OnceValues(func() (*Table, error) {
	return Parse(enterpriseTSV, excludedTSV)
})

// Enterprise is the embedded table. The error is the same on every call: a broken data
// file is a broken binary, and every caller refuses to go on (fail-closed).
func Enterprise() (*Table, error) { return enterprise() }

// Version is the ATT&CK version the data pins (its `version` row).
func (t *Table) Version() string { return t.version }

// Tactics is every tactic in the order of the matrix (a copy).
func (t *Table) Tactics() []Tactic { return append([]Tactic(nil), t.tactics...) }

// TacticByName is the tactic a card names by its v19 name.
func (t *Table) TacticByName(name string) (Tactic, bool) {
	i, ok := t.tacticByName[name]
	if !ok {
		return Tactic{}, false
	}
	return t.tactics[i], true
}

// TacticByID is the tactic with the id TAxxxx.
func (t *Table) TacticByID(id string) (Tactic, bool) {
	i, ok := t.tacticByID[id]
	if !ok {
		return Tactic{}, false
	}
	return t.tactics[i], true
}

// Technique is the row of id.
func (t *Table) Technique(id string) (Technique, bool) {
	tq, ok := t.techniques[id]
	if !ok {
		return Technique{}, false
	}
	tq.TacticIDs = append([]string(nil), tq.TacticIDs...)
	return tq, true
}

// DisplayName is the name MITRE shows for id: "<parent>: <own name>" for a sub-technique,
// the own name otherwise.
func (t *Table) DisplayName(id string) (string, bool) {
	tq, ok := t.techniques[id]
	if !ok {
		return "", false
	}
	if p := tq.Parent(); p != "" {
		// Parse guarantees the parent row.
		return t.techniques[p].Name + ": " + tq.Name, true
	}
	return tq.Name, true
}

// Excluded is the reason key of a tactic this kit excludes on purpose (excluded.tsv).
func (t *Table) Excluded(tacticID string) (reasonKey string, ok bool) {
	reasonKey, ok = t.excluded[tacticID]
	return reasonKey, ok
}

// ErrUnknownTactic and the errors below are what Check returns, wrapped with the values.
var (
	ErrUnknownTactic    = errors.New("not a tactic of the ATT&CK table")
	ErrUnknownTechnique = errors.New("not a technique of the ATT&CK table (add its row to internal/attack/enterprise.tsv first)")
	ErrNotInTactic      = errors.New("the technique does not belong to the tactic")
)

// Check is nil when tacticName is a tactic of the table, techniqueID is a technique of the
// table, and the technique belongs to that tactic.
func (t *Table) Check(tacticName, techniqueID string) error {
	tc, ok := t.TacticByName(tacticName)
	if !ok {
		return fmt.Errorf("tactic %q: %w", tacticName, ErrUnknownTactic)
	}
	tq, ok := t.techniques[techniqueID]
	if !ok {
		return fmt.Errorf("technique %q: %w", techniqueID, ErrUnknownTechnique)
	}
	if slices.Contains(tq.TacticIDs, tc.ID) {
		return nil
	}
	return fmt.Errorf("technique %q is in %v, not in %s %q: %w", techniqueID, tq.TacticIDs, tc.ID, tc.Name, ErrNotInTactic)
}

// Parse reads the two data files. Every rule of the format is checked; the first broken
// row is the error (named by file and line).
func Parse(enterpriseData, excludedData []byte) (*Table, error) {
	t := &Table{
		tacticByName: map[string]int{},
		tacticByID:   map[string]int{},
		techniques:   map[string]Technique{},
		excluded:     map[string]string{},
	}
	var order []string // technique ids in file order, for the parent check
	err := eachRow(enterpriseData, func(line int, f []string) error {
		switch f[0] {
		case "version":
			if len(f) != 2 {
				return fmt.Errorf("a version row has 2 fields, got %d", len(f))
			}
			if t.version != "" {
				return errors.New("a second version row")
			}
			if !versionRE.MatchString(f[1]) {
				return fmt.Errorf("version %q is not a version number", f[1])
			}
			t.version = f[1]
		case "tactic":
			if len(f) != 3 {
				return fmt.Errorf("a tactic row has 3 fields, got %d", len(f))
			}
			id, name := f[1], f[2]
			if !tacticIDRE.MatchString(id) {
				return fmt.Errorf("tactic id %q does not match %s", id, tacticIDRE)
			}
			if _, dup := t.tacticByID[id]; dup {
				return fmt.Errorf("tactic id %q twice", id)
			}
			if _, dup := t.tacticByName[name]; dup {
				return fmt.Errorf("tactic name %q twice", name)
			}
			t.tacticByID[id] = len(t.tactics)
			t.tacticByName[name] = len(t.tactics)
			t.tactics = append(t.tactics, Tactic{ID: id, Name: name})
		case "technique":
			if len(f) != 4 {
				return fmt.Errorf("a technique row has 4 fields, got %d", len(f))
			}
			id, name := f[1], f[2]
			if !techniqueIDRE.MatchString(id) {
				return fmt.Errorf("technique id %q does not match %s", id, techniqueIDRE)
			}
			if _, dup := t.techniques[id]; dup {
				return fmt.Errorf("technique id %q twice", id)
			}
			var tactics []string
			seen := map[string]bool{}
			for _, tid := range strings.Split(f[3], ",") {
				if _, ok := t.tacticByID[tid]; !ok {
					return fmt.Errorf("technique %q: tactic %q has no tactic row above it", id, tid)
				}
				if seen[tid] {
					return fmt.Errorf("technique %q: tactic %q twice", id, tid)
				}
				seen[tid] = true
				tactics = append(tactics, tid)
			}
			t.techniques[id] = Technique{ID: id, Name: name, TacticIDs: tactics}
			order = append(order, id)
		default:
			return fmt.Errorf("unknown row kind %q (want version, tactic or technique)", f[0])
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enterprise.tsv: %w", err)
	}
	if t.version == "" {
		return nil, errors.New("enterprise.tsv: no version row")
	}
	if len(t.tactics) == 0 || len(t.techniques) == 0 {
		return nil, errors.New("enterprise.tsv: no tactic row or no technique row")
	}
	for _, id := range order {
		tq := t.techniques[id]
		p := tq.Parent()
		if p == "" {
			continue
		}
		parent, ok := t.techniques[p]
		if !ok {
			return nil, fmt.Errorf("enterprise.tsv: sub-technique %q has no row for its parent %q", id, p)
		}
		for _, tid := range tq.TacticIDs {
			if !slices.Contains(parent.TacticIDs, tid) {
				return nil, fmt.Errorf("enterprise.tsv: sub-technique %q is in tactic %q, its parent %q is not", id, tid, p)
			}
		}
	}

	err = eachRow(excludedData, func(line int, f []string) error {
		if len(f) != 2 {
			return fmt.Errorf("a row has 2 fields (<TAxxxx> <reasonKey>), got %d", len(f))
		}
		id, key := f[0], f[1]
		if _, ok := t.tacticByID[id]; !ok {
			return fmt.Errorf("tactic %q is not a tactic of enterprise.tsv", id)
		}
		if _, dup := t.excluded[id]; dup {
			return fmt.Errorf("tactic %q twice", id)
		}
		if !reasonKeyRE.MatchString(key) {
			return fmt.Errorf("reasonKey %q does not match %s", key, reasonKeyRE)
		}
		t.excluded[id] = key
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("excluded.tsv: %w", err)
	}
	return t, nil
}

// eachRow calls fn for each data row (not empty, not a `#` comment) with its fields. A row
// with an empty field, a space around a field or a CR is an error, so a value cannot be read
// two ways by the two readers (this package and scripts/gen-attack-layer.py).
func eachRow(data []byte, fn func(line int, fields []string) error) error {
	for i, ln := range strings.Split(string(data), "\n") {
		line := i + 1
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.ContainsRune(ln, '\r') {
			return fmt.Errorf("line %d: a CR", line)
		}
		f := strings.Split(ln, "\t")
		for _, v := range f {
			if v == "" || strings.TrimSpace(v) != v {
				return fmt.Errorf("line %d: an empty field or a space around a field", line)
			}
		}
		if err := fn(line, f); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}
	return nil
}
