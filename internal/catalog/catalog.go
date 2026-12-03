// Package catalog loads challenge metadata from `challenges/<NN>-<slug>/falco-rule.yaml`.
//
// Schema:
//
//	challengeId:   string — optional. Omitted: filled with the directory name.
//	               Explicit: MUST equal the directory name, otherwise Load
//	               rejects the file (ADR-0026 interpretation 1; app#320). The
//	               directory name is canonical: the challenge image builder,
//	               journeys, fixtures paths and hint-leak check all key by it.
//	type:          "trigger" | "evade" | "detect" | "investigate" (required)
//	expectedRules: []string  — solve when one of these rules fires
//	forbiddenRules:[]string  — submission rejected once any of these has fired
//	               for the participant DURING THIS CHALLENGE'S ATTEMPT (ADR-0003
//	               attempt scope: the challenge became the participant's
//	               "current" mission — internal/store.MarkDirty/DirtyRules/
//	               ResetDirty via scoring.Grader.OnRuleFire/evaluateClean), until
//	               they explicitly reset the taint. A required rule fire that
//	               solves an EARLIER trigger challenge is exempt even if it is
//	               also THIS challenge's forbiddenRule (the twin-mission case —
//	               see ADR-0003 §A1). This is NOT a recent-window check: no
//	               amount of waiting clears an established taint.
//	expectedFlag:  string (required for "evade"; must match FALCO{...})
//	requireExfil:  bool — evade only; solve also requires the user to have
//	               exfiltrated the correct flag to the collector
//	               (POST /api/challenges/{cid}/exfil) before submitting.
//	requireExpectedRuleFire: bool — evade only (ADR-0008); solve also
//	               requires that at least one of expectedRules has fired for
//	               this (user, challenge) at some point (a POSITIVE proof the
//	               participant actually exercised the evasion technique, not
//	               just the ABSENCE of a forbiddenRules taint — ADR-0003 C5 /
//	               ADR-0008 Context). Requires len(expectedRules) > 0 (see
//	               parseFile). Unlike requireExfil, the recorded fire is
//	               NEVER cleared by the participant's reset-dirty endpoint
//	               (see internal/store's expected_rule_fire table doc for
//	               why this asymmetry is safe).
//	detect:        Detect — required for "detect"; the capture pair + rule
//	               skeleton the participant's condition is graded against
//	               (see Detect and the detect-challenge design doc).
//	investigate:   Investigate — required for "investigate" (ADR-0056, Proposed):
//	               the evidence mount and the questions' shape (id, format,
//	               attempts, params). Decoded strictly; see investigate.go. The
//	               "investigate" name is provisional (TypeInvestigate).
package catalog

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/catalog/challengeid"
)

var flagRE = regexp.MustCompile(`^FALCO\{[A-Za-z0-9_-]+\}$`)

// The `type:` values of a challenge. TypeInvestigate (investigate.go) is the 4th.
// The set is also written out as shell `case` patterns in
// images/challenge/Dockerfile (the missions-builder) and in
// scripts/check-image-hygiene.sh (ADR-0026 V2): TestTypeSet_ShellCopiesMatchTheCatalog
// holds those copies to Types.
const (
	TypeTrigger = "trigger"
	TypeEvade   = "evade"
	TypeDetect  = "detect"
)

// Types is the closed set of challenge types parseFile accepts. Adding a type
// means adding it here, to parseFile's switch and to the two shell copies above;
// the parity test is red until all of them agree.
func Types() []string {
	return []string{TypeTrigger, TypeEvade, TypeDetect, TypeInvestigate}
}

// DefaultDetectRuleName is the fixed rule name the participant condition is
// wrapped into when detect.ruleName is unset. The grader greps fires of this
// rule name across the two captures.
const DefaultDetectRuleName = "participant_detect"

// Detect holds the metadata for a "detect" challenge: the participant authors
// only a Falco `condition:` string, which the grader wraps into a fixed rule
// (RuleName) and replays against two pre-recorded captures — the evasion
// capture (must fire) and the benign capture (must NOT fire).
//
// EvasionCapturePath / BenignCapturePath are the validated, cleaned RELATIVE
// paths (relative to the challenge dir) resolved once at load time by
// resolveCapture. They are the SINGLE SOURCE for both the local-exec runner and
// the k8s-Job runner: neither may re-derive a path from the raw yaml or rebuild
// it from segments — doing so would reintroduce the `..`/absolute/symlink escape
// that resolveCapture rejects. Runners join these against a trusted base dir
// (the challenge dir, or a read-only in-image capture root) only.
type Detect struct {
	// Raw yaml inputs. EvasionCapture / BenignCapture are participant-facing
	// only in the sense that the OPERATOR authors them; they are never
	// participant-controlled at grade time (only the condition is).
	EvasionCapture string   `yaml:"evasionCapture"`
	BenignCapture  string   `yaml:"benignCapture"`
	RuleName       string   `yaml:"ruleName"`
	AllowedMacros  []string `yaml:"allowedMacros"`

	// Resolved, validated relative capture paths (populated by resolveCapture at
	// load time; cleaned, guaranteed within the challenge dir). Not yaml fields.
	EvasionCapturePath string `yaml:"-"`
	BenignCapturePath  string `yaml:"-"`
}

type Challenge struct {
	ID             string   `yaml:"challengeId"`
	Type           string   `yaml:"type"`
	ExpectedRules  []string `yaml:"expectedRules"`
	ForbiddenRules []string `yaml:"forbiddenRules"`
	ExpectedFlag   string   `yaml:"expectedFlag"`
	RequireExfil   bool     `yaml:"requireExfil"`
	// RequireExpectedRuleFire (ADR-0008): evade only. When true, load-time
	// validation (parseFile) requires len(ExpectedRules) > 0 — mirroring the
	// trigger-type validation below — since a positive-proof gate with no
	// rule to prove would be unsatisfiable by construction.
	RequireExpectedRuleFire bool    `yaml:"requireExpectedRuleFire"`
	Detect                  *Detect `yaml:"detect"`
	// Investigate is the block of an "investigate" challenge (ADR-0056, see
	// investigate.go); nil for every other type.
	Investigate *Investigate `yaml:"investigate"`
	// NoHintPenalty exempts this challenge's revealed hints from the
	// per-hint-index score penalty (scoring.Grader.UserScore). Intended for
	// zero-stakes onboarding missions (00-tutorial) where hints should be
	// free to encourage exploring the UI without fear of losing points on
	// the real scored missions that follow. Default false (every other
	// challenge keeps the existing penalty schedule unchanged).
	NoHintPenalty bool `yaml:"noHintPenalty"`
	// dir is the challenge's directory name (e.g. "03-stealth-read-detect"),
	// captured at load time. Detect capture paths are relative to <catalogRoot>/<dir>.
	// Not a yaml field.
	dir string `yaml:"-"`
}

// Dir returns the challenge's directory name relative to the catalog root
// (empty for challenges constructed in tests without Load). Detect runners join
// the resolved capture paths against <catalogRoot>/<Dir> — never against
// participant input.
func (c Challenge) Dir() string { return c.dir }

type Catalog map[string]Challenge

// IDs returns challenge IDs in sorted order (stable for /api/state).
func (c Catalog) IDs() []string {
	ids := make([]string, 0, len(c))
	for id := range c {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Load reads every <dir>/<NN>-<slug>/falco-rule.yaml and returns a populated
// catalog. Missing dir returns an empty catalog (matches Python behavior).
func Load(dir string) (Catalog, error) {
	out := make(Catalog)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, fmt.Errorf("read catalog dir %q: %w", dir, err)
	}

	// Sort entries to make load order deterministic (matches Python `sorted(...)`).
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name(), "falco-rule.yaml")
		info, statErr := os.Stat(path)
		if statErr != nil || info.IsDir() {
			continue
		}
		// app#437: a challenge's id is its directory name, and the id has ONE grammar
		// (internal/catalog/challengeid). A directory outside it would start, show up
		// in /api/state, and then 404 on every submit; refuse to start instead.
		if !challengeid.Valid(e.Name()) {
			return nil, fmt.Errorf("challenge directory %q is not a valid challenge id (want %s)", e.Name(), challengeid.Pattern)
		}
		ch, err := parseFile(path, e.Name())
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		out[ch.ID] = ch
	}
	// ADR-0056 amendment 26: what an investigate challenge's evidence declares it shares names
	// another investigate challenge of this catalog.
	if err := checkEvidencePartners(out); err != nil {
		return nil, err
	}
	return out, nil
}

// typeListText is the closed list of types as the load errors name it:
// "trigger", "evade", "detect" or "investigate" (built from Types, so a new type
// shows up in the message without a second edit).
func typeListText() string {
	ts := Types()
	quoted := make([]string, len(ts))
	for i, t := range ts {
		quoted[i] = fmt.Sprintf("%q", t)
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " or " + quoted[len(quoted)-1]
}

func parseFile(path, dirName string) (Challenge, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Challenge{}, err
	}
	var ch Challenge
	if err := yaml.Unmarshal(data, &ch); err != nil {
		return Challenge{}, err
	}
	if ch.ID == "" {
		ch.ID = dirName
	} else if ch.ID != dirName {
		// ADR-0026 interpretation 1: the directory name is canonical. Journeys,
		// fixtures (/opt/ctf/missions/<challengeId>/) and the hint-leak check are
		// keyed by directory, so a differing explicit id would silently drop out.
		return Challenge{}, fmt.Errorf("challenge %q lives in directory %q: challengeId must equal the directory name (omit it to default to the directory name)", ch.ID, dirName)
	}
	ch.dir = dirName
	// ADR-0057 D2: the ATT&CK mapping is the challenge card's (card.yaml, card.go). A
	// top-level `attack:` left here would be a second copy that nothing reads, so it is
	// refused for every type (the decode of trigger / evade / detect is otherwise lenient).
	var top map[string]any
	if err := yaml.Unmarshal(data, &top); err != nil {
		return Challenge{}, err
	}
	if _, ok := top["attack"]; ok {
		return Challenge{}, fmt.Errorf("challenge %q: falco-rule.yaml has an attack: block; the ATT&CK mapping is in %s (ADR-0057 D2)", ch.ID, CardFile)
	}
	// ADR-0056 D1 (V25): an investigate challenge's top level is strict, so a key
	// that looks like an answer cannot sit ignored in a public file. Only this type:
	// the decode of trigger / evade / detect stays as lenient as before.
	if ch.Type == TypeInvestigate {
		var strict ruleFileKeys
		if err := decodeStrictBytes(data, &strict); err != nil {
			return Challenge{}, fmt.Errorf("%s challenge %q: falco-rule.yaml: %w", TypeInvestigate, ch.ID, err)
		}
	}
	if ch.Type == "" {
		return Challenge{}, fmt.Errorf("challenge %q: type must be %s", ch.ID, typeListText())
	}
	// An investigate: block on any other type would be read by nothing; refuse it
	// rather than leave a questions list that looks live (the existing types'
	// decode is otherwise unchanged).
	if ch.Type != TypeInvestigate && ch.Investigate != nil {
		return Challenge{}, fmt.Errorf("challenge %q: an investigate block belongs to type %q only, not %q", ch.ID, TypeInvestigate, ch.Type)
	}
	switch ch.Type {
	case TypeEvade:
		if ch.ExpectedFlag == "" {
			return Challenge{}, fmt.Errorf("evade challenge %q: expectedFlag must not be empty", ch.ID)
		}
		if !flagRE.MatchString(ch.ExpectedFlag) {
			return Challenge{}, fmt.Errorf("evade challenge %q: expectedFlag must match FALCO{...}", ch.ID)
		}
		// ADR-0008 Decision (3): a positive-proof gate needs a rule to prove.
		if ch.RequireExpectedRuleFire && len(ch.ExpectedRules) == 0 {
			return Challenge{}, fmt.Errorf("evade challenge %q: requireExpectedRuleFire is true but expectedRules is empty", ch.ID)
		}
	case TypeTrigger:
		if len(ch.ExpectedRules) == 0 {
			return Challenge{}, fmt.Errorf("trigger challenge %q: expectedRules must not be empty", ch.ID)
		}
	case TypeDetect:
		if err := validateDetect(&ch); err != nil {
			return Challenge{}, err
		}
	case TypeInvestigate:
		if err := validateInvestigate(&ch); err != nil {
			return Challenge{}, err
		}
	default:
		return Challenge{}, fmt.Errorf("challenge %q: unknown type %q, must be %s", ch.ID, ch.Type, typeListText())
	}
	return ch, nil
}

// validateDetect checks a detect challenge's Detect block and populates the
// resolved capture paths. Detect challenges are NOT flag-based (no expectedFlag)
// and NOT live-Falco-based (no expectedRules/forbiddenRules); those are left
// empty by design. It fails fast at boot on a bad catalog so a mis-authored
// capture path can never reach a runner.
func validateDetect(ch *Challenge) error {
	if ch.Detect == nil {
		return fmt.Errorf("detect challenge %q: detect block is required", ch.ID)
	}
	if ch.ExpectedFlag != "" {
		return fmt.Errorf("detect challenge %q: expectedFlag must be empty (detect is not flag-based)", ch.ID)
	}
	if len(ch.ExpectedRules) != 0 || len(ch.ForbiddenRules) != 0 {
		return fmt.Errorf("detect challenge %q: expectedRules/forbiddenRules must be empty (detect grades by capture replay, not live Falco)", ch.ID)
	}
	if ch.Detect.RuleName == "" {
		ch.Detect.RuleName = DefaultDetectRuleName
	}
	evasion, err := resolveCapture(ch.ID, "evasionCapture", ch.Detect.EvasionCapture)
	if err != nil {
		return err
	}
	benign, err := resolveCapture(ch.ID, "benignCapture", ch.Detect.BenignCapture)
	if err != nil {
		return err
	}
	ch.Detect.EvasionCapturePath = evasion
	ch.Detect.BenignCapturePath = benign
	return nil
}

// resolveCapture is the SINGLE source of capture-path validation for detect
// challenges. It rejects, at load time, any path that is empty, absolute, or
// escapes the challenge directory (`..` traversal or an absolute clean result),
// and returns a cleaned RELATIVE path (forward-slash, no leading `./`) that
// runners join against a trusted base dir.
//
// Why relative + cleaned once here: the resolved value is the ONLY path any
// runner (local-exec or k8s-Job) is allowed to use. Because it is already
// cleaned and proven in-bounds, a runner that does filepath.Join(base, path)
// cannot be tricked into reading outside base — there is no re-parse of the raw
// yaml and no reconstruction from user segments. Symlink escape is addressed by
// the runner joining under a base IT controls (the read-only in-image capture
// root / the challenge dir), never following a symlink out; the path itself
// carries no `..`, so a same-name symlink is the only residual and is an
// operator-provenance concern (captures are operator fixtures, §5), not a
// participant-controlled input.
func resolveCapture(cid, field, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("detect challenge %q: detect.%s must not be empty", cid, field)
	}
	if filepath.IsAbs(raw) || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("detect challenge %q: detect.%s must be a relative path, got %q", cid, field, raw)
	}
	clean := filepath.Clean(raw)
	// After Clean, any escape shows up as a leading ".." segment or an absolute
	// path. Reject both — the path must stay within the challenge dir.
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", fmt.Errorf("detect challenge %q: detect.%s escapes the challenge dir: %q", cid, field, raw)
	}
	if clean == "." {
		return "", fmt.Errorf("detect challenge %q: detect.%s resolves to the challenge dir itself", cid, field)
	}
	return filepath.ToSlash(clean), nil
}
