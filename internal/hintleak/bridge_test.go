package hintleak_test

// ADR-0057 addendum 15 (2) and (8) V20 on replicas of the real tree: each case edits a COPY of
// the tracked files (copyRepo) and runs the real loaders (loadRepo: catalog.LoadHintInputs,
// then scope.JourneyRowHintLeaks), so the bridge each scope holds is the one the overlay leaves: a
// story's own entry or an entry an act inherits with narrative: inherit (a journey.yaml has no
// bridge: the reader refuses one, ADR-0057 V22, TestBridges_A57V22_AJourneyBridgeStopsEveryScope). A
// case adds a hint to one challenge (id) and puts its words in the bridge of a challenge
// (bridgeOf): the same one, the one right before it in a story's order, or one that is not.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
)

// editNarrativeBridge appends text to the bridge of id's entry in <root>/stories/<story>/narrative.yaml.
func editNarrativeBridge(t *testing.T, root, story, id, text string) {
	t.Helper()
	p := filepath.Join(root, "stories", story, catalog.NarrativeFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	value := func(m *yaml.Node, key string) *yaml.Node {
		if m == nil || m.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				return m.Content[i+1]
			}
		}
		return nil
	}
	bridge := value(value(value(doc.Content[0], "overrides"), id), "bridge")
	if bridge == nil || bridge.Value == "" {
		t.Fatalf("content の前提が変わった: %s has no non-empty bridge for %s", p, id)
	}
	bridge.Value += " " + text
	out, err := yaml.Marshal(&doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, out)
}

func TestBridges_V20(t *testing.T) {
	const marker = "追加ヒント: bridge-marker-4e19-sentence-mu-nu"
	for _, tc := range []struct {
		name     string
		id       string // the challenge the hint is added to
		bridgeOf string // the challenge whose bridge carries the hint's words
		edit     func(t *testing.T, root string)
		// wantRed: the scopes that must be red, a fixed value per case (derived from the
		// manifests and the overlays of the tree when the case was written; a case whose
		// premise moves fails below with "content の前提が変わった").
		wantRed func(s scopeData) bool
	}{
		{"a story's own overlay bridge carries the hint: RED in that story only", "06-web-rce-shell", "06-web-rce-shell",
			func(t *testing.T, root string) {
				editNarrativeBridge(t, root, "nimbus-desk-incident", "06-web-rce-shell", marker)
			},
			func(s scopeData) bool { return s.name == "story/nimbus-desk-incident" }},
		{"an inherited overlay bridge carries the hint: RED in the story and in the one that inherits it", "04-key-search", "04-key-search",
			func(t *testing.T, root string) {
				if _, err := os.Stat(filepath.Join(root, "stories", "nimbusbreach-with-tutorial", catalog.NarrativeFile)); !os.IsNotExist(err) {
					t.Fatalf("content の前提が変わった: nimbusbreach-with-tutorial has a narrative of its own (err=%v); its bridges are no longer only inherited", err)
				}
				editNarrativeBridge(t, root, "nimbusbreach-full", "04-key-search", marker)
			},
			func(s scopeData) bool {
				return s.name == "story/nimbusbreach-full" || s.name == "story/nimbusbreach-with-tutorial"
			}},
		// The case "the journey's bridge carries the hint: RED where no overlay replaces it" is
		// TestBridges_A57V22_AJourneyBridgeStopsEveryScope since ADR-0057 addendum 19 (3).
		// Addendum 15 (8): the bridge right before the hint's challenge (06 → 02 in
		// nimbus-desk-incident). The other scopes rank 02 but show another bridge of 06.
		{"the bridge right before the hint's challenge carries the hint: RED in that story only", "02-credential-files", "06-web-rce-shell",
			func(t *testing.T, root string) {
				editNarrativeBridge(t, root, "nimbus-desk-incident", "06-web-rce-shell", marker)
			},
			func(s scopeData) bool { return s.name == "story/nimbus-desk-incident" }},
		// Addendum 15 (8): a bridge that is not right before the hint's challenge (10's in
		// nimbusbreach-full, inherited by nimbusbreach-with-tutorial; the hint is 01's). full
		// and tutorial-intro rank 01 but do not show that overlay.
		{"a bridge that is not right before the hint's challenge carries the hint: RED in the story and in the one that inherits it", "01-initial-recon", "10-final-exfil",
			func(t *testing.T, root string) {
				editNarrativeBridge(t, root, "nimbusbreach-full", "10-final-exfil", marker)
			},
			func(s scopeData) bool {
				return s.name == "story/nimbusbreach-full" || s.name == "story/nimbusbreach-with-tutorial"
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := copyRepo(t)
			editJourney(t, root, tc.id, func(j *catalog.Journey) { addHint(j, marker) })
			tc.edit(t, root)
			r := loadRepo(t, root)
			nRed, nGreen := 0, 0
			for _, s := range r.scopes {
				// The bridge is not a target of the fixture rule and the marker is in no fixture.
				if vs := check(t, r, s.name); len(vs) > 0 {
					t.Errorf("scope %s: the fixture rule is red:\n%s", s.name, describe(vs))
				}
				want := tc.wantRed(s)
				if want && (!s.has(tc.id) || !s.has(tc.bridgeOf)) {
					t.Fatalf("content の前提が変わった: scope %s is expected red but does not rank both %s and %s", s.name, tc.id, tc.bridgeOf)
				}
				// A scope without the hint's challenge holds no such hint: green, but it
				// does not count as a green scope of the case.
				if s.has(tc.id) {
					if want {
						nRed++
					} else {
						nGreen++
					}
				}
				got := len(s.rowLeaks) > 0
				if got != want {
					t.Errorf("scope %s: bridge red=%v, want %v\n%s", s.name, got, want, describe(s.rowLeaks))
				}
				for _, v := range s.rowLeaks {
					if v.Target != tc.bridgeOf+" bridge" {
						t.Errorf("scope %s: a violation in an unedited bridge: %s", s.name, v.Target)
					}
				}
			}
			// Some scope that ranks the hint's challenge must be red and some green, or the
			// case tells the overlays apart from nothing.
			if nRed == 0 || nGreen == 0 {
				t.Fatalf("content の前提が変わった: %d red / %d green scopes rank %s; the case no longer tests which bridge a scope shows", nRed, nGreen, tc.id)
			}
		})
	}
}

// TestBridges_A57V22_AJourneyBridgeStopsEveryScope is ADR-0057 V22 on the hint-leak input path.
// Until addendum 19 (3) it was the case of TestBridges_V20 "the journey's bridge carries the
// hint: RED where no overlay replaces it". The reader now refuses a journey.yaml that has a
// bridge, so such a bridge reaches no scope: the same edit (a hint of 05 and its words in 05's
// journey bridge) stops the read of every scope (full and each story, those whose overlay
// names 05 included) at the journeys stage of catalog.LoadHintInputs, naming the file and the
// reason. Without the bridge line, the same copy reads (the refusal is the bridge's).
func TestBridges_A57V22_AJourneyBridgeStopsEveryScope(t *testing.T) {
	const id = "05-silent-search"
	const marker = "追加ヒント: bridge-marker-4e19-sentence-mu-nu"
	root := copyRepo(t)
	chalDir := filepath.Join(root, "challenges")
	editJourney(t, root, id, func(j *catalog.Journey) { addHint(j, marker) })
	manifests, err := filepath.Glob(filepath.Join(root, "stories", "*", "story.gen.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	stories := append([]string{""}, manifests...)
	if len(stories) < 2 {
		t.Fatalf("content の前提が変わった: %d scopes; want full and at least one story", len(stories))
	}
	read := func(storyFile string) error {
		t.Helper()
		scored, err := catalog.LoadScored(chalDir, storyFile, "")
		if err != nil {
			t.Fatalf("scope %q: catalog.LoadScored: %v", storyFile, err)
		}
		_, err = catalog.LoadHintInputs(chalDir, storyFile, scored.SeatView().Catalog)
		return err
	}
	for _, s := range stories {
		if err := read(s); err != nil {
			t.Fatalf("scope %q without the bridge line: %v", s, err)
		}
	}
	p := filepath.Join(chalDir, id, "journey.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, append(b, fmt.Sprintf("bridge: %q\n", marker)...))
	for _, s := range stories {
		err := read(s)
		var he *catalog.HintInputsError
		if !errors.As(err, &he) || he.Stage != catalog.HintStageJourneys {
			t.Errorf("scope %q: err = %v; want the journeys stage of catalog.LoadHintInputs to refuse the bridge", s, err)
			continue
		}
		if !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "bridge is not in the schema of journey.yaml") {
			t.Errorf("scope %q: the error must name %s and the reason: %v", s, p, err)
		}
	}
}
