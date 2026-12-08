package hintleak_test

// ADR-0057 addendum 13 (5) V20 on replicas of the real tree: each case edits a COPY of the
// tracked files (copyRepo) and runs the real loaders (loadRepo: catalog.LoadHintInputs, then
// scope.BridgeHintLeaks), so the bridge each scope holds is the one the overlay leaves: a
// story's own entry, an entry an act inherits with narrative: inherit, or the journey's.

import (
	"os"
	"path/filepath"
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
		name string
		id   string
		edit func(t *testing.T, root string)
		// wantRed: the scopes whose bridge of id must be red, derived from the manifests.
		wantRed func(s scopeData) bool
	}{
		{"a story's own overlay bridge carries the hint: RED in that story only", "06-web-rce-shell",
			func(t *testing.T, root string) {
				editNarrativeBridge(t, root, "nimbus-desk-incident", "06-web-rce-shell", marker)
			},
			func(s scopeData) bool { return s.name == "story/nimbus-desk-incident" }},
		{"an inherited overlay bridge carries the hint: RED in the story and in the one that inherits it", "04-key-search",
			func(t *testing.T, root string) {
				if _, err := os.Stat(filepath.Join(root, "stories", "nimbusbreach-with-tutorial", catalog.NarrativeFile)); !os.IsNotExist(err) {
					t.Fatalf("content の前提が変わった: nimbusbreach-with-tutorial has a narrative of its own (err=%v); its bridges are no longer only inherited", err)
				}
				editNarrativeBridge(t, root, "nimbusbreach-full", "04-key-search", marker)
			},
			func(s scopeData) bool {
				return s.name == "story/nimbusbreach-full" || s.name == "story/nimbusbreach-with-tutorial"
			}},
		{"the journey's bridge carries the hint: RED where no overlay replaces it", "05-silent-search",
			func(t *testing.T, root string) {
				editJourney(t, root, "05-silent-search", func(j *catalog.Journey) { j.Bridge += " " + marker })
			},
			func(s scopeData) bool { return s.has("05-silent-search") && !s.narrated["05-silent-search"] }},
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
				if !s.has(tc.id) {
					if want {
						t.Fatalf("content の前提が変わった: scope %s is expected red but does not rank %s", s.name, tc.id)
					}
					continue
				}
				if want {
					nRed++
				} else {
					nGreen++
				}
				got := len(s.bridgeLeaks) > 0
				if got != want {
					t.Errorf("scope %s: bridge red=%v, want %v\n%s", s.name, got, want, describe(s.bridgeLeaks))
				}
				for _, v := range s.bridgeLeaks {
					if v.Target != tc.id+" bridge" {
						t.Errorf("scope %s: a violation in an unedited bridge: %s", s.name, v.Target)
					}
				}
			}
			// Some scope that ranks the challenge must be red and some green, or the case
			// tells the overlays apart from nothing.
			if nRed == 0 || nGreen == 0 {
				t.Fatalf("content の前提が変わった: %d red / %d green scopes rank %s; the case no longer tests which bridge a scope shows", nRed, nGreen, tc.id)
			}
		})
	}
}
