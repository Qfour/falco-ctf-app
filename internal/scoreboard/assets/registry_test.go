package assets_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
)

// The registry's own properties (ADR-0028 V3 and V6): the logical-name pin,
// the build's refusals and the hash. What a request through the real mux gets
// is the view's tests (internal/scoreboard/view/static_assets_test.go).

// servedName is the last path segment of a registered asset's URL.
func servedName(t *testing.T, reg *assets.Registry, name string) string {
	t.Helper()
	u, err := reg.URL(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(u, assets.URLPrefix)
}

func doGET(h http.Handler, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
	return w
}

// wantLogicalNames is the registry pin (ADR-0028 D5). Adding, renaming or
// removing an asset changes this list, and a PR that changes it needs
// security-engineer review (the registry is what 'script-src self' and the
// public cache trust). Extensions are pinned by TestStaticAssets_TypesAndDirsPin.
var wantLogicalNames = []string{
	// ADR-0034 D9 (limited supersede of ADR-0028 D5): the 8 avatar glyphs.
	"avatars/bug.svg",
	"avatars/falcon.svg",
	"avatars/flame.svg",
	"avatars/key.svg",
	"avatars/lock.svg",
	"avatars/radar.svg",
	"avatars/shield.svg",
	"avatars/terminal.svg",
	"chakrapetch-500.woff2",
	"chakrapetch-600.woff2",
	"chakrapetch-700.woff2",
	"cybercore.min.css",
	"fonts.css",
	"inter-var.woff2",
	"jetbrainsmono-var.woff2",
	"publicface.css", // ADR-0059 追補 5 (2): the public page's own stylesheet
	"tokens.css",
}

// TestStaticAssets_RegistryPin is V6's pin: the logical-name set is fixed,
// and every served name has the <stem>.<hash><ext> shape and is distinct.
func TestStaticAssets_RegistryPin(t *testing.T) {
	got, err := assets.Static().Names()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, wantLogicalNames) {
		t.Fatalf("static asset registry names changed (D5 pin — needs security-engineer review):\n got  %v\n want %v", got, wantLogicalNames)
	}

	servedRe := regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)*\.[0-9a-f]{16}\.(css|woff2|svg)$`)
	served := map[string]bool{}
	for _, name := range got {
		s := servedName(t, assets.Static(), name)
		if !servedRe.MatchString(s) {
			t.Errorf("%s: served name %q does not match <stem>.<16 hex>.<ext>", name, s)
		}
		served[s] = true
	}
	if len(served) != len(got) {
		t.Errorf("%d distinct served names for %d logical names", len(served), len(got))
	}
}

// TestBuildAssetRegistry_Rejects is V6's deliberate-violation half: each
// input below is ONE defect, and the build must refuse it for THAT reason
// (wantErr is a fragment of the error text that names the asset and the
// defect). Asserting only "some error" would stay green if a case failed for
// an unrelated reason, e.g. an extension check masking a name check.
func TestBuildAssetRegistry_Rejects(t *testing.T) {
	css := []byte("a{}")
	cases := []struct {
		name    string
		in      []assets.Source
		wantErr string
	}{
		{"a script cannot be registered (D5)", []assets.Source{assets.NewSource("app.js", []byte("alert(1)"))}, `"app.js": extension ".js" is not allowed`},
		{"a name with no extension (LICENSE next to the vendored files)", []assets.Source{assets.NewSource("LICENSE", []byte("x"))}, `"LICENSE": extension "" is not allowed`},
		{"a markdown file (PROVENANCE.md next to the vendored files)", []assets.Source{assets.NewSource("readme.md", []byte("x"))}, `"readme.md": extension ".md" is not allowed`},
		{"a subdirectory in the name", []assets.Source{assets.NewSource("fonts/a.woff2", []byte("x"))}, `"fonts/a.woff2": not a single lower-case path segment`},
		{"a nested subdirectory under avatars/", []assets.Source{assets.NewSource("avatars/x/a.svg", []byte(okSVG))}, `"avatars/x/a.svg": not a single lower-case path segment`},
		{"a stylesheet under avatars/ (the directory takes only .svg)", []assets.Source{assets.NewSource("avatars/a.css", css)}, `"avatars/a.css": not a single lower-case path segment`},
		{"an svg at the top level (ADR-0034 D9: only under avatars/)", []assets.Source{assets.NewSource("a.svg", []byte(okSVG))}, `"a.svg": .svg is allowed only inside a directory`},
		{"an svg in another directory", []assets.Source{assets.NewSource("icons/a.svg", []byte(okSVG))}, `"icons/a.svg": not a single lower-case path segment`},
		{"an upper-case avatar name", []assets.Source{assets.NewSource("avatars/Falcon.svg", []byte(okSVG))}, `"avatars/Falcon.svg": not a single lower-case path segment`},
		{"an upper-case name", []assets.Source{assets.NewSource("Tokens.css", css)}, `"Tokens.css": not a single lower-case path segment`},
		{"a duplicate name", []assets.Source{assets.NewSource("a.css", css), assets.NewSource("a.css", css)}, `"a.css" registered twice`},
		{"an empty file", []assets.Source{assets.NewSource("a.css", nil)}, `"a.css" is empty`},
		{"a reference to an unregistered asset", []assets.Source{assets.NewSource("a.css", []byte("x{src:url(asset:missing.woff2)}"))}, `"a.css" references "missing.woff2", which is not registered`},
		{"a reference to an asset listed AFTER it", []assets.Source{assets.NewSource("a.css", []byte("x{src:url(asset:b.woff2)}")), assets.NewSource("b.woff2", []byte("w"))}, `"a.css" references "b.woff2", which is not registered before it`},
		{"a double-quoted reference", []assets.Source{assets.NewSource("b.woff2", []byte("w")), assets.NewSource("a.css", []byte(`x{src:url("asset:b.woff2")}`))}, `"a.css": an "asset:" reference is left unresolved`},
		{"a reference with spaces inside url()", []assets.Source{assets.NewSource("b.woff2", []byte("w")), assets.NewSource("a.css", []byte("x{src:url( asset:b.woff2 )}"))}, `"a.css": an "asset:" reference is left unresolved`},
		{"an empty registry", nil, "registry is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := assets.Build(tc.in)
			if err == nil {
				names, _ := reg.Names()
				t.Fatalf("Build accepted %q, want an error (got %d assets)", tc.name, len(names))
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Build(%q) failed for a different reason:\n got  %v\n want it to contain %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// The check is about the resolved CSS, not about the word: prose that
	// merely DESCRIBES the form inside a comment (fonts.css does) is fine.
	t.Run("asset: inside a CSS comment is not a reference", func(t *testing.T) {
		if _, err := assets.Build([]assets.Source{assets.NewSource("a.css", []byte("/* the asset:<file> form is resolved at start-up */ a{}"))}); err != nil {
			t.Fatalf("a comment mentioning asset: was rejected: %v", err)
		}
	})
}

// TestStaticAssets_HashProperties is V3: one changed byte changes the asset's
// served name, and the name of every CSS that references it; an unrelated
// asset keeps its name.
func TestStaticAssets_HashProperties(t *testing.T) {
	build := func(font string) *assets.Registry {
		t.Helper()
		reg, err := assets.Build([]assets.Source{
			assets.NewSource("f.woff2", []byte(font)),
			assets.NewSource("fonts.css", []byte("@font-face{src:url(asset:f.woff2)}")),
			assets.NewSource("tokens.css", []byte(":root{--a:1}")),
		})
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}
	a, b := build("font-bytes-1"), build("font-bytes-2")
	if servedName(t, a, "f.woff2") == servedName(t, b, "f.woff2") {
		t.Error("changing the font's bytes did not change its served name")
	}
	if servedName(t, a, "fonts.css") == servedName(t, b, "fonts.css") {
		t.Error("changing the font did not change fonts.css's served name — the CSS references the font, its name must follow (D2)")
	}
	if servedName(t, a, "tokens.css") != servedName(t, b, "tokens.css") {
		t.Error("an unrelated asset's served name changed")
	}
	m := http.NewServeMux() // a's own route, as view's table wires the shared one
	m.Handle("GET "+assets.RoutePattern, a.Handler())
	fontsBody := doGET(m, "/static/"+servedName(t, a, "fonts.css")).Body.Bytes()
	if want := "url(/static/" + servedName(t, a, "f.woff2") + ")"; !bytes.Contains(fontsBody, []byte(want)) {
		t.Errorf("fonts.css body does not contain the resolved reference %q: %s", want, fontsBody)
	}
	if bytes.Contains(fontsBody, []byte("asset:")) {
		t.Error("fonts.css still carries an unresolved asset: placeholder")
	}
}

// TestBuild_CopiesTheSourceBytes: a caller that changes its slice after Build
// does not change what is served under the name hashed from the old bytes.
func TestBuild_CopiesTheSourceBytes(t *testing.T) {
	data := []byte("w1")
	reg, err := assets.Build([]assets.Source{assets.NewSource("f.woff2", data)})
	if err != nil {
		t.Fatal(err)
	}
	data[1] = '2'
	m := http.NewServeMux()
	m.Handle("GET "+assets.RoutePattern, reg.Handler())
	if body := doGET(m, assets.URLPrefix+servedName(t, reg, "f.woff2")).Body.String(); body != "w1" {
		t.Fatalf("served %q after the caller changed its bytes, want the bytes Build was given (w1)", body)
	}
}

// TestRegistry_NilIsAnError: every lookup on a nil registry is an error, not a
// panic and not an empty answer that reads as "no assets".
func TestRegistry_NilIsAnError(t *testing.T) {
	var reg *assets.Registry
	if _, err := reg.Names(); err == nil {
		t.Error("Names on a nil registry returned no error")
	}
	if _, err := reg.URL("tokens.css"); err == nil {
		t.Error("URL on a nil registry returned no error")
	}
	if _, err := reg.AvatarURLs(); err == nil {
		t.Error("AvatarURLs on a nil registry returned no error")
	}
}
