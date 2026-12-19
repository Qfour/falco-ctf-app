package assets

import (
	"crypto/sha512"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ADR-0059 V15 (S5a), the registry half: a stylesheet's integrity value is the
// sha384 of the bytes Handler serves for its URL. The rendered-HTML half is
// internal/scoreboard/view/sri_test.go.

func sri384(b []byte) string {
	sum := sha512.Sum384(b)
	return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
}

// servedBody fetches a logical name through Handler, as a browser fetches the
// href: the bytes compared are the response, not a field of the registry.
func servedBody(t *testing.T, reg *Registry, name string) []byte {
	t.Helper()
	u, err := reg.URL(name)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", u, nil)
	r.SetPathValue("asset", strings.TrimPrefix(u, URLPrefix))
	w := httptest.NewRecorder()
	reg.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.Len() == 0 {
		t.Fatalf("GET %s = %d with %d bytes", u, w.Code, w.Body.Len())
	}
	return w.Body.Bytes()
}

func TestIntegrity_IsSha384OfTheServedBody(t *testing.T) {
	reg := Static()
	names, err := reg.Names()
	if err != nil {
		t.Fatal(err)
	}
	css := 0
	for _, name := range names {
		got, err := reg.Integrity(name)
		if !strings.HasSuffix(name, ".css") {
			if err == nil || !strings.Contains(err.Error(), "only .css") {
				t.Errorf("Integrity(%q) = %q, %v; want the only-.css error", name, got, err)
			}
			continue
		}
		css++
		if err != nil {
			t.Errorf("Integrity(%q): %v", name, err)
			continue
		}
		if want := sri384(servedBody(t, reg, name)); got != want {
			t.Errorf("Integrity(%q) = %q, want %q (sha384 of the served body)", name, got, want)
		}
	}
	if css < 3 {
		t.Fatalf("checked %d stylesheets, want >= 3 (fonts, cybercore, tokens): the check saw nothing", css)
	}
}

// The value is over the resolved body. fonts.css is the real case: its source
// says url(asset:…), the served bytes say url(/static/…), and a hash of the
// source would make the browser block it.
func TestIntegrity_IsOverTheResolvedBodyNotTheSource(t *testing.T) {
	if got := sri384(fontsCSSBytes); got == mustIntegrity(t, Static(), "fonts.css") {
		t.Fatalf("fonts.css's integrity is the hash of its embedded source %q: the served body differs", got)
	}
	src := []byte("@font-face{src:url(asset:x.woff2)}")
	reg, err := Build([]Source{NewSource("x.woff2", []byte("w")), NewSource("a.css", src)})
	if err != nil {
		t.Fatal(err)
	}
	served := servedBody(t, reg, "a.css")
	if string(served) == string(src) {
		t.Fatalf("the reference was not resolved: %q", served)
	}
	if got := mustIntegrity(t, reg, "a.css"); got != sri384(served) || got == sri384(src) {
		t.Fatalf("Integrity = %q; want %q (served) and not %q (source)", got, sri384(served), sri384(src))
	}
}

func TestIntegrity_Errors(t *testing.T) {
	if _, err := Static().Integrity("nope.css"); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Errorf("unknown name: err = %v", err)
	}
	var nilReg *Registry
	if _, err := nilReg.Integrity("tokens.css"); err == nil || !strings.Contains(err.Error(), "no registry is attached") {
		t.Errorf("nil registry: err = %v", err)
	}
}

func mustIntegrity(t *testing.T, reg *Registry, name string) string {
	t.Helper()
	v, err := reg.Integrity(name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
