//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// E9 (ADR-0060 V12′ (c)(f), stage S3): GET /portal is a 302 to /home, in a real
// browser:
//
//   - (c) /portal#journey arrives at /home with the hash still #journey (the
//     Location carries no fragment, so the browser keeps the old one: H5), and
//     the Story pane is on screen with the Story tab lit (#journey is its alias);
//   - (f) /home with no hash, and /portal with none, light the tab GET
//     /api/story's landing names (story or matrix), never the home tab. That is
//     the tab the hash-less /portal lit before S1: its handler is /home's.
//
// Nothing in the case writes.
func TestE2E_E9_TheOldPortalAddressAndABareHomeOpenTheLandingTab(t *testing.T) {
	e := NewEnv(t, harness.SeedFresh)
	b := e.B
	landing := storyLanding(t, e)
	if landing != "story" && landing != "matrix" {
		t.Fatalf("GET /api/story's landing = %q, want story or matrix", landing)
	}
	lit := func(tab string) string {
		return `Array.from(document.querySelectorAll('#portal-tabs .tab[aria-selected="true"]')).map(function (a) { return a.dataset.tab; }).join(',') === ` + jsString(tab)
	}
	paneOn := func(tab string) string {
		return `document.getElementById(` + jsString("pane-"+tab) + `).classList.contains('active')`
	}

	// --- (c) an old bookmark with a hash ---
	b.Open("/portal#journey")
	b.Wait("/home#journey with the Story pane", `location.pathname === '/home' && location.search === '' && location.hash === '#journey' && `+
		paneOn("story")+` && `+lit("story"))

	// --- (f) no hash: the landing tab ---
	for _, path := range []string{"/home", "/portal"} {
		b.Open(path)
		b.Wait(path+" with no hash: the landing tab "+landing, `location.pathname === '/home' && location.search === '' && location.hash === '' && `+
			paneOn(landing)+` && `+lit(landing))
	}

	// The proxy saw both /portal requests, each answered 302.
	portal := harness.Matcher{Method: http.MethodGet, Path: "/portal"}
	b.WaitProxy("the two GET /portal", func(log []harness.Entry) bool { return harness.CountDoneAfter(log, 0, portal) == 2 })
	for _, en := range e.Proxy.Entries() {
		if portal.Match(en) && en.Status != http.StatusFound {
			t.Errorf("proxy log: %s answered %d, want 302", en.Op(), en.Status)
		}
	}
	b.AssertClean(0, nil)
}

// storyLanding reads GET /api/story's landing from the child directly (not
// through the proxy, so it is not in the request log), as the ingress delivers
// it: with the user's identity header.
func storyLanding(t *testing.T, e *Env) string {
	t.Helper()
	email, err := harness.EmailFor(e.User)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(e.Ctx, http.MethodGet, e.Child.URL()+"/api/story", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(harness.IdentityHeader, email)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var s struct {
		Landing string `json:"landing"`
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/story = %d, want 200", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		t.Fatalf("GET /api/story: %v", err)
	}
	return s.Landing
}
