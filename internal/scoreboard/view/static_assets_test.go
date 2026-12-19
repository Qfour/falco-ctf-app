package view

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface/ingresspaths"
)

// ADR-0028 Verification V1-V6 for the static-asset registry. The route-set
// half of V1 (one route, spec parity) lives in the scoreboard package's
// apispec_parity_test.go; the I15 half (V5) lives in
// ingress_journey_parity_test.go.

// staticTestMux is the app host as its Ingresses split it (ADR-0059 D6, D11): a
// path of the public Ingress's table (ingresspaths.Paths, cleaned as the e2e
// proxy cleans it) goes to the public mode's mux, any other to the real view
// routes (admin allowed, participant "user1") in a fresh mux, the way
// scoreboard.NewHandler builds it. From S5 the table holds /static/, so the
// asset bytes these tests (and sri_test.go's V15) read are the public mode's.
func staticTestMux(t *testing.T) http.Handler {
	t.Helper()
	h := New(func(*http.Request) bool { return true }, func(*http.Request) string { return "user1" }, "", slog.New(slog.DiscardHandler))
	mux, _ := apispec.NewMux(h.Routes())
	public := publicface.New()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ingresspaths.RoutesToPublic(ingresspaths.Paths, r.URL.Path) {
			public.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func doGET(mux http.Handler, target string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// servedName is the last path segment of a registered asset's URL.
func servedName(t *testing.T, reg *assets.Registry, name string) string {
	t.Helper()
	u, err := reg.URL(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(u, assets.URLPrefix)
}

// registeredNames is every logical name the process-wide registry serves (the
// set itself is pinned by the assets package's TestStaticAssets_RegistryPin).
func registeredNames(t *testing.T) []string {
	t.Helper()
	names, err := staticAssets.Names()
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// TestStaticAssets_ServeAndCacheHeaders is V4's positive half: every
// registered served name answers 200 with the immutable header, an ETag and
// the right Content-Type; a matching If-None-Match gets an empty 304.
func TestStaticAssets_ServeAndCacheHeaders(t *testing.T) {
	mux := staticTestMux(t)
	wantCTs := map[string]string{".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml"}
	for _, name := range registeredNames(t) {
		url := assets.URLPrefix + servedName(t, staticAssets, name)
		w := doGET(mux, url, nil)
		if w.Code != http.StatusOK {
			t.Errorf("%s: GET %s = %d, want 200 (body %q)", name, url, w.Code, w.Body.String())
			continue
		}
		if got := w.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("%s: Cache-Control = %q", name, got)
		}
		wantCT := wantCTs[name[strings.LastIndex(name, "."):]]
		if got := w.Header().Get("Content-Type"); got != wantCT {
			t.Errorf("%s: Content-Type = %q, want %q", name, got, wantCT)
		}
		etag := w.Header().Get("ETag")
		if etag == "" {
			t.Errorf("%s: no ETag", name)
		}
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", name, got)
		}
		if w.Body.Len() == 0 {
			t.Errorf("%s: 200 with an empty body", name)
		}
		// The served name carries the first 16 hex of the body's sha256, so a
		// body other than the registry's bytes does not match it.
		if sum := sha256.Sum256(w.Body.Bytes()); !strings.Contains(url, "."+hex.EncodeToString(sum[:])[:16]+".") {
			t.Errorf("%s: served %d bytes whose sha256 is not the hash in %s", name, w.Body.Len(), url)
		}
		if name == "tokens.css" && !strings.Contains(w.Body.String(), ":root") {
			t.Errorf("tokens.css served without a :root block — the design tokens are missing: %.200q", w.Body.String())
		}

		w2 := doGET(mux, url, map[string]string{"If-None-Match": etag})
		if w2.Code != http.StatusNotModified || w2.Body.Len() != 0 {
			t.Errorf("%s: conditional GET = %d with %d body bytes, want an empty 304", name, w2.Code, w2.Body.Len())
		}
		if w2.Header().Get("ETag") != etag || w2.Header().Get("Cache-Control") == "" {
			t.Errorf("%s: the 304 must repeat ETag and Cache-Control, got %v", name, w2.Header())
		}
	}
}

// TestStaticAssets_NotFoundIsNoStoreJSON is V4's negative half: names the
// registry did not produce are 404 + no-store + {"error": ...} — the
// un-hashed names, files that are merely embedded, a wrong hash, a suffix.
// The shapes that miss the asset route altogether are the next test's.
func TestStaticAssets_NotFoundIsNoStoreJSON(t *testing.T) {
	mux := staticTestMux(t)
	tokens := servedName(t, staticAssets, "tokens.css")
	for _, path := range []string{
		"/static/tokens.css",                  // un-hashed
		"/static/cybercore.min.css",           // un-hashed
		"/static/does-not-exist",              // unknown
		"/static/LICENSE",                     // embedded next to the assets, not registered
		"/static/PROVENANCE.md",               // same
		"/static/tokens.0000000000000000.css", // right stem, wrong hash
		"/static/" + tokens + ".map",          // right name, extra suffix
		"/vendor/cybercore.min.css",           // the removed old route (D1: no alias)
		"/vendor/fonts.css",
	} {
		w := doGET(mux, path, nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404 (body %q)", path, w.Code, w.Body.String())
			continue
		}
		if strings.HasPrefix(path, "/static/") {
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("GET %s: Cache-Control = %q on the 404, want no-store", path, got)
			}
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] == nil {
				t.Errorf("GET %s: 404 body is not {\"error\": ...}: %q (%v)", path, w.Body.String(), err)
			}
		}
	}
}

// TestStaticAssets_ShapesOutsideTheAssetRoute pins WHERE each odd /static/
// shape is answered through the app host (staticTestMux's split). The mux is
// built with an admin identity, so a shape that reached the dashboard's handler
// unchecked would be its HTML 200 and turn this red.
//
//   - Several segments (/static, /static/a/b, ...) do not match
//     GET /static/{asset}. Until ADR-0059 S5 they FALL THROUGH to GET / (the
//     dashboard's handler), 404 only because of its `r.URL.Path != "/"` check
//     in view.go; from S5 the public Ingress's /static/ sends them to the
//     public mode, whose mux has no GET / (ADR-0059 V6; publicface's own test
//     pins its no-store). Either way the stdlib's plain 404.
//   - A percent-encoded dot-dot cleans to a path outside /static/, so it stays
//     on the view mux: the asset route's JSON 404 until S5, and from S5 (no
//     asset route there) the same fall-through to GET / and its check.
func TestStaticAssets_ShapesOutsideTheAssetRoute(t *testing.T) {
	mux := staticTestMux(t) // isAdmin always true
	tokens := servedName(t, staticAssets, "tokens.css")

	for _, path := range []string{"/static/..%2Fx", "/static/%2e%2e", "/static/%2e%2e%2f"} {
		t.Run("404, never the dashboard: "+path, func(t *testing.T) {
			w := doGET(mux, path, nil)
			if w.Code != http.StatusNotFound || strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("GET %s = %d, Content-Type %q, body %.200q; want a 404 that is not the dashboard",
					path, w.Code, w.Header().Get("Content-Type"), w.Body.String())
			}
		})
	}

	for _, path := range []string{"/static", "/static/", "/static/a/b", "/static/x/", "/static/" + tokens + "/x"} {
		t.Run("matches no route and is the plain 404: "+path, func(t *testing.T) {
			w := doGET(mux, path, nil)
			// http.NotFound: text/plain, the stdlib body. The dashboard would be
			// text/html, the asset route application/json.
			if w.Code != http.StatusNotFound || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") ||
				w.Body.String() != "404 page not found\n" {
				t.Fatalf("GET %s = %d, Content-Type %q, body %q; want the plain 404 (index()'s path check, or the public mode's mux)",
					path, w.Code, w.Header().Get("Content-Type"), w.Body.String())
			}
		})
	}

	// A doubled slash is cleaned by the mux itself: a 307 to the single-slash
	// path, which is then the asset route again. It never reaches a handler.
	t.Run("a doubled slash is redirected by the mux", func(t *testing.T) {
		w := doGET(mux, "/static//"+tokens, nil)
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/static/"+tokens {
			t.Fatalf("GET /static//%s = %d Location %q, want 307 to /static/%s", tokens, w.Code, w.Header().Get("Location"), tokens)
		}
	})
}

// TestHTMLShells_AreNoStore is D3: both shells (and the 403 of GET /) carry
// no-store — they embed a per-response nonce and, for /portal, the viewer's
// own identifier.
func TestHTMLShells_AreNoStore(t *testing.T) {
	mux := staticTestMux(t)
	for _, path := range []string{"/", "/admin", "/portal"} {
		w := doGET(mux, path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, w.Code)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want no-store", path, got)
		}
	}
	h := New(func(*http.Request) bool { return false }, nil, "", slog.New(slog.DiscardHandler))
	w := httptest.NewRecorder()
	h.index(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusForbidden || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET / as non-admin = %d, Cache-Control %q; want 403 + no-store", w.Code, w.Header().Get("Cache-Control"))
	}

	// The 500 that writeSecurityHeaders' own failure produces (a control
	// character in PORTAL_TTYD_SUFFIX) carries no-store too: the header is
	// set before the validation that can fail.
	bad := New(func(*http.Request) bool { return true }, func(*http.Request) string { return "user1" }, "bad\x00suffix", slog.New(slog.DiscardHandler))
	w = httptest.NewRecorder()
	bad.portal(w, httptest.NewRequest("GET", "/portal", nil))
	if w.Code != http.StatusInternalServerError || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET /portal with an invalid ttyd suffix = %d, Cache-Control %q, body %q; want 500 + no-store", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}
}

var (
	// The extraction cuts out each whole tag first and then looks at its
	// attributes one by one, so attribute order (href before rel, extra
	// attributes between them) does not change what is found.
	linkTagRe   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	scriptTagRe = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	relAttrRe   = regexp.MustCompile(`(?i)\brel="([^"]*)"`)
	hrefAttrRe  = regexp.MustCompile(`(?i)\bhref="([^"]*)"`)
	srcAttrRe   = regexp.MustCompile(`(?i)\bsrc="([^"]*)"`)
	cssURLRe    = regexp.MustCompile(`url\(([^)]*)\)`)
)

// sameOriginRefs returns the HTML refs V2 covers: stylesheet hrefs and
// script srcs that are same-origin paths (start with one "/").
func sameOriginRefs(body string) []string {
	var out []string
	add := func(ref string) {
		if strings.HasPrefix(ref, "/") && !strings.HasPrefix(ref, "//") {
			out = append(out, ref)
		}
	}
	for _, tag := range linkTagRe.FindAllString(body, -1) {
		rel, href := relAttrRe.FindStringSubmatch(tag), hrefAttrRe.FindStringSubmatch(tag)
		if rel != nil && href != nil && strings.EqualFold(strings.TrimSpace(rel[1]), "stylesheet") {
			add(href[1])
		}
	}
	for _, tag := range scriptTagRe.FindAllString(body, -1) {
		if src := srcAttrRe.FindStringSubmatch(tag); src != nil {
			add(src[1])
		}
	}
	return out
}

// checkAssetRefs is V2: every same-origin reference in a rendered document —
// and, transitively, every same-origin url() in the CSS it loads — answers
// 200 through the mux, is a /static/ hash name, and no external url() leaks
// in. It returns what it found (so a caller can assert non-emptiness) and
// the problems.
func checkAssetRefs(mux http.Handler, doc string) (found int, problems []string) {
	seen := map[string]bool{}
	var visit func(from, ref string)
	visit = func(from, ref string) {
		if seen[ref] {
			return
		}
		seen[ref] = true
		found++
		if strings.HasPrefix(ref, "/vendor/") {
			problems = append(problems, from+" references the removed "+ref)
		}
		if !strings.HasPrefix(ref, assets.URLPrefix) {
			problems = append(problems, from+" references "+ref+", outside /static/")
		}
		w := doGET(mux, ref, nil)
		if w.Code != http.StatusOK {
			problems = append(problems, from+" references "+ref+" which answers "+http.StatusText(w.Code))
			return
		}
		if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
			return
		}
		css := w.Body.String()
		if strings.Contains(css, "@import") {
			problems = append(problems, ref+" contains @import (a second fetch the audit does not cover)")
		}
		for _, m := range cssURLRe.FindAllStringSubmatch(css, -1) {
			target := strings.Trim(strings.TrimSpace(m[1]), `"'`)
			switch {
			case strings.HasPrefix(target, "data:"), strings.HasPrefix(target, "#"):
			case strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//"):
				visit(ref, target)
			default:
				problems = append(problems, ref+" has a url() target outside the same origin: "+target)
			}
		}
	}
	for _, ref := range sameOriginRefs(doc) {
		visit("document", ref)
	}
	return found, problems
}

// TestRenderedDocuments_AssetReferencesResolve is V2 against the real
// GET / and GET /portal output.
func TestRenderedDocuments_AssetReferencesResolve(t *testing.T) {
	mux := staticTestMux(t)
	// want = minimum number of distinct refs: / links fonts.css + tokens.css
	// (+ 5 woff2 via fonts.css); /portal adds cybercore.min.css.
	for _, tc := range []struct {
		path string
		want int
	}{{"/", 7}, {"/portal", 8}} {
		w := doGET(mux, tc.path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", tc.path, w.Code)
		}
		found, problems := checkAssetRefs(mux, w.Body.String())
		if found < tc.want {
			t.Errorf("GET %s: resolved %d distinct same-origin refs, want >= %d — the extraction is checking nothing", tc.path, found, tc.want)
		}
		for _, p := range problems {
			t.Errorf("GET %s: %s", tc.path, p)
		}
	}
}

// TestCheckAssetRefs_MutationsGoRed is V6's permanent deliberate violations:
// each way the references can break turns checkAssetRefs (or the render) red.
func TestCheckAssetRefs_MutationsGoRed(t *testing.T) {
	mux := staticTestMux(t)
	doc := doGET(mux, "/portal", nil).Body.String()
	tokensURL := "/static/" + servedName(t, staticAssets, "tokens.css")
	if !strings.Contains(doc, tokensURL) {
		t.Fatalf("rendered /portal does not link %s", tokensURL)
	}

	t.Run("a literal un-hashed /static/tokens.css in a template", func(t *testing.T) {
		_, problems := checkAssetRefs(mux, strings.Replace(doc, tokensURL, "/static/tokens.css", 1))
		if len(problems) == 0 {
			t.Fatal("a literal /static/tokens.css link passed V2")
		}
	})
	t.Run("a literal /vendor/ path", func(t *testing.T) {
		_, problems := checkAssetRefs(mux, strings.Replace(doc, tokensURL, "/vendor/cybercore.min.css", 1))
		if len(problems) == 0 {
			t.Fatal("a /vendor/ link passed V2")
		}
	})
	t.Run("a script that is not served", func(t *testing.T) {
		_, problems := checkAssetRefs(mux, doc+`<script src="/static/app.0000000000000000.js"></script>`)
		if len(problems) == 0 {
			t.Fatal("an unserved <script src> passed V2")
		}
	})
	t.Run("an external stylesheet is not silently counted as covered", func(t *testing.T) {
		// Absolute URLs are out of V2's scope by definition; the CSP
		// (style-src 'self') is what blocks them. Prove the extractor
		// ignores them rather than mis-reporting them as same-origin.
		if refs := sameOriginRefs(`<link rel="stylesheet" href="https://example.invalid/x.css">`); len(refs) != 0 {
			t.Fatalf("extracted %v from an absolute URL", refs)
		}
	})
	t.Run("a registry missing tokens.css fails the render", func(t *testing.T) {
		// Every name the real registry has but tokens.css, with stand-in bytes:
		// the render reads the names, not the bytes.
		var srcs []assets.Source
		for _, name := range registeredNames(t) {
			body := "a{}"
			if strings.HasSuffix(name, ".svg") {
				body = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"/>`
			}
			if name != "tokens.css" {
				srcs = append(srcs, assets.NewSource(name, []byte(body)))
			}
		}
		reg, err := assets.Build(srcs)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := portalTmpl.Execute(&buf, portalData{Nonce: "n", Assets: reg}); err == nil {
			t.Fatal("portal rendered although tokens.css is not in the registry")
		} else if !strings.Contains(err.Error(), `"tokens.css" is not registered`) {
			t.Fatalf("portal failed for a different reason: %v", err)
		}
		if err := indexTmpl.Execute(&buf, indexData{Nonce: "n", Assets: reg}); err == nil {
			t.Fatal("index rendered although tokens.css is not in the registry")
		} else if !strings.Contains(err.Error(), `"tokens.css" is not registered`) {
			t.Fatalf("index failed for a different reason: %v", err)
		}
	})
	t.Run("a nil registry fails the render", func(t *testing.T) {
		var buf bytes.Buffer
		if err := portalTmpl.Execute(&buf, portalData{Nonce: "n"}); err == nil {
			t.Fatal("portal rendered with no registry attached")
		} else if !strings.Contains(err.Error(), "no registry is attached") {
			t.Fatalf("portal failed for a different reason: %v", err)
		}
	})
	t.Run("attribute order does not hide a stylesheet", func(t *testing.T) {
		// href before rel, and an attribute between them: a pattern that
		// assumed rel-then-href would extract nothing and V2 would pass
		// on a document it never looked at.
		refs := sameOriginRefs(`<link href="/static/a.css" media="all" rel="stylesheet"><link rel="icon" href="/favicon.ico">`)
		if len(refs) != 1 || refs[0] != "/static/a.css" {
			t.Fatalf("extracted %v, want exactly [/static/a.css] (rel=icon is not a stylesheet)", refs)
		}
	})
}
