package publicface_test

// The four parity entry points internal/apispec/parity_coverage_test.go
// requires of every package that builds a mux (requiredParityTestFuncs; ADR-0059
// 追補 1 (3) holds publicface to them from S4b-1c). The public mode's mux holds
// the spec's x-ctf-audience public operations and nothing else (D8). Each test
// pins the count (not empty from S5, V3 (f)), guards against an empty spec, and
// also runs its property on a planted public route: a property never seen to
// fail on this package's input proves nothing.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/apispec/specparity"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface"
)

// wantPublicRoutes is ADR-0059 D12's count: 1 from S5 (/static/{asset}), 2 from
// S6b-3 (GET /, the public page).
const wantPublicRoutes = 2

// publicOps is the spec's public operations; the spec itself must not be empty.
func publicOps(t *testing.T) map[string]map[string]any {
	t.Helper()
	spec, err := specparity.LoadSpec(filepath.Join("..", "..", "..", "docs", "openapi-scoreboard.yaml"))
	if err != nil {
		t.Fatalf("load docs/openapi-scoreboard.yaml: %v", err)
	}
	all := spec.Operations()
	if len(all) == 0 {
		t.Fatal("the spec parsed to zero operations: loading is broken, not clean")
	}
	out := map[string]map[string]any{}
	for k, op := range all {
		if a, _ := specparity.StringExt(op, "x-ctf-audience"); a == string(apispec.AudiencePublic) {
			out[k] = op
		}
	}
	return out
}

func liveRoutes(t *testing.T) []apispec.Route {
	t.Helper()
	routes := publicface.New().Routes()
	// ADR-0059 V3 (f), from S5: the public mode's mux is not empty.
	if len(routes) == 0 {
		t.Fatal("the public mode serves no route: from ADR-0059 S5 it serves GET /static/{asset} (V3 (f))")
	}
	if len(routes) != wantPublicRoutes {
		t.Fatalf("the public mode serves %d routes, want %d (ADR-0059 D12): %v", len(routes), wantPublicRoutes, routes)
	}
	return routes
}

var planted = apispec.Route{Method: "GET", Pattern: "/planted", Audience: apispec.AudiencePublic, Authz: apispec.AuthzNone, RateLimit: "per-IP", Handler: http.NotFoundHandler()}

func TestAPISpec_V1_RouteSetMatchesSpec(t *testing.T) {
	ops, routes := publicOps(t), liveRoutes(t)
	if len(ops) != wantPublicRoutes {
		t.Errorf("the spec declares %d public operations, want %d", len(ops), wantPublicRoutes)
	}
	specOnly, implOnly := specparity.RouteSetDiff(ops, routes)
	if len(specOnly) > 0 || len(implOnly) > 0 {
		t.Errorf("documented but not implemented: %v; implemented but undocumented: %v", specOnly, implOnly)
	}
	if _, implOnly := specparity.RouteSetDiff(ops, append(routes, planted)); len(implOnly) != 1 {
		t.Errorf("a planted undocumented public route: implOnly = %v, want it", implOnly)
	}
}

func TestAPISpec_V3b_StringExtParity(t *testing.T) {
	ops, routes := publicOps(t), liveRoutes(t)
	keys := map[string]func(apispec.Route) string{
		"x-ctf-audience":   func(rt apispec.Route) string { return string(rt.Audience) },
		"x-ctf-authz":      func(rt apispec.Route) string { return string(rt.Authz) },
		"x-ctf-rate-limit": func(rt apispec.Route) string { return rt.RateLimit },
	}
	lying := map[string]map[string]any{planted.MuxPattern(): {"x-ctf-audience": "public", "x-ctf-authz": "admin", "x-ctf-rate-limit": "per-IP"}}
	for key, value := range keys {
		if missing, mismatched := specparity.StringExtParity(ops, routes, key, value); len(missing) > 0 || len(mismatched) > 0 {
			t.Errorf("%s: missing %v, mismatched %v", key, missing, mismatched)
		}
	}
	if _, mismatched := specparity.StringExtParity(lying, []apispec.Route{planted}, "x-ctf-authz", keys["x-ctf-authz"]); len(mismatched) != 1 {
		t.Errorf("a planted spec that says admin for a none route: mismatched = %v, want it", mismatched)
	}
}

func TestAPISpec_IdentitySourceProperty(t *testing.T) {
	routes := liveRoutes(t)
	// The public mode declares no claimed route, so checked is 0 here.
	if _, v := specparity.IdentitySourceViolations(routes); len(v) > 0 {
		t.Errorf("violations: %v", v)
	}
	if _, v := specparity.PublicAudienceViolations(routes); len(v) > 0 {
		t.Errorf("public rule: %v", v)
	}
	for _, rt := range routes {
		if rt.Audience != apispec.AudiencePublic {
			t.Errorf("%s has audience %q; the public mode serves public routes only (ADR-0059 D8)", rt.MuxPattern(), rt.Audience)
		}
	}
	naming := planted
	naming.Pattern = "/u/{user}"
	if _, v := specparity.IdentitySourceViolations([]apispec.Route{naming}); len(v) != 1 {
		t.Errorf("a planted none route with {user}: violations = %v, want one", v)
	}
}

func TestAPISpec_RouteLabelIsClosed(t *testing.T) {
	for _, v := range specparity.RouteLabelViolations(liveRoutes(t)) {
		t.Error(v)
	}
	subtree := planted
	subtree.Method, subtree.Pattern = "", "/static/"
	if v := specparity.RouteLabelViolations([]apispec.Route{subtree}); len(v) != 1 {
		t.Errorf("a planted method-less subtree route: violations = %v, want one", v)
	}
}

// Run reads LISTEN_ADDR and reports a listen failure as exit status 1.
func TestRun_ReportsAListenFailure(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "bad address")
	var log bytes.Buffer
	if code := publicface.Run(&log); code != 1 || !strings.Contains(log.String(), "public face stopped") {
		t.Fatalf("Run = %d, log %q; want 1 and the stop line", code, log.String())
	}
}

// ADR-0059 V6, the public mode's rows: a path outside its routes is a 404 with
// `Cache-Control: no-store` (D9's wrapper; the mux's own 404 sets no cache
// header), whatever its shape under /static/ and wherever else it points.
// From S6b-3 GET / matches all of them, so its root check (D5) is what answers.
func TestV6_PublicModeAnswers404NoStoreOutsideItsRoutes(t *testing.T) {
	srv := publicface.New()
	for _, path := range []string{"/nope", "/static", "/static/", "/static/a/b", "/static/x/", "/index.html", "/login", "/api/state", "/healthz", "/portal"} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s = %d, Cache-Control %q; want 404 and no-store", path, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}

// The route it serves (S5): a registered asset is a 200 that keeps its
// immutable cache header (the wrapper adds no-store to nothing it serves), a
// single segment that is not a registered name (a percent-encoded dot-dot too)
// is the asset route's JSON 404 + no-store, and a method the route does not
// declare is the mux's 405 + no-store.
func TestServeHTTP_TheAssetRoute(t *testing.T) {
	srv := publicface.New()
	tokens, err := assets.Static().URL("tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	get := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	const immutable = "public, max-age=31536000, immutable"
	w := get(http.MethodGet, tokens)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != immutable || !strings.Contains(w.Body.String(), ":root") {
		t.Errorf("GET %s = %d, Cache-Control %q; want the tokens with the immutable header", tokens, w.Code, w.Header().Get("Cache-Control"))
	}
	// A matching If-None-Match is the empty 304, still cacheable: the wrapper
	// leaves a 304 alone as it leaves a 200.
	cond := httptest.NewRequest(http.MethodGet, tokens, nil)
	cond.Header.Set("If-None-Match", w.Header().Get("ETag"))
	w304 := httptest.NewRecorder()
	srv.ServeHTTP(w304, cond)
	if w304.Code != http.StatusNotModified || w304.Body.Len() != 0 || w304.Header().Get("Cache-Control") != immutable || w.Header().Get("ETag") == "" {
		t.Errorf("conditional GET %s = %d, %d body bytes, Cache-Control %q; want an empty 304 with the immutable header", tokens, w304.Code, w304.Body.Len(), w304.Header().Get("Cache-Control"))
	}
	for _, path := range []string{"/static/tokens.css", "/static/..%2Fx", "/static/%2e%2e"} {
		if w := get(http.MethodGet, path); w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("GET %s = %d, Cache-Control %q, Content-Type %q; want the asset route's JSON 404 + no-store", path, w.Code, w.Header().Get("Cache-Control"), w.Header().Get("Content-Type"))
		}
	}
	if w := get(http.MethodPost, tokens); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("POST %s = %d, Cache-Control %q; want 405 + no-store", tokens, w.Code, w.Header().Get("Cache-Control"))
	}
}

// ADR-0059 V1 through the route (S6b-3; page_test.go pins the handler's headers):
// GET / with no header is the page, a forged identity and a cookie change no
// byte, and past the burst it is a 429 with no-store (the route is limited).
func TestServeHTTP_ThePageRoute(t *testing.T) {
	srv := publicface.New()
	get := func(email string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if email != "" {
			r.Header.Set("X-Auth-Request-Email", email)
			r.Header.Set("Cookie", "_oauth2_proxy=x")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	w := get("")
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(w.Body.String(), `<a href="/login">`) {
		t.Fatalf("GET / = %d, Cache-Control %q; want the page (no-cache, the /login link):\n%s", w.Code, w.Header().Get("Cache-Control"), w.Body)
	}
	if f := get("admin@ctf.local"); f.Code != http.StatusOK || !bytes.Equal(f.Body.Bytes(), w.Body.Bytes()) {
		t.Errorf("GET / with a forged identity and a cookie = %d, %d bytes; want the same page", f.Code, f.Body.Len())
	}
	for i := 0; i < 300; i++ {
		if w := get(""); w.Code == http.StatusTooManyRequests {
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("the 429 has Cache-Control %q, want no-store", w.Header().Get("Cache-Control"))
			}
			return
		}
	}
	t.Error("300 requests to GET / met no 429: the route is not behind D9's limiter")
}
