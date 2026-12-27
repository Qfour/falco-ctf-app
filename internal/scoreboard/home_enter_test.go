package scoreboard_test

// ADR-0061 V2 (b) (GET /enter is gone, stage T2; it replaced ADR-0060 V4′) and
// ADR-0060 V5′ (GET /home and GET /portal, stage S3). Each check runs against
// the real handler and against planted ones it must flag. GET /home is
// compared with fixed values: the header set GET /portal answered before S1,
// which is now a 302 to /home.

import (
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/identityobs"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/view"
)

// enterGoneTargets are /enter (with the queries ADR-0060 V4′ sent it) and its
// near-misses: ADR-0061 D3 removed the route, so each is the mux's own 404.
var enterGoneTargets = []string{"/enter", "/enter?rd=https://evil.example", "/enter?next=//evil.example", "/enter/", "/enterx"}

// enterGoneViolations is ADR-0061 V2 (b) on the wire: every identity gets a 404
// with no Location at each of enterGoneTargets.
func enterGoneViolations(h http.Handler) []string {
	var v []string
	for _, email := range []string{participantEmail, fixtureAdminEmail, ""} {
		for _, target := range enterGoneTargets {
			if w := get(h, target, email, nil); w.Code != http.StatusNotFound || w.Header().Get("Location") != "" {
				v = append(v, fmt.Sprintf("GET %s as %q: %d Location %q, want 404 and no Location (ADR-0061 D3)", target, email, w.Code, w.Header().Get("Location")))
			}
		}
	}
	return v
}

// enterTableViolations is ADR-0061 V2 (b) on the tables: no route of the main
// mux and no spec operation is at /enter or under it. (I14's two-way parity
// keeps the two equal; this names /enter so that both coming back together is
// red as well.)
func enterTableViolations(routes []apispec.Route, ops map[string]map[string]any) []string {
	var v []string
	gone := func(path string) bool { return path == "/enter" || strings.HasPrefix(path, "/enter/") }
	for _, rt := range routes {
		if gone(rt.Pattern) {
			v = append(v, "route "+rt.MuxPattern()+" is on the main mux (ADR-0061 D3)")
		}
	}
	for k := range ops {
		if _, path, _ := strings.Cut(k, " "); gone(path) {
			v = append(v, "operation "+k+" is in the spec (ADR-0061 D3)")
		}
	}
	return v
}

func TestADR0061_V2_EnterIsGone(t *testing.T) {
	for _, v := range enterGoneViolations(newFixture(t, nil).srv) {
		t.Error(v)
	}
	// With no isAdmin wired too.
	mux, _ := apispec.NewMux(view.New(nil, nil, "", slog.New(slog.DiscardHandler)).Routes())
	for _, v := range enterGoneViolations(mux) {
		t.Errorf("unwired gate: %s", v)
	}
	ops := loadScoreboardSpec(t).Operations()
	if len(ops) == 0 {
		t.Fatal("the spec has no operations: extraction is broken")
	}
	for _, v := range enterTableViolations(newSpecFixture(t).srv.Routes(), ops) {
		t.Error(v)
	}
}

func TestADR0061_V2_PlantedEntersAreCaught(t *testing.T) {
	srv := newFixture(t, nil).srv
	if v := enterGoneViolations(srv); len(v) != 0 {
		t.Fatalf("the unplanted control is not clean: %v", v)
	}
	// at serves fn at path and the real handler everywhere else.
	at := func(path string, fn http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				fn(w, r)
				return
			}
			srv.ServeHTTP(w, r)
		})
	}
	// dispatch is the ADR-0060 D4 handler GET /enter was.
	dispatch := func(w http.ResponseWriter, r *http.Request) {
		to := "/home"
		if r.Header.Get("X-Auth-Request-Email") == fixtureAdminEmail {
			to = "/admin"
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	}
	for name, h := range map[string]http.Handler{
		"the ADR-0060 dispatch back at /enter": at("/enter", dispatch),
		"the dispatch at /enter/":              at("/enter/", dispatch),
		"a 404 that still names /home": at("/enter", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/home")
			w.WriteHeader(http.StatusNotFound)
		}),
		"/enter serves the shell": at("/enter", func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/home"
			srv.ServeHTTP(w, r2)
		}),
	} {
		if len(enterGoneViolations(h)) == 0 {
			t.Errorf("planted /enter %q went undetected", name)
		}
	}

	routes, ops := newSpecFixture(t).srv.Routes(), loadScoreboardSpec(t).Operations()
	if v := enterTableViolations(routes, ops); len(v) != 0 {
		t.Fatalf("the unplanted tables are not clean: %v", v)
	}
	withOp := func(key string) map[string]map[string]any {
		m := maps.Clone(ops)
		m[key] = map[string]any{"x-ctf-audience": "participant"}
		return m
	}
	enter := apispec.Route{Method: "GET", Pattern: "/enter", Audience: apispec.AudienceParticipant, Authz: apispec.AuthzNone, RateLimit: "none", Handler: http.NotFoundHandler()}
	for name, c := range map[string]struct {
		routes []apispec.Route
		ops    map[string]map[string]any
	}{
		"GET /enter back on the main mux": {append(append([]apispec.Route(nil), routes...), enter), ops},
		"GET /enter back in the spec":     {routes, withOp("GET /enter")},
		"GET /enter/{x} in the spec":      {routes, withOp("GET /enter/{x}")},
	} {
		if len(enterTableViolations(c.routes, c.ops)) == 0 {
			t.Errorf("planted %q went undetected", name)
		}
	}
}

var cspNonce = regexp.MustCompile(`'nonce-[^']*'`)

// headerSet is a response's header set, one "Name: value" line per value,
// sorted, with the per-response CSP nonce replaced by a fixed one.
func headerSet(h http.Header) string {
	var lines []string
	for k, vals := range h {
		for _, val := range vals {
			lines = append(lines, k+": "+cspNonce.ReplaceAllString(val, "'nonce-N'"))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// wantHomeHeaders is the header set (headerSet's form) GET /portal answered
// before S1, so the one GET /home must answer: written out, not read off
// another route, so that no route can drift with it. frameSrc is the CSP's
// frame-src directive (PORTAL_TTYD_SUFFIX decides it).
func wantHomeHeaders(frameSrc string) string {
	return strings.Join([]string{
		"Cache-Control: no-store",
		"Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-N'; style-src 'self' 'unsafe-inline'; " +
			"font-src 'self'; img-src 'self' data:; connect-src 'self'; " + frameSrc + "; object-src 'none'; " +
			"base-uri 'self'; form-action 'self'; frame-ancestors 'none'; report-uri /csp-report; report-to csp-endpoint",
		"Content-Type: text/html; charset=utf-8",
		"Referrer-Policy: strict-origin-when-cross-origin",
		`Reporting-Endpoints: csp-endpoint="/csp-report"`,
		"X-Content-Type-Options: nosniff",
		"X-Frame-Options: DENY",
	}, "\n")
}

// homeViolations is V5′'s /home side: for each identity, GET /home is a 200
// whose header set (the nonce normalized) is exactly wantHomeHeaders(frameSrc)
// and whose body is the portal shell.
func homeViolations(h http.Handler, frameSrc string) []string {
	var v []string
	want := wantHomeHeaders(frameSrc)
	for _, email := range []string{participantEmail, fixtureAdminEmail, "", "user1@evil.example"} {
		home := get(h, "/home", email, nil)
		if home.Code != http.StatusOK {
			v = append(v, fmt.Sprintf("as %q: GET /home %d, want 200", email, home.Code))
		}
		if got := headerSet(home.Header()); got != want {
			v = append(v, fmt.Sprintf("as %q: GET /home's header set\n%s\nwant\n%s", email, got, want))
		}
		if !strings.Contains(home.Body.String(), `id="portal-shell"`) {
			v = append(v, fmt.Sprintf("as %q: GET /home's body is not the portal shell", email))
		}
	}
	return v
}

func TestADR0060_V5_HomeIsThePortalShell(t *testing.T) {
	for name, tc := range map[string]struct {
		srv      http.Handler
		frameSrc string
	}{
		"no ttyd suffix": {newFixture(t, nil).srv, "frame-src 'none'"},
		"ttyd suffix":    {newOriginFixture(t, []string{allowedOrigin}, scoreboard.WithTtydSuffix("ctf-event.dev")), "frame-src https://*.ctf-event.dev"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, v := range homeViolations(tc.srv, tc.frameSrc) {
				t.Error(v)
			}
		})
	}
}

func TestADR0060_V5_PlantedHomesAreCaught(t *testing.T) {
	srv := newFixture(t, nil).srv
	if v := homeViolations(srv, "frame-src 'none'"); len(v) != 0 {
		t.Fatalf("the unplanted control is not clean: %v", v)
	}
	// plant serves the real handler, with edit changing /home's headers, status
	// (its return value) and body.
	plant := func(edit func(h http.Header, body *[]byte) int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, r)
			code, body := rec.Code, rec.Body.Bytes()
			if r.URL.Path == "/home" {
				code = edit(rec.Header(), &body)
			}
			maps.Copy(w.Header(), rec.Header())
			w.WriteHeader(code)
			_, _ = w.Write(body)
		})
	}
	del := func(name string) http.Handler {
		return plant(func(h http.Header, _ *[]byte) int {
			h.Del(name)
			return http.StatusOK
		})
	}
	for name, h := range map[string]http.Handler{
		"no X-Frame-Options": del("X-Frame-Options"),
		"no Cache-Control":   del("Cache-Control"),
		"no CSP":             del("Content-Security-Policy"),
		"a cacheable shell": plant(func(h http.Header, _ *[]byte) int {
			h.Set("Cache-Control", "no-cache")
			return http.StatusOK
		}),
		"frameable by anyone": plant(func(h http.Header, _ *[]byte) int {
			h.Set("Content-Security-Policy", strings.Replace(h.Get("Content-Security-Policy"), "frame-ancestors 'none'", "frame-ancestors *", 1))
			return http.StatusOK
		}),
		"a 302 to /portal": plant(func(h http.Header, _ *[]byte) int {
			h.Set("Location", "/portal")
			return http.StatusFound
		}),
		"another body": plant(func(_ http.Header, body *[]byte) int {
			*body = []byte("<!doctype html><title>home</title>")
			return http.StatusOK
		}),
	} {
		if len(homeViolations(h, "frame-src 'none'")) == 0 {
			t.Errorf("planted /home %q went undetected", name)
		}
	}
}

// portalViolations is V5′'s /portal side: /portal and /portal?demo=1 answer
// every identity (and whatever Host or forwarded header comes with it) 302,
// Location exactly /home, no-store and no body.
func portalViolations(h http.Handler) []string {
	var v []string
	edits := map[string]func(*http.Request){
		"none":             nil,
		"Host":             func(r *http.Request) { r.Host = "evil.example" },
		"X-Forwarded-Host": func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "evil.example") },
	}
	for _, email := range []string{participantEmail, fixtureAdminEmail, "", "user1@evil.example"} {
		for _, target := range []string{"/portal", "/portal?demo=1"} {
			for name, edit := range edits {
				w := get(h, target, email, edit)
				loc, cc := w.Header().Get("Location"), w.Header().Get("Cache-Control")
				if w.Code != http.StatusFound || loc != "/home" || cc != "no-store" || w.Body.Len() != 0 {
					v = append(v, fmt.Sprintf("GET %s as %q (%s): %d Location %q Cache-Control %q body %q, want 302 /home no-store and no body",
						target, email, name, w.Code, loc, cc, w.Body))
				}
			}
		}
	}
	return v
}

func TestADR0060_V5_PortalIsA302ToHome(t *testing.T) {
	for _, v := range portalViolations(newFixture(t, nil).srv) {
		t.Error(v)
	}
}

func TestADR0060_V5_PlantedPortalsAreCaught(t *testing.T) {
	redirect := func(code int, to func(*http.Request) string, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", to(r))
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	home := func(*http.Request) string { return "/home" }
	if v := portalViolations(redirect(http.StatusFound, home, "")); len(v) != 0 {
		t.Fatalf("the planted control is not clean: %v", v)
	}
	shell := newFixture(t, nil).srv
	for name, h := range map[string]http.Handler{
		"answers 301": redirect(http.StatusMovedPermanently, home, ""),
		"answers 307": redirect(http.StatusTemporaryRedirect, home, ""),
		"answers 308": redirect(http.StatusPermanentRedirect, home, ""),
		"copies the query": redirect(http.StatusFound, func(r *http.Request) string {
			if r.URL.RawQuery != "" {
				return "/home?" + r.URL.RawQuery
			}
			return "/home"
		}, ""),
		"a query of its own":  redirect(http.StatusFound, func(*http.Request) string { return "/home?from=portal" }, ""),
		"builds it from Host": redirect(http.StatusFound, func(r *http.Request) string { return "//" + r.Host + "/home" }, ""),
		"has a body":          redirect(http.StatusFound, home, `<a href="/home">Found</a>.`),
		"sends the admin to /admin": redirect(http.StatusFound, func(r *http.Request) string {
			if r.Header.Get("X-Auth-Request-Email") == fixtureAdminEmail {
				return "/admin"
			}
			return "/home"
		}, ""),
		"is cacheable": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/home")
			w.WriteHeader(http.StatusFound)
		}),
		"still serves the shell": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/home"
			shell.ServeHTTP(w, r2)
		}),
	} {
		if len(portalViolations(h)) == 0 {
			t.Errorf("planted /portal %q went undetected", name)
		}
	}
}

// The operator dashboard's Story link opens /home, not the old address (S3).
func TestADR0060_DashboardStoryLinkIsHome(t *testing.T) {
	w := get(newFixture(t, nil).srv, "/admin", fixtureAdminEmail, nil)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `href="/home#story"`) || strings.Contains(body, `"/portal`) {
		t.Errorf("GET /admin as admin = %d; want 200 with the Story link href=\"/home#story\" and no link to /portal", w.Code)
	}
}

// identity's observation is recorded on GET /home only: an unidentified caller
// moves gate portal's no_identity by 1 there, and GET /portal (the 302) moves
// no series for any identity (D9).
func TestADR0060_V5_HomeRecordsAndPortalDoesNot(t *testing.T) {
	srv := newOriginFixture(t, []string{allowedOrigin})
	noID := identityobs.Pair{Gate: identityobs.GatePortal, Reason: identityobs.ReasonNoIdentity}
	for _, email := range []string{"", "   ", "alice@evil.example", "alice@ctf.local", "admin@ctf.local"} {
		before := denialCounts()
		ogReq(t, srv, "GET", "/home", "", "", email, nil)
		home := moved(before, denialCounts())
		if (strings.TrimSpace(email) == "") != (len(home) == 1 && home[noID] == 1) {
			t.Errorf("as %q: /home moved %v, want %v by 1 exactly when there is no identity", email, home, noID)
		}
		for _, target := range []string{"/portal", "/portal?demo=1"} {
			before := denialCounts()
			w := ogReq(t, srv, "GET", target, "", "", email, nil)
			if got := moved(before, denialCounts()); w.Code != http.StatusFound || len(got) != 0 {
				t.Errorf("as %q: GET %s = %d and moved %v, want 302 and nothing moved", email, target, w.Code, got)
			}
		}
	}
}
