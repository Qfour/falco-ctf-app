package scoreboard_test

// ADR-0060 V4′ (GET /enter) and the GET /home half of V5′, stage S1. Each
// check runs against the real handler and against planted ones it must flag.
// GET /portal is still the portal shell at this stage (S3 makes it a 302), so
// /home is compared with it.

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

// enterViolations is V4′: participant and header-less -> 302 /home, admin ->
// 302 /admin, whatever the query, Host, X-Forwarded-Host or X-Forwarded-Prefix
// carries; the Location is one of {/home, /admin}; no-store; an empty body.
func enterViolations(h http.Handler) []string {
	var v []string
	edits := map[string]func(*http.Request){
		"none":               nil,
		"Host":               func(r *http.Request) { r.Host = "evil.example" },
		"X-Forwarded-Host":   func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "evil.example") },
		"X-Forwarded-Prefix": func(r *http.Request) { r.Header.Set("X-Forwarded-Prefix", "//evil.example") },
	}
	allowed := map[string]bool{"/home": true, "/admin": true}
	for email, want := range map[string]string{participantEmail: "/home", fixtureAdminEmail: "/admin", "": "/home"} {
		for _, target := range []string{"/enter", "/enter?rd=https://evil.example", "/enter?next=//evil.example"} {
			for name, edit := range edits {
				w := get(h, target, email, edit)
				loc, cc := w.Header().Get("Location"), w.Header().Get("Cache-Control")
				if w.Code != http.StatusFound || loc != want || !allowed[loc] || cc != "no-store" || w.Body.Len() != 0 {
					v = append(v, fmt.Sprintf("GET %s as %q (%s): %d Location %q Cache-Control %q body %q, want 302 %s no-store and no body",
						target, email, name, w.Code, loc, cc, w.Body, want))
				}
			}
		}
	}
	return v
}

func TestADR0060_V4_Enter(t *testing.T) {
	for _, v := range enterViolations(newFixture(t, nil).srv) {
		t.Error(v)
	}
}

// With no isAdmin wired, everyone (the admin identity included) goes to /home.
func TestADR0060_V4_EnterUnwiredGateIsHome(t *testing.T) {
	mux, _ := apispec.NewMux(view.New(nil, nil, "", slog.New(slog.DiscardHandler)).Routes())
	for _, email := range []string{fixtureAdminEmail, participantEmail, ""} {
		if w := get(mux, "/enter", email, nil); w.Code != http.StatusFound || w.Header().Get("Location") != "/home" {
			t.Errorf("unwired gate: GET /enter as %q = %d Location %q, want 302 /home", email, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestADR0060_V4_PlantedEntersAreCaught(t *testing.T) {
	redirect := func(code int, to func(*http.Request) string, body func(*http.Request) string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", to(r))
			w.WriteHeader(code)
			if body != nil {
				_, _ = w.Write([]byte(body(r)))
			}
		}
	}
	byRole := func(r *http.Request) string {
		if r.Header.Get("X-Auth-Request-Email") == fixtureAdminEmail {
			return "/admin"
		}
		return "/home"
	}
	// The control: the same planted shape with nothing wrong is clean.
	if v := enterViolations(redirect(http.StatusFound, byRole, nil)); len(v) != 0 {
		t.Fatalf("the planted control is not clean: %v", v)
	}
	planted := map[string]http.HandlerFunc{
		"builds Location from the query": redirect(http.StatusFound, func(r *http.Request) string {
			if rd := r.URL.Query().Get("rd"); rd != "" {
				return rd
			}
			return byRole(r)
		}, nil),
		"builds Location from X-Forwarded-Prefix": redirect(http.StatusFound, func(r *http.Request) string {
			return r.Header.Get("X-Forwarded-Prefix") + byRole(r)
		}, nil),
		"sends the participant to /portal": redirect(http.StatusFound, func(r *http.Request) string {
			if to := byRole(r); to == "/admin" {
				return to
			}
			return "/portal"
		}, nil),
		"answers 301":               redirect(http.StatusMovedPermanently, byRole, nil),
		"answers 307":               redirect(http.StatusTemporaryRedirect, byRole, nil),
		"echoes the query in body":  redirect(http.StatusFound, byRole, func(r *http.Request) string { return r.URL.RawQuery }),
		"echoes the Host in a body": redirect(http.StatusFound, byRole, func(r *http.Request) string { return r.Host }),
	}
	for name, h := range planted {
		if len(enterViolations(h)) == 0 {
			t.Errorf("planted /enter %q went undetected", name)
		}
	}
}

var (
	cspNonce  = regexp.MustCompile(`'nonce-[^']*'`)
	bodyNonce = regexp.MustCompile(`nonce="[^"]*"`)
)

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

// homeViolations is V5′'s /home side at S1: for each identity, GET /home and
// GET /portal answer the same status (200) with the same header set (the
// nonce normalized) and the same body (the nonce attributes normalized).
func homeViolations(h http.Handler) []string {
	var v []string
	for _, email := range []string{participantEmail, fixtureAdminEmail, "", "user1@evil.example"} {
		home, portal := get(h, "/home", email, nil), get(h, "/portal", email, nil)
		if home.Code != http.StatusOK || portal.Code != http.StatusOK {
			v = append(v, fmt.Sprintf("as %q: GET /home %d, GET /portal %d, want both 200", email, home.Code, portal.Code))
		}
		if a, b := headerSet(home.Header()), headerSet(portal.Header()); a != b {
			v = append(v, fmt.Sprintf("as %q: the header sets differ\n/home:\n%s\n/portal:\n%s", email, a, b))
		}
		if bodyNonce.ReplaceAllString(home.Body.String(), `nonce="N"`) != bodyNonce.ReplaceAllString(portal.Body.String(), `nonce="N"`) {
			v = append(v, fmt.Sprintf("as %q: the bodies of /home and /portal differ", email))
		}
	}
	return v
}

func TestADR0060_V5_HomeIsThePortalShell(t *testing.T) {
	for name, srv := range map[string]http.Handler{
		"no ttyd suffix": newFixture(t, nil).srv,
		"ttyd suffix":    newOriginFixture(t, []string{allowedOrigin}, scoreboard.WithTtydSuffix("ctf-event.dev")),
	} {
		t.Run(name, func(t *testing.T) {
			for _, v := range homeViolations(srv) {
				t.Error(v)
			}
		})
	}
}

func TestADR0060_V5_PlantedHomesAreCaught(t *testing.T) {
	srv := newFixture(t, nil).srv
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
		"a 302 to /portal": plant(func(h http.Header, _ *[]byte) int {
			h.Set("Location", "/portal")
			return http.StatusFound
		}),
		"another body": plant(func(_ http.Header, body *[]byte) int {
			*body = []byte("<!doctype html><title>home</title>")
			return http.StatusOK
		}),
	} {
		if len(homeViolations(h)) == 0 {
			t.Errorf("planted /home %q went undetected", name)
		}
	}
}

// At S1 /home records an unidentified caller once at gate portal, as /portal
// does (the same handler); S3 keeps the record on /home only (D9).
func TestADR0060_V5_HomeRecordsLikePortal(t *testing.T) {
	srv := newOriginFixture(t, []string{allowedOrigin})
	noID := identityobs.Pair{Gate: identityobs.GatePortal, Reason: identityobs.ReasonNoIdentity}
	for _, email := range []string{"", "   ", "alice@evil.example", "alice@ctf.local", "admin@ctf.local"} {
		var got [2]map[identityobs.Pair]float64
		for i, path := range []string{"/home", "/portal"} {
			before := denialCounts()
			ogReq(t, srv, "GET", path, "", "", email, nil)
			got[i] = moved(before, denialCounts())
		}
		if fmt.Sprint(got[0]) != fmt.Sprint(got[1]) || (strings.TrimSpace(email) == "") != (len(got[0]) == 1 && got[0][noID] == 1) {
			t.Errorf("as %q: /home moved %v, /portal moved %v; want the same, and %v by 1 exactly when there is no identity", email, got[0], got[1], noID)
		}
	}
}
