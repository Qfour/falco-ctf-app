package scoreboard_test

// ADR-0061 V2 (a) (GET /login, stage T2; it took over ADR-0059 V4) and ADR-0059
// V5 (GET /admin), stage S3. Each check runs against the real handler and
// against a planted one it must flag.

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/view"
)

const participantEmail = "user1@" + fixtureEmailDomain

func get(h http.Handler, target, email string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	if email != "" {
		r.Header.Set("X-Auth-Request-Email", email)
	}
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// loginViolations is ADR-0061 V2 (a) (it took over ADR-0059 V4 and ADR-0060
// V4′): participant and header-less -> 302 /home, admin -> 302 adminTo (/admin
// when an isAdmin gate is wired, /home when it is nil), whatever the query,
// Host, X-Forwarded-Host or X-Forwarded-Prefix carries; the Location is one of
// {/home, /admin}; no-store; an empty body.
func loginViolations(h http.Handler, adminTo string) []string {
	var v []string
	edits := map[string]func(*http.Request){
		"none":               nil,
		"Host":               func(r *http.Request) { r.Host = "evil.example" },
		"X-Forwarded-Host":   func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "evil.example") },
		"X-Forwarded-Prefix": func(r *http.Request) { r.Header.Set("X-Forwarded-Prefix", "//evil.example") },
	}
	allowed := map[string]bool{"/home": true, "/admin": true}
	for email, want := range map[string]string{participantEmail: "/home", fixtureAdminEmail: adminTo, "": "/home"} {
		for _, target := range []string{"/login", "/login?rd=https://evil.example", "/login?next=//evil.example"} {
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

// adminViolations is V5: admin -> 200, participant and header-less -> 403.
func adminViolations(h http.Handler) []string {
	var v []string
	for email, want := range map[string]int{fixtureAdminEmail: http.StatusOK, participantEmail: http.StatusForbidden, "": http.StatusForbidden} {
		if w := get(h, "/admin", email, nil); w.Code != want {
			v = append(v, fmt.Sprintf("GET /admin as %q: %d, want %d", email, w.Code, want))
		}
	}
	return v
}

func TestADR0061_V2_Login(t *testing.T) {
	srv := newFixture(t, nil).srv
	for _, v := range loginViolations(srv, "/admin") {
		t.Error(v)
	}
	// The admin case discriminates: the real handler is red when the admin is
	// expected at /home.
	if len(loginViolations(srv, "/home")) == 0 {
		t.Error("loginViolations did not flag the admin's 302 /admin when /home was expected")
	}
}

func TestADR0061_V2_PlantedLoginsAreCaught(t *testing.T) {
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
	if v := loginViolations(redirect(http.StatusFound, byRole, nil), "/admin"); len(v) != 0 {
		t.Fatalf("the planted control is not clean: %v", v)
	}
	planted := map[string]http.HandlerFunc{
		"follows ?rd": func(w http.ResponseWriter, r *http.Request) {
			to := byRole(r)
			if rd := r.URL.Query().Get("rd"); rd != "" {
				to = rd
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, to, http.StatusFound)
		},
		"builds Location from the query": redirect(http.StatusFound, func(r *http.Request) string {
			if next := r.URL.Query().Get("next"); next != "" {
				return next
			}
			return byRole(r)
		}, nil),
		"builds Location from Host": redirect(http.StatusFound, func(r *http.Request) string {
			return "//" + r.Host + byRole(r)
		}, nil),
		"builds Location from X-Forwarded-Host": redirect(http.StatusFound, func(r *http.Request) string {
			if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
				return "//" + fh + byRole(r)
			}
			return byRole(r)
		}, nil),
		"builds Location from X-Forwarded-Prefix": redirect(http.StatusFound, func(r *http.Request) string {
			return r.Header.Get("X-Forwarded-Prefix") + byRole(r)
		}, nil),
		"sends the participant to /portal (the ADR-0059 form)": redirect(http.StatusFound, func(r *http.Request) string {
			if to := byRole(r); to == "/admin" {
				return to
			}
			return "/portal"
		}, nil),
		"sends everyone to /portal": redirect(http.StatusFound, func(*http.Request) string { return "/portal" }, nil),
		"sends everyone to /home":   redirect(http.StatusFound, func(*http.Request) string { return "/home" }, nil),
		"answers 301":               redirect(http.StatusMovedPermanently, byRole, nil),
		"answers 307":               redirect(http.StatusTemporaryRedirect, byRole, nil),
		"is cacheable": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", byRole(r))
			w.WriteHeader(http.StatusFound)
		},
		"echoes the query in body":  redirect(http.StatusFound, byRole, func(r *http.Request) string { return r.URL.RawQuery }),
		"echoes the Host in a body": redirect(http.StatusFound, byRole, func(r *http.Request) string { return r.Host }),
	}
	for name, h := range planted {
		if len(loginViolations(h, "/admin")) == 0 {
			t.Errorf("planted /login %q went undetected", name)
		}
	}
}

func TestADR0059_V5_Admin(t *testing.T) {
	for _, v := range adminViolations(newFixture(t, nil).srv) {
		t.Error(v)
	}
}

// The planted case of V5: with no isAdmin wired, /admin is a 403 even for the
// admin identity, and /login sends everyone, the admin included, to /home
// (ADR-0061 V2 (a): isAdmin nil).
func TestADR0059_V5_UnwiredGateIsForbidden(t *testing.T) {
	mux, _ := apispec.NewMux(view.New(nil, nil, "", slog.New(slog.DiscardHandler)).Routes())
	for _, email := range []string{fixtureAdminEmail, participantEmail, ""} {
		if w := get(mux, "/admin", email, nil); w.Code != http.StatusForbidden {
			t.Errorf("unwired gate: GET /admin as %q = %d, want 403", email, w.Code)
		}
	}
	for _, v := range loginViolations(mux, "/home") {
		t.Errorf("unwired gate: %s", v)
	}
	if len(adminViolations(mux)) == 0 {
		t.Error("adminViolations did not flag the unwired gate's 403 to the admin")
	}
	open := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	if len(adminViolations(open)) == 0 {
		t.Error("planted /admin that serves everyone went undetected")
	}
}
