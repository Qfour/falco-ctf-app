package scoreboard_test

// ADR-0059 V4 (GET /login) and V5 (GET /admin), stage S3. Each check runs
// against the real handler and against a planted one it must flag.

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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

// loginViolations is V4: participant and header-less -> 302 /portal, admin ->
// 302 /admin, whatever the query, Host or X-Forwarded-Host carries; no-store;
// no request value in the body.
func loginViolations(h http.Handler) []string {
	var v []string
	edits := map[string]func(*http.Request){
		"none":             nil,
		"Host":             func(r *http.Request) { r.Host = "evil.example" },
		"X-Forwarded-Host": func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "evil.example") },
	}
	for email, want := range map[string]string{participantEmail: "/portal", fixtureAdminEmail: "/admin", "": "/portal"} {
		for _, target := range []string{"/login", "/login?rd=https://evil.example", "/login?next=//evil.example"} {
			for name, edit := range edits {
				w := get(h, target, email, edit)
				loc, cc := w.Header().Get("Location"), w.Header().Get("Cache-Control")
				if w.Code != http.StatusFound || loc != want || cc != "no-store" || strings.Contains(w.Body.String(), "evil") {
					v = append(v, fmt.Sprintf("GET %s as %q (%s): %d Location %q Cache-Control %q body %q, want 302 %s no-store",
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

func TestADR0059_V4_Login(t *testing.T) {
	for _, v := range loginViolations(newFixture(t, nil).srv) {
		t.Error(v)
	}
}

func TestADR0059_V4_PlantedLoginsAreCaught(t *testing.T) {
	planted := map[string]http.HandlerFunc{
		"follows ?rd": func(w http.ResponseWriter, r *http.Request) {
			to := "/portal"
			if rd := r.URL.Query().Get("rd"); rd != "" {
				to = rd
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, to, http.StatusFound)
		},
		"builds from Host": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", "//"+r.Host+"/portal")
			w.WriteHeader(http.StatusFound)
		},
		"sends everyone to /portal": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", "/portal")
			w.WriteHeader(http.StatusFound)
		},
	}
	for name, h := range planted {
		if len(loginViolations(h)) == 0 {
			t.Errorf("planted /login %q went undetected", name)
		}
	}
}

func TestADR0059_V5_Admin(t *testing.T) {
	for _, v := range adminViolations(newFixture(t, nil).srv) {
		t.Error(v)
	}
}

// The planted case of V5: with no isAdmin wired, /admin (and its alias /) is
// a 403 even for the admin identity, and /login sends the admin to /portal.
func TestADR0059_V5_UnwiredGateIsForbidden(t *testing.T) {
	mux, _ := apispec.NewMux(view.New(nil, nil, "", slog.New(slog.DiscardHandler)).Routes())
	for _, email := range []string{fixtureAdminEmail, participantEmail, ""} {
		for _, path := range []string{"/admin", "/"} {
			if w := get(mux, path, email, nil); w.Code != http.StatusForbidden {
				t.Errorf("unwired gate: GET %s as %q = %d, want 403", path, email, w.Code)
			}
		}
	}
	if w := get(mux, "/login", fixtureAdminEmail, nil); w.Code != http.StatusFound || w.Header().Get("Location") != "/portal" {
		t.Errorf("unwired gate: GET /login as admin = %d Location %q, want 302 /portal", w.Code, w.Header().Get("Location"))
	}
	if len(adminViolations(mux)) == 0 {
		t.Error("adminViolations did not flag the unwired gate's 403 to the admin")
	}
	open := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	if len(adminViolations(open)) == 0 {
		t.Error("planted /admin that serves everyone went undetected")
	}
}
