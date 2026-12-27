package publicface

// ADR-0060 S4a: the login page (D3) before S4b gives it a route. V2′ on the
// drawn bytes, V15 on its links, and the part of V1′ that no route decides: the
// handler's headers, the 304, a request that does not change the body, and the
// limiter it shares with GET /. The handler is called directly.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ratelimit"
)

// D3's default wording (before the CEO's approval of the screenshots).
const (
	loginWantHeading = "Falco CTF にログイン"
	loginWantText    = "参加者と運営の方は、ここからログインします。ボタンを押すと認証の画面に移ります。ログイン済みの方は、そのまま次の画面へ進みます。"
)

func loginFor(t *testing.T) page {
	t.Helper()
	lp, err := renderLogin(assets.Static())
	if err != nil {
		t.Fatal(err)
	}
	return lp
}

func TestV2_TheRealLoginPage(t *testing.T) {
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	sheets, _, icon := v2Links(t)
	lp := loginFor(t)
	if vs := v2Check(lp.body, c, v2LoginFace, sheets, icon); len(vs) != 0 {
		t.Errorf("V2′ flags the real login page: %v\n%s", vs, lp.body)
	}
	text, _ := pageTokens(lp.body)
	for _, want := range []string{loginWantHeading, loginWantText, "ログイン", "イベントの概要へ"} {
		if !strings.Contains(text, want) {
			t.Errorf("the login page's text has no %q:\n%s", want, text)
		}
	}
	for _, want := range []string{`<html lang="ja">`, "<title>" + loginWantHeading + "</title>", "<h1>" + loginWantHeading + "</h1>",
		`<a href="/enter">ログイン</a>`, `<a href="/">イベントの概要へ</a>`} {
		if !bytes.Contains(lp.body, []byte(want)) {
			t.Errorf("the login page has no %s:\n%s", want, lp.body)
		}
	}
	if strings.Contains(text, pageWantLabel) || strings.Contains(text, pageWantSummary) {
		t.Errorf("the login page carries the / page's schedule line or summary:\n%s", text)
	}
}

func TestV15_TheLoginPageCarriesTheSRIOfTheServedBytes(t *testing.T) {
	if n, problems := pageSRIProblems(New(), loginFor(t).body); n != len(pageStylesheets) || len(problems) != 0 {
		t.Fatalf("checked %d stylesheet links, want %d; problems %v", n, len(pageStylesheets), problems)
	}
}

// D3: the login page has no schedule among its inputs, so the server draws the
// same bytes whatever schedule it is given.
func TestNewServer_TheLoginPageIgnoresTheSchedule(t *testing.T) {
	want := loginFor(t).body
	for _, tc := range pageSchedules {
		s, err := parseSchedule(tc.start, tc.end)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		srv, err := newServer(s)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		srv.login.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want) {
			t.Errorf("%s: the server's login page = %d, %d bytes; want 200 and the drawn page", tc.name, w.Code, w.Body.Len())
		}
	}
}

func TestV1_TheLoginHandler(t *testing.T) {
	srv := New()
	lp := loginFor(t)
	get := func(h http.Handler, target string, set func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if set != nil {
			set(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(noStoreUnlessServed{w}, r)
		return w
	}
	w := get(srv.login, "/login", nil)
	want := map[string]string{
		// D9's constant (ADR-0060 D3: the same as GET /'s), written out again.
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"X-Robots-Tag":            "noindex",
		"Cache-Control":           "no-cache",
		"Content-Type":            "text/html; charset=utf-8",
		"ETag":                    lp.etag,
	}
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), lp.body) || lp.etag == "" {
		t.Fatalf("the login page = %d, %d bytes; want 200 and the drawn page", w.Code, w.Body.Len())
	}
	for k, v := range want {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if n := len(w.Header()); n != len(want)+1 { // + Content-Length
		t.Errorf("the login page carries %d headers %v, want the %d of D9 and Content-Length", n, w.Header(), len(want))
	}
	if pg, _ := pageFor(t, "", ""); pg.etag == lp.etag {
		t.Fatalf("the login page and the / page share the ETag %s", lp.etag)
	}
	// The same If-None-Match is an empty 304; the / page's ETag is not it.
	if w := get(srv.login, "/login", func(r *http.Request) { r.Header.Set("If-None-Match", lp.etag) }); w.Code != http.StatusNotModified || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("If-None-Match %s = %d, %d bytes, Cache-Control %q; want an empty 304 with no-cache", lp.etag, w.Code, w.Body.Len(), w.Header().Get("Cache-Control"))
	}
	if pg, _ := pageFor(t, "", ""); get(srv.login, "/login", func(r *http.Request) { r.Header.Set("If-None-Match", pg.etag) }).Code != http.StatusOK {
		t.Error("the / page's ETag is a 304 on the login page")
	}
	// Forged identity, a cookie, a host and a query of rd and next: the same
	// bytes (D3: it reads If-None-Match only, so ?rd= opens no redirect).
	forged := get(srv.login, "/login?rd=https://evil.example&next=//evil.example", func(r *http.Request) {
		r.Header.Set("X-Auth-Request-Email", "admin@ctf.local")
		r.Header.Set("X-Auth-Request-User", "user1")
		r.Header.Set("X-Auth-Request-Groups", "admins")
		r.Header.Set("X-Forwarded-Host", "evil.example")
		r.Header.Set("Cookie", "_oauth2_proxy=x")
		r.Host = "evil.example"
	})
	if forged.Code != http.StatusOK || !bytes.Equal(forged.Body.Bytes(), lp.body) || forged.Header().Get("ETag") != lp.etag ||
		forged.Header().Get("Location") != "" {
		t.Errorf("a forged request changed the answer: %d, %d bytes, Location %q", forged.Code, forged.Body.Len(), forged.Header().Get("Location"))
	}
	// D3's shared limiter: the burst spent on either page leaves the other a 429
	// with no-store (the wrapper's). A frozen clock keeps it exact.
	frozen := time.Unix(1_800_000_000, 0)
	limiter := func() *ratelimit.Limiter {
		return ratelimit.New(pageRate, pageBurst).WithNow(func() time.Time { return frozen })
	}
	for _, tc := range []struct {
		name        string
		spend, next func(*Server) http.Handler
	}{
		{"/ spent, then the login page", func(s *Server) http.Handler { return s.page }, func(s *Server) http.Handler { return s.login }},
		{"the login page spent, then /", func(s *Server) http.Handler { return s.login }, func(s *Server) http.Handler { return s.page }},
	} {
		s, err := newServerWith(Schedule{}, limiter())
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= pageBurst; i++ {
			if w := get(tc.spend(s), "/", nil); w.Code != http.StatusOK {
				t.Fatalf("%s: request %d = %d, want 200 inside the burst", tc.name, i, w.Code)
			}
		}
		if w := get(tc.next(s), "/login", nil); w.Code != http.StatusTooManyRequests || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d, Cache-Control %q; want 429 and no-store (one bucket for both pages)", tc.name, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}
