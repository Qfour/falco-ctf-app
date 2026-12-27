package publicface

// ADR-0059 V1 and V2 on the real page (S6b-2: the handler is called directly,
// as no route reaches it yet), V15 read as 追補 3 (8) (every stylesheet link of
// every HTML the binary draws), and 追補 3 (7)'s (xiv).

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ratelimit"
)

// The wording the CEO approved on 2026-12-22, as the reader sees it.
const (
	pageWantSummary = "Falco CTF は、オープンソースのランタイムセキュリティツール Falco を使って、コンテナへの攻撃とその検知を手を動かして学ぶイベントです。"
	pageWantLabel   = "開催日時: "
)

// pageSchedules are (xiv)'s four: none, the same day, across midnight, and two
// offsets on the same local date.
var pageSchedules = []struct{ name, start, end string }{
	{"no schedule", "", ""},
	{"the same day", "2027-03-01T10:00:00+09:00", "2027-03-01T18:00:00+09:00"},
	{"across midnight", "2027-03-01T22:00:00+09:00", "2027-03-02T02:00:00+09:00"},
	{"two offsets", "2027-03-01T10:00:00+09:00", "2027-03-01T03:00:00Z"},
}

func pageFor(t *testing.T, start, end string) (page, Schedule) {
	t.Helper()
	s, err := parseSchedule(start, end)
	if err != nil {
		t.Fatalf("schedule %q %q: %v", start, end, err)
	}
	pg, err := renderPage(assets.Static(), s)
	if err != nil {
		t.Fatal(err)
	}
	return pg, s
}

// pageTokens returns the decoded text of body and its <link> tags.
func pageTokens(body []byte) (text string, links []html.Token) {
	var b strings.Builder
	z := html.NewTokenizer(bytes.NewReader(body))
	for tt := z.Next(); tt != html.ErrorToken; tt = z.Next() {
		tok := z.Token()
		switch {
		case tt == html.TextToken:
			b.WriteString(tok.Data)
		case tok.Data == "link" && tt != html.EndTagToken:
			links = append(links, tok)
		}
	}
	return b.String(), links
}

func pageAttr(tok html.Token, key string) string {
	for _, a := range tok.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func TestV2_TheRealPage(t *testing.T) {
	c := v2LoadCorpus(t, filepath.Join("..", "..", ".."))
	sheets, _, icon := v2Links(t)
	for _, tc := range pageSchedules {
		t.Run(tc.name, func(t *testing.T) {
			pg, s := pageFor(t, tc.start, tc.end)
			if vs := v2Check(pg.body, c, v2Root, sheets, icon); len(vs) != 0 {
				t.Errorf("V2 flags the real page: %v\n%s", vs, pg.body)
			}
			text, _ := pageTokens(pg.body)
			for _, want := range []string{"Falco CTF", pageWantSummary, "ログイン"} {
				if !strings.Contains(text, want) {
					t.Errorf("the page's text has no %q:\n%s", want, text)
				}
			}
			for _, want := range []string{`<html lang="ja">`, "<title>Falco CTF</title>", "<h1>Falco CTF</h1>", `<a href="/login">ログイン</a>`} {
				if !bytes.Contains(pg.body, []byte(want)) {
					t.Errorf("the page has no %s:\n%s", want, pg.body)
				}
			}
			line := pageWantLabel + s.Start + " 〜 " + s.End
			switch {
			case !s.Shown() && strings.Contains(text, pageWantLabel):
				t.Errorf("no schedule, but the page has a schedule line:\n%s", text)
			case s.Shown() && (!strings.Contains(text, line) || strings.Count(text, pageWantLabel) != 1):
				t.Errorf("the page has no line %q, or more than one:\n%s", line, text)
			}
		})
	}
}

// pageSRIProblems is V15 on the page: each stylesheet link's integrity is the
// sha384 of the bytes srv serves for its href (追補 3 (3): the served bytes),
// and the icon link (追補 4) carries none and is served.
func pageSRIProblems(srv *Server, body []byte) (sheets int, problems []string) {
	_, links := pageTokens(body)
	for _, l := range links {
		href, integ := pageAttr(l, "href"), pageAttr(l, "integrity")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, href, nil))
		if w.Code != http.StatusOK {
			problems = append(problems, href+" answers "+http.StatusText(w.Code))
			continue
		}
		if pageAttr(l, "rel") != "stylesheet" {
			if integ != "" {
				problems = append(problems, href+": the icon carries integrity")
			}
			continue
		}
		sheets++
		sum := sha512.Sum384(w.Body.Bytes())
		if want := "sha384-" + base64.StdEncoding.EncodeToString(sum[:]); integ != want {
			problems = append(problems, href+": integrity "+integ+", served bytes "+want)
		}
	}
	return sheets, problems
}

func TestV15_ThePageCarriesTheSRIOfTheServedBytes(t *testing.T) {
	srv := New()
	pg, _ := pageFor(t, "", "")
	if n, problems := pageSRIProblems(srv, pg.body); n != len(pageStylesheets) || len(problems) != 0 {
		t.Fatalf("checked %d stylesheet links, want %d; problems %v", n, len(pageStylesheets), problems)
	}
	_, links := pageTokens(pg.body)
	sri := pageAttr(links[0], "integrity")
	if sri == "" {
		t.Fatalf("the first link %v has no integrity", links[0])
	}
	// Planted: the last character of the value changed. html/template writes a
	// '+' of the value as &#43; (a sha384 in base64 has no '=' padding).
	bad := sri[:len(sri)-1] + string(sri[len(sri)-1]^1)
	planted := bytes.Replace(pg.body, []byte(strings.ReplaceAll(sri, "+", "&#43;")), []byte(bad), 1)
	if bytes.Equal(planted, pg.body) {
		t.Fatal("the planted change did not apply")
	}
	if _, problems := pageSRIProblems(srv, planted); len(problems) != 1 {
		t.Errorf("a changed integrity value: problems %v, want one", problems)
	}
}

// 追補 4: the icon's logical name is resolved when the page is drawn at start-up
// (TestV2_TheRealPage holds the one icon link to the registry's URL for
// avatars/falcon.svg): a registry without it draws no page, so Run stops first.
func TestPage_TheIconResolvesAtStartUp(t *testing.T) {
	var srcs []assets.Source
	for _, name := range pageStylesheets {
		srcs = append(srcs, assets.NewSource(name, []byte("a{}")))
	}
	reg, err := assets.Build(srcs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renderPage(reg, Schedule{}); err == nil || !strings.Contains(err.Error(), pageIcon) {
		t.Errorf("a registry without %s drew a page (err %v)", pageIcon, err)
	}
	if _, err := renderLogin(reg); err == nil || !strings.Contains(err.Error(), pageIcon) {
		t.Errorf("a registry without %s drew the login page (err %v)", pageIcon, err)
	}
}

func TestV1_ThePageHandler(t *testing.T) {
	srv := New()
	pg, _ := pageFor(t, "", "")
	get := func(h http.Handler, set func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if set != nil {
			set(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(noStoreUnlessServed{w}, r)
		return w
	}
	w := get(srv.page, nil)
	want := map[string]string{
		// D9's constant, written out again so that a change of pageCSP is red here.
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"X-Robots-Tag":            "noindex",
		"Cache-Control":           "no-cache",
		"Content-Type":            "text/html; charset=utf-8",
		"ETag":                    pg.etag,
	}
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), pg.body) || pg.etag == "" {
		t.Fatalf("GET / = %d, %d bytes; want 200 and the drawn page", w.Code, w.Body.Len())
	}
	for k, v := range want {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// The same If-None-Match is an empty 304; another is the page.
	if w := get(srv.page, func(r *http.Request) { r.Header.Set("If-None-Match", pg.etag) }); w.Code != http.StatusNotModified || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("If-None-Match %s = %d, %d bytes, Cache-Control %q; want an empty 304 with no-cache", pg.etag, w.Code, w.Body.Len(), w.Header().Get("Cache-Control"))
	}
	if w := get(srv.page, func(r *http.Request) { r.Header.Set("If-None-Match", `"other"`) }); w.Code != http.StatusOK {
		t.Errorf("another If-None-Match = %d, want 200", w.Code)
	}
	// Forged identity, a cookie and a host: the same bytes.
	forged := get(srv.page, func(r *http.Request) {
		r.Header.Set("X-Auth-Request-Email", "admin@ctf.local")
		r.Header.Set("X-Auth-Request-User", "user1")
		r.Header.Set("X-Forwarded-Host", "evil.example")
		r.Header.Set("Cookie", "_oauth2_proxy=x")
		r.Host = "evil.example"
	})
	if forged.Code != http.StatusOK || !bytes.Equal(forged.Body.Bytes(), pg.body) || forged.Header().Get("ETag") != pg.etag {
		t.Errorf("forged headers changed the answer: %d, %d bytes", forged.Code, forged.Body.Len())
	}
	// D9's limiter: the burst is 100 per client IP; the 101st is a 429 with
	// no-store (the wrapper's). A frozen clock keeps it exact.
	frozen := time.Unix(1_800_000_000, 0)
	limited := limitedPage(pg, ratelimit.New(pageRate, pageBurst).WithNow(func() time.Time { return frozen }))
	for i := 1; i <= pageBurst; i++ {
		if w := get(limited, nil); w.Code != http.StatusOK {
			t.Fatalf("request %d = %d, want 200 inside the burst", i, w.Code)
		}
	}
	if w := get(limited, nil); w.Code != http.StatusTooManyRequests || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("request %d = %d, Cache-Control %q; want 429 and no-store", pageBurst+1, w.Code, w.Header().Get("Cache-Control"))
	}
	if pageRate != 10 || pageBurst != 100 || pageRateLabel != "public_page" {
		t.Errorf("limiter %v req/s, burst %v, label %q; want D9's 10, 100 and public_page", pageRate, pageBurst, pageRateLabel)
	}
	// The server's own page is behind a limiter: 2×burst requests meet a 429.
	limitedSeen := false
	for i := 0; i < 2*pageBurst && !limitedSeen; i++ {
		limitedSeen = get(srv.page, nil).Code == http.StatusTooManyRequests
	}
	if !limitedSeen {
		t.Errorf("%d requests to the server's page met no 429: it is not behind the limiter", 2*pageBurst)
	}
}

// newServer draws the page with the schedule it is given (D3): each shown
// schedule of pageSchedules is exactly one line in what the server's page
// serves, and no schedule is no line.
func TestNewServer_DrawsTheScheduleItIsGiven(t *testing.T) {
	served := func(s Schedule) string {
		t.Helper()
		srv, err := newServer(s)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		srv.page.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET / = %d, want 200", w.Code)
		}
		text, _ := pageTokens(w.Body.Bytes())
		return text
	}
	shown := 0
	for _, tc := range pageSchedules {
		s, err := parseSchedule(tc.start, tc.end)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !s.Shown() {
			continue
		}
		shown++
		line := pageWantLabel + s.Start + " 〜 " + s.End
		if text := served(s); strings.Count(text, line) != 1 || strings.Count(text, pageWantLabel) != 1 {
			t.Errorf("%s: the served page does not hold the line %q exactly once:\n%s", tc.name, line, text)
		}
	}
	if shown == 0 {
		t.Fatal("pageSchedules holds no shown schedule: the check ran on nothing")
	}
	if text := served(Schedule{}); strings.Contains(text, pageWantLabel) {
		t.Errorf("no schedule, but the served page has a schedule line:\n%s", text)
	}
}
