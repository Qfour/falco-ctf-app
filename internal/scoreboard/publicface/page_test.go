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

// pageWantSections are the overview's sections in the wording the CEO approved
// on 2026-12-27 (draft A), as the reader sees it: each heading (an h2, in this
// order) and the sentences and list items under it. pageWantClosing is the last
// paragraph; it names the login link at the top of the page and is not a link.
var pageWantSections = []struct {
	heading string
	text    []string
}{
	{"何をするか", []string{
		"参加者ひとりに 1 つずつ、コンテナの演習環境が用意されます。ブラウザの中の端末で攻撃者の操作を自分でたどり、それを Falco がどう捉えるかを見ます。",
		"課題には、わざと検知されるもの、検知を避けて目的を果たすもの、残った記録から起きたことを調べるもの、などがあり、どれを扱うかは回によって異なります。",
	}},
	{"身に付くこと", []string{
		"コマンドの実行が、Falco が出すアラートにどう現れるかを読み取る",
		"検知ルールの条件を読み、何が検知され、何が検知されないかを考える",
		"攻撃の流れを、MITRE ATT&CK の分類 (Tactic) に沿って整理する",
	}},
	{"対象となる方", []string{
		"Linux のターミナルで、ファイルの表示や検索、パイプなどの基本的なコマンドを使える方。Falco やセキュリティの専門知識は前提にしません。",
	}},
	{"当日の流れ", []string{
		"ログインすると、参加者の画面に移ります。",
		"Tutorial で、Falco の基本を読みます。",
		"Story の Chapter に沿って、Scenario を進めます。",
	}},
	{"参加に必要なもの", []string{
		"Web ブラウザ (手元にツールを入れる必要はありません)",
		"参加者として登録されたアカウント",
		"会社などのネットワークから参加する場合、proxy の設定によっては端末の画面が表示されないことがあります。",
	}},
	{"Falco について", []string{
		"Falco は、コンテナやホストの上で起きる syscall (システムコール) を監視し、ルールに合う振る舞いを見つけるとアラートを出すツールです。",
	}},
}

const pageWantClosing = "参加者の方は、ページ上部の「ログイン」から入ってください。"

// pageShape is the page's outline as the tokenizer reads it: the text of each
// heading element in document order ("h1 Falco CTF", "h2 何をするか", ...), and
// for each <a> whether it lies inside <header>.
func pageShape(body []byte) (headings []string, linkInHeader []bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	inHeader, heading := 0, -1
	for tt := z.Next(); tt != html.ErrorToken; tt = z.Next() {
		tok := z.Token()
		switch tt {
		case html.StartTagToken:
			switch tok.Data {
			case "header":
				inHeader++
			case "a":
				linkInHeader = append(linkInHeader, inHeader > 0)
			case "h1", "h2", "h3", "h4", "h5", "h6":
				headings = append(headings, tok.Data+" ")
				heading = len(headings) - 1
			}
		case html.EndTagToken:
			switch tok.Data {
			case "header":
				inHeader--
			case "h1", "h2", "h3", "h4", "h5", "h6":
				heading = -1
			}
		case html.TextToken:
			if heading >= 0 {
				headings[heading] += tok.Data
			}
		}
	}
	return headings, linkInHeader
}

// The overview's outline (the CEO's instruction of 2026-12-27): one h1, the
// sections' h2 in order and nothing deeper; one link, in the header; every
// approved sentence and the closing line once.
func TestPage_TheOverviewHoldsTheApprovedSections(t *testing.T) {
	wantHeadings := []string{"h1 Falco CTF"}
	for _, s := range pageWantSections {
		wantHeadings = append(wantHeadings, "h2 "+s.heading)
	}
	for _, tc := range pageSchedules {
		t.Run(tc.name, func(t *testing.T) {
			pg, _ := pageFor(t, tc.start, tc.end)
			headings, links := pageShape(pg.body)
			if strings.Join(headings, "\n") != strings.Join(wantHeadings, "\n") {
				t.Errorf("headings %q, want %q", headings, wantHeadings)
			}
			if len(links) != 1 || !links[0] {
				t.Errorf("links inside <header>: %v; want exactly one link, in the header", links)
			}
			text, _ := pageTokens(pg.body)
			for _, s := range pageWantSections {
				for _, want := range s.text {
					if strings.Count(text, want) != 1 {
						t.Errorf("section %s: the page's text does not hold %q exactly once", s.heading, want)
					}
				}
			}
			if strings.Count(text, pageWantClosing) != 1 || !strings.HasSuffix(strings.TrimSpace(text), pageWantClosing) {
				t.Errorf("the page's text does not end with %q (once):\n%s", pageWantClosing, text)
			}
		})
	}
	// Planted: a second link (in the body) and a link outside the header are red,
	// and so is a heading one level deeper.
	pg, _ := pageFor(t, "", "")
	for _, p := range []struct{ name, from, to string }{
		{"a second link", "<p class=\"pf-end\">", "<p class=\"pf-end\"><a href=\"/login\">ログイン</a>"},
		{"the link out of the header", "<nav class=\"pf-nav\">\n<a href=\"/login\">ログイン</a>\n</nav>\n</header>", "</header>\n<nav class=\"pf-nav\">\n<a href=\"/login\">ログイン</a>\n</nav>"},
		{"an h3", "<h2>Falco について</h2>", "<h3>Falco について</h3>"},
	} {
		body := bytes.Replace(pg.body, []byte(p.from), []byte(p.to), 1)
		if bytes.Equal(body, pg.body) {
			t.Fatalf("planted %s: the change did not apply", p.name)
		}
		headings, links := pageShape(body)
		if strings.Join(headings, "\n") == strings.Join(wantHeadings, "\n") && len(links) == 1 && links[0] {
			t.Errorf("planted %s: the outline check stays green", p.name)
		}
	}
}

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
			if vs := v2Check(pg.body, c, sheets, icon); len(vs) != 0 {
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
