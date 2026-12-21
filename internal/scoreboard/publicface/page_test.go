package publicface

// ADR-0059 V2 on the real page (S6b-2a: the drawn bytes; no route reaches them
// yet), V15 read as 追補 3 (8) (every stylesheet link of every HTML the binary
// draws), and 追補 3 (7)'s (xiv).

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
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
