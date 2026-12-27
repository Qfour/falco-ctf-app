package publicface

// The public page, GET / of the public mode (ADR-0059 D2, D9; 追補 3 (8)(9),
// 追補 4). Its wording is fixed text of page.html (追補 3 (9)); the template's
// actions read only the stylesheet (href, integrity) pairs, the icon URL and
// the Schedule. It is drawn once at start-up, before Run listens, and the
// handler serves those bytes. S6b-2 draws and serves it; the route is S6b-3's.
//
// The login page (ADR-0060 D3, login.html) is drawn and served the same way:
// fixed text, the same stylesheets and icon, no schedule. ADR-0060 S4a draws
// it; the route (GET /login) is S4b's.

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"net/http"
	"strconv"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ratelimit"
)

//go:embed page.html login.html
var pageFS embed.FS

// pageCSP is D9's constant; ADR-0060 D3 gives the login page the same one.
const pageCSP = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// pageStylesheets are 追補 5 (2)'s three, in its order (fonts, tokens, the
// page's own rules; cybercore is not one of them); pageIcon is 追補 4's icon
// (no integrity: SRI does not cover an icon).
var pageStylesheets = []string{"fonts.css", "tokens.css", "publicface.css"}

const pageIcon = "avatars/falcon.svg"

// D9's limiter on GET /: per client IP, 10 req/s, burst 100. ADR-0060 D3: the
// login page shares the instance (newServerWith), so the sum per IP is the same.
const (
	pageRate      = 10
	pageBurst     = 100
	pageRateLabel = "public_page"
)

type pageLink struct{ Href, Integrity string }

// pageData is all the template reads (追補 3 (8)(9)): strings built at start-up,
// no registry and no FuncMap.
type pageData struct {
	Stylesheets []pageLink
	Icon        string
	Schedule    Schedule
}

// page is the drawn page: its bytes and their ETag.
type page struct {
	body []byte
	etag string
}

// loginData is all login.html reads (ADR-0060 D3): the same links as the
// public page's, and no schedule.
type loginData struct {
	Stylesheets []pageLink
	Icon        string
}

// renderPage draws the page from the registry's URLs and integrity values and
// the schedule. It is a pure function of them and the embedded template.
func renderPage(reg *assets.Registry, s Schedule) (page, error) {
	sheets, icon, err := pageLinks(reg)
	if err != nil {
		return page{}, err
	}
	return drawPage("page.html", pageData{Stylesheets: sheets, Icon: icon, Schedule: s})
}

// renderLogin draws the login page (ADR-0060 D3) from the registry's URLs and
// integrity values alone: a pure function of them and the embedded template.
func renderLogin(reg *assets.Registry) (page, error) {
	sheets, icon, err := pageLinks(reg)
	if err != nil {
		return page{}, err
	}
	return drawPage("login.html", loginData{Stylesheets: sheets, Icon: icon})
}

// pageLinks is the stylesheet (href, integrity) pairs and the icon URL of both
// pages, in 追補 5 (2)'s order.
func pageLinks(reg *assets.Registry) ([]pageLink, string, error) {
	var sheets []pageLink
	for _, name := range pageStylesheets {
		href, err := reg.URL(name)
		if err != nil {
			return nil, "", err
		}
		sri, err := reg.Integrity(name)
		if err != nil {
			return nil, "", err
		}
		sheets = append(sheets, pageLink{href, sri})
	}
	icon, err := reg.URL(pageIcon)
	if err != nil {
		return nil, "", err
	}
	return sheets, icon, nil
}

// drawPage executes one embedded template on d and hashes the bytes.
func drawPage(name string, d any) (page, error) {
	tmpl, err := template.ParseFS(pageFS, name)
	if err != nil {
		return page{}, err
	}
	var b bytes.Buffer
	if err := tmpl.Execute(&b, d); err != nil {
		return page{}, err
	}
	sum := sha256.Sum256(b.Bytes())
	return page{body: b.Bytes(), etag: `"` + hex.EncodeToString(sum[:]) + `"`}, nil
}

// handler serves the drawn bytes with D9's headers: a matching If-None-Match is
// an empty 304. It reads nothing of the request but If-None-Match.
func (pg page) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", pageCSP)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex")
		h.Set("Cache-Control", "no-cache")
		h.Set("ETag", pg.etag)
		if match := r.Header.Get("If-None-Match"); match != "" && match == pg.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Length", strconv.Itoa(len(pg.body)))
		_, _ = w.Write(pg.body)
	})
}

// limitedPage is the handler behind D9's limiter.
func limitedPage(pg page, l *ratelimit.Limiter) http.Handler {
	return l.Middleware(ratelimit.ClientIPKeyed(pageRateLabel))(pg.handler())
}
