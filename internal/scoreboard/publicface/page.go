package publicface

// The public page, GET / of the public mode (ADR-0059 D2, D9; 追補 3 (8)(9),
// 追補 4). Its wording is fixed text of page.html (追補 3 (9)); the template's
// actions read only the stylesheet (href, integrity) pairs, the icon URL and
// the Schedule. It is drawn once at start-up, before Run listens. S6b-2a draws
// it; its handler is S6b-2b's and its route S6b-3's.

import (
	"bytes"
	"embed"
	"html/template"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
)

//go:embed page.html
var pageFS embed.FS

// pageStylesheets are 追補 3 (8)'s three, in the portal's order; pageIcon is
// 追補 4's icon (no integrity: SRI does not cover an icon).
var pageStylesheets = []string{"fonts.css", "cybercore.min.css", "tokens.css"}

const pageIcon = "avatars/falcon.svg"

type pageLink struct{ Href, Integrity string }

// pageData is all the template reads (追補 3 (8)(9)): strings built at start-up,
// no registry and no FuncMap.
type pageData struct {
	Stylesheets []pageLink
	Icon        string
	Schedule    Schedule
}

// page is the drawn page.
type page struct {
	body []byte
}

// renderPage draws the page from the registry's URLs and integrity values and
// the schedule. It is a pure function of them and the embedded template.
func renderPage(reg *assets.Registry, s Schedule) (page, error) {
	d := pageData{Schedule: s}
	for _, name := range pageStylesheets {
		href, err := reg.URL(name)
		if err != nil {
			return page{}, err
		}
		sri, err := reg.Integrity(name)
		if err != nil {
			return page{}, err
		}
		d.Stylesheets = append(d.Stylesheets, pageLink{href, sri})
	}
	icon, err := reg.URL(pageIcon)
	if err != nil {
		return page{}, err
	}
	d.Icon = icon
	tmpl, err := template.ParseFS(pageFS, "page.html")
	if err != nil {
		return page{}, err
	}
	var b bytes.Buffer
	if err := tmpl.Execute(&b, d); err != nil {
		return page{}, err
	}
	return page{body: b.Bytes()}, nil
}
