package view

import (
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ADR-0059 追補 5 V17 (c), the view side: publicface.css is the public page's
// alone. No file under templates/ names it (logical or served name, any case)
// or holds a pf- token (a class attribute, a classList call, a selector), and
// what GET /admin and GET /portal draw names it nowhere while linking at least
// one stylesheet. The portal's and the dashboard's own set is not pinned: a
// change of it passes this check unchanged.
//
// Addendum 6 (8): the name is matched with a hash of any length, on the source
// side and as (i) of the drawn side; the registry decides the length, and a
// copy of it here would turn into a hole when the registry changes. (ii): once
// the registry has publicface.css (S7-3b), the drawn side also matches the
// path the registry serves it at.

var (
	publicfaceNameRe = regexp.MustCompile(`(?i)publicface(\.[0-9a-f]+)?\.css`)
	pfTokenRe        = regexp.MustCompile(`(^|[^A-Za-z0-9_-])pf-[A-Za-z0-9_-]`)
)

func publicfaceSourceProblems(src string) (problems []string) {
	if m := publicfaceNameRe.FindString(src); m != "" {
		problems = append(problems, "names "+m)
	}
	if m := pfTokenRe.FindString(src); m != "" {
		problems = append(problems, "holds the pf- token "+m)
	}
	return problems
}

// publicfaceDrawnProblems: an empty set of stylesheet links is red, not "a set
// without publicface.css". served is (ii) of addendum 6 (8): the path the
// registry serves publicface.css at, matched with case folded, or "" while the
// registry has no publicface.css; (i), the name's shape, is matched always.
func publicfaceDrawnProblems(doc, served string) (links int, problems []string) {
	links = len(stylesheetLinks(doc))
	if links == 0 {
		problems = append(problems, "no stylesheet link")
	}
	if m := publicfaceNameRe.FindString(doc); m != "" {
		problems = append(problems, "names "+m)
	}
	if served != "" && strings.Contains(strings.ToLower(doc), strings.ToLower(served)) {
		problems = append(problems, "names the served path "+served)
	}
	return links, problems
}

// publicfaceServed is the path the registry serves publicface.css at, or ""
// when it has none.
func publicfaceServed(t *testing.T) string {
	t.Helper()
	if !slices.Contains(registeredNames(t), "publicface.css") {
		return ""
	}
	u, err := staticAssets.URL("publicface.css")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestV17_PublicfaceStaysOffTheView(t *testing.T) {
	files := 0
	err := fs.WalkDir(os.DirFS("templates"), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile("templates/" + p)
		if err != nil {
			return err
		}
		files++
		for _, pr := range publicfaceSourceProblems(string(b)) {
			t.Errorf("templates/%s %s (ADR-0059 V17 (c))", p, pr)
		}
		return nil
	})
	if err != nil || files == 0 {
		t.Fatalf("the walk of templates/ read %d files: %v", files, err)
	}
	mux := staticTestMux(t)
	served := publicfaceServed(t)
	for _, path := range []string{"/admin", "/portal"} {
		w := doGET(mux, path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, w.Code)
		}
		if _, problems := publicfaceDrawnProblems(w.Body.String(), served); len(problems) != 0 {
			t.Errorf("GET %s: %v (ADR-0059 V17 (c))", path, problems)
		}
	}
}

func TestV17_PublicfacePlantedCasesGoRed(t *testing.T) {
	for name, tc := range map[string]struct {
		src string
		red bool
	}{
		"a template links publicface.css": {`<link rel="stylesheet" href="{{.Assets.URL "publicface.css"}}" integrity="{{.Assets.Integrity "publicface.css"}}">`, true},
		"a template carries class pf-x":   {`<div class="card pf-x"></div>`, true},
		"a script adds pf-x":              {`el.classList.add('pf-x');`, true},
		"a served name in capitals":       {`<link href="/static/PublicFace.0123456789abcdef.css">`, true},
		"a served name, a shorter hash":   {`<link href="/static/publicface.0123abcd.css">`, true},
		"a served name, a longer hash":    {`<link href="/static/publicface.0123456789abcdef0123456789abcdef.css">`, true},
		"control: cyber-modal, cpf-x, pf": {`<div class="cyber-modal cpf-x pf"></div><!-- the public face -->`, false},
	} {
		if got := len(publicfaceSourceProblems(tc.src)) != 0; got != tc.red {
			t.Errorf("%s: red %v, want %v", name, got, tc.red)
		}
	}
	portal := doGET(staticTestMux(t), "/portal", nil).Body.String()
	for name, doc := range map[string]string{
		"a drawn page links publicface.css": portal + `<link rel="stylesheet" href="/static/publicface.0123456789abcdef.css" integrity="sha384-x">`,
		"a drawn page, a shorter hash (i)":  portal + `<link rel="stylesheet" href="/static/publicface.0123abcd.css" integrity="sha384-x">`,
		"a drawn page, a longer hash (i)":   portal + `<link rel="stylesheet" href="/static/publicface.0123456789abcdef0123.css" integrity="sha384-x">`,
		"a drawn page links no stylesheet":  "<!doctype html><title>x</title><p>x</p>",
	} {
		if _, problems := publicfaceDrawnProblems(doc, ""); len(problems) == 0 {
			t.Errorf("%s: V17 (c) passed it", name)
		}
	}
	// (ii) on its own: the registry's served path, in capitals, and a served
	// path of another shape, which (i) does not match; each is red by (ii).
	served := publicfaceServed(t)
	if served == "" {
		t.Fatal("the registry has no publicface.css: (ii) has no path to match")
	}
	for name, tc := range map[string]struct{ doc, served string }{
		"the registry's served path, in capitals": {portal + `<link rel="stylesheet" href="` + strings.ToUpper(served) + `">`, served},
		"a served path (i) does not match":        {portal + `<link rel="stylesheet" href="/static/pf.0123.css">`, "/static/pf.0123.css"},
	} {
		if _, problems := publicfaceDrawnProblems(tc.doc, tc.served); !slices.Contains(problems, "names the served path "+tc.served) {
			t.Errorf("%s: (ii) passed it: %v", name, problems)
		}
	}
	if _, problems := publicfaceDrawnProblems(portal, served); len(problems) != 0 {
		t.Errorf("control: the portal with (ii) on: %v", problems)
	}
}
