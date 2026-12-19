package view

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

// ADR-0059 V15 (S5a): every stylesheet <link> in the portal and operator
// dashboard HTML that this process renders has integrity="sha384-…" equal to
// the sha384 of the bytes served for its href. The registry half (the value is
// over the served body) is internal/scoreboard/assets/integrity_test.go.

var (
	integrityAttrRe = regexp.MustCompile(`(?i)\bintegrity="([^"]*)"`)
	htmlCommentRe   = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// stylesheetLinks returns every <link> tag that says "stylesheet" anywhere in
// it, in any case and any rel spelling (fail-closed: a tag counted by mistake
// is checked, a tag missed is not). HTML comments are dropped first, because
// html/template does not emit them.
func stylesheetLinks(doc string) []string {
	var out []string
	for _, tag := range linkTagRe.FindAllString(htmlCommentRe.ReplaceAllString(doc, ""), -1) {
		if strings.Contains(strings.ToLower(tag), "stylesheet") {
			out = append(out, tag)
		}
	}
	return out
}

// checkStylesheetSRI is V15 against one rendered document: each stylesheet
// link's integrity must equal the sha384 of what the mux serves for its href.
// The tests pass staticTestMux, the app host's split, so from ADR-0059 S5 the
// bytes are the public mode's (the process that serves /static/).
func checkStylesheetSRI(mux http.Handler, doc string) (found int, problems []string) {
	for _, tag := range stylesheetLinks(doc) {
		found++
		href, integ := hrefAttrRe.FindStringSubmatch(tag), integrityAttrRe.FindStringSubmatch(tag)
		if href == nil || integ == nil {
			problems = append(problems, tag+": a stylesheet link needs both href and integrity")
			continue
		}
		ref := html.UnescapeString(href[1])
		w := doGET(mux, ref, nil)
		if w.Code != http.StatusOK {
			problems = append(problems, fmt.Sprintf("%s: %s answers %d", tag, ref, w.Code))
			continue
		}
		sum := sha512.Sum384(w.Body.Bytes())
		want := "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
		if got := html.UnescapeString(integ[1]); got != want {
			problems = append(problems, fmt.Sprintf("%s: integrity %q, but the %d bytes served for %s are %s", tag, got, w.Body.Len(), ref, want))
		}
	}
	return found, problems
}

// sourceLinkProblems: each stylesheet link in a template source must ask the
// registry for its integrity value.
func sourceLinkProblems(src string) (n int, problems []string) {
	for _, tag := range stylesheetLinks(src) {
		n++
		if !strings.Contains(tag, `integrity="{{.Assets.Integrity `) {
			problems = append(problems, tag+` has no integrity="{{.Assets.Integrity …}}"`)
		}
	}
	return n, problems
}

// templateSourceLinks scans every file under templates/ on disk (not a list of
// names) with sourceLinkProblems and returns the link count per file.
func templateSourceLinks(t *testing.T) map[string]int {
	t.Helper()
	counts := map[string]int{}
	err := fs.WalkDir(os.DirFS("templates"), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile("templates/" + p)
		if err != nil {
			return err
		}
		n, problems := sourceLinkProblems(string(b))
		counts[p] = n
		for _, pr := range problems {
			t.Errorf("templates/%s: %s (ADR-0059 V15)", p, pr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestV15_StylesheetLinksCarryTheSRIOfTheServedBytes(t *testing.T) {
	counts := templateSourceLinks(t)
	// The walk saw the sources the process parses (not zero files).
	if _, ok := counts["index.html"]; !ok {
		t.Fatalf("templates/index.html not among the scanned sources %v", counts)
	}
	portal := 0
	for _, p := range portalPartials(t) {
		n, ok := counts["portal/"+p.name]
		if !ok {
			t.Fatalf("portal partial %s not among the scanned sources", p.name)
		}
		portal += n
		delete(counts, "portal/"+p.name)
	}
	index := counts["index.html"]
	delete(counts, "index.html")
	// A template that links a stylesheet but is rendered by no case below is a
	// gap in this test, not a pass.
	for p, n := range counts {
		if n > 0 {
			t.Errorf("templates/%s links %d stylesheet(s) but no route below renders it: add it here", p, n)
		}
	}
	if index == 0 || portal == 0 {
		t.Fatalf("stylesheet links in the sources: index %d, portal %d; want both > 0", index, portal)
	}

	mux := staticTestMux(t)
	for _, tc := range []struct {
		path string
		want int
	}{{"/admin", index}, {"/", index}, {"/portal", portal}} {
		w := doGET(mux, tc.path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", tc.path, w.Code)
		}
		found, problems := checkStylesheetSRI(mux, w.Body.String())
		if found != tc.want {
			t.Errorf("GET %s: checked %d stylesheet links, the source has %d", tc.path, found, tc.want)
		}
		for _, p := range problems {
			t.Errorf("GET %s: %s", tc.path, p)
		}
	}
}

// TestV15_PlantedViolationsGoRed: the planted cases of V15.
func TestV15_PlantedViolationsGoRed(t *testing.T) {
	mux := staticTestMux(t)
	doc := doGET(mux, "/portal", nil).Body.String()
	tags := stylesheetLinks(doc)
	if len(tags) == 0 {
		t.Fatal("rendered /portal has no stylesheet link to plant into")
	}
	withAttr := func(v string) string {
		return strings.Replace(doc, tags[0], integrityAttrRe.ReplaceAllString(tags[0], v), 1)
	}
	served := doGET(mux, html.UnescapeString(hrefAttrRe.FindStringSubmatch(tags[0])[1]), nil).Body.Bytes()
	sum256 := sha256.Sum256(served)
	other := sha512.Sum384([]byte("not the served bytes"))

	for name, planted := range map[string]string{
		"a link without integrity":           withAttr(""),
		"a value that does not match":        withAttr(`integrity="sha384-` + base64.StdEncoding.EncodeToString(other[:]) + `"`),
		"sha256 of the right bytes":          withAttr(`integrity="sha256-` + base64.StdEncoding.EncodeToString(sum256[:]) + `"`),
		"a new link with another rel casing": doc + `<link REL=StyleSheet href="/static/x.css">`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, problems := checkStylesheetSRI(mux, planted); len(problems) == 0 {
				t.Fatal("V15 passed a planted violation")
			}
		})
	}

	t.Run("a template source with a link lacking integrity", func(t *testing.T) {
		src := `<link href="{{.Assets.URL "tokens.css"}}" rel="stylesheet">`
		if n, problems := sourceLinkProblems(src); n != 1 || len(problems) != 1 {
			t.Fatalf("the source scan found %d link(s) and %v in %q; want 1 and one problem", n, problems, src)
		}
	})
}
