// Package dextheme holds ADR-0061 V1: the static checks of the parts of the dex
// login screen (templates/, themes/light/ and robots.txt, as dex reads them from
// frontend.dir) and of charts/dex-theme's annotations after decoding. It has test
// files only (D16 T3a), so no production binary can link it (the rule of
// internal/apispec/ingressparity; it is also an entry of
// internal/apispec/testdata/test-only-deps.txt). T3a runs checkTheme on the good
// set and the planted cases of this package. T3b adds the test that runs the same
// checkTheme on charts/dex-theme's files with the annotations its parser decodes,
// and the rules that need the rendered chart (the ConfigMap's keys, data and
// binaryData, its 512 KiB, the LICENSE outside it, helm missing = fail).
package dextheme

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// input is what checkTheme reads. fsys is rooted at frontend.dir. copies maps a
// path of fsys to the bytes it must be a copy of (V1 (h)). versions is the table
// of dex versions (dex_versions_test.go).
type input struct {
	fsys     fs.FS
	ann      annotations
	copies   map[string][]byte
	versions []dexVersion
}

// annotations is Chart.yaml's annotations after decoding (D5 (i)-(vi)); their
// names and encoding are T3b's. paths is the ConfigMap key -> path table, sha256
// the lowercase hex of contentSHA256, chart / tag / digest the dex chart
// version, image tag and image digest the theme was checked with (addendum 1
// (2)), csp E2's value split at its dnsSuffix slots, extra the extra keys and
// contract the theme's contract version.
type annotations struct {
	paths    map[string]string
	sha256   string
	chart    string
	tag      string
	digest   string
	csp      []string
	extra    []string
	contract int
}

type violation struct {
	rule   string
	file   string
	detail string
}

// stats counts what the checks extracted, so that a test can tell a clean theme
// from a check that read nothing.
type stats struct {
	files     int
	templates int
	pages     int
	forms     int
	urls      int
	refs      int
	extras    int
}

type report struct {
	list []violation
	seen map[string]bool
	st   stats
}

func (r *report) add(rule, file, format string, args ...any) {
	k := rule + "\x00" + file
	if r.seen[k] {
		return
	}
	r.seen[k] = true
	r.list = append(r.list, violation{rule, file, fmt.Sprintf(format, args...)})
}

func (r *report) rules() []string {
	set := map[string]bool{}
	for _, v := range r.list {
		set[v.rule] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// templateNames are D5's 9 templates: dex's 7 required ones (pageNames) and the
// two the pages call.
var templateNames = []string{"approval.html", "login.html", "password.html", "oob.html", "error.html", "device.html", "device_success.html", "header.html", "footer.html"}

var pageNames = templateNames[:7]

var themeExts = []string{".css", ".png", ".woff2"}

// cspParts is D7's Content-Security-Policy split at its one dnsSuffix slot.
var cspParts = []string{"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self' https://*.", "; frame-ancestors 'none'; base-uri 'none'"}

// extraKeys is D5 (v)'s closed set, sorted.
var extraKeys = []string{"appLoginURL", "appTopURL", "loginHint"}

// bannedBytes are V1 (e)'s literals in a template (any case). Each is a rule of
// its own, "e" + the literal; the rendered page's elements and attributes map to
// the same rule.
var bannedBytes = []string{"<script", "<style", "style=", "<iframe", "<object", "<embed", "<base", "<meta http-equiv", "javascript:"}

var absURL = regexp.MustCompile(`(?i)https?:|//`)

var onAttr = regexp.MustCompile(`(?i)[\s"'/]on[a-z]+\s*=`)

var cssURL = regexp.MustCompile(`(?i)url\(\s*['"]?([^'")\s]*)`)

var configMapKey = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)

var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var sourceLine = regexp.MustCompile(`^dexidp/dex (v[0-9]+\.[0-9]+\.[0-9]+) [0-9a-f]{40}$`)

// allRules is every rule checkTheme can return; the planted cases must produce
// each one at least once.
var allRules = append([]string{"a-files", "a-ext", "a-magic", "b-parse", "b-define", "b-call", "b-template",
	"c-field", "c-forbidden", "c-dot", "c-render", "d-form", "d-override", "e-on", "e-abs-url", "e-css-import", "e-css-url", "e-css-escape",
	"f-url", "f-link-rel", "g-doctype", "g-lang", "g-robots", "g-referrer", "g-mark", "g-mark-bytes", "g-heading", "h-copy",
	"i-csp", "i-paths", "i-sha", "i-extra", "i-image", "i-contract", "j-table", "j-source"}, eRules()...)

func eRules() []string {
	var out []string
	for _, b := range bannedBytes {
		out = append(out, "e"+b)
	}
	return out
}

func checkTheme(in input) *report {
	r := &report{seen: map[string]bool{}}
	files := readFiles(r, in.fsys)
	checkFileSet(r, files)
	checkFirstBytes(r, files)
	checkCSS(r, files)
	checkCopies(r, files, in.copies)
	checkMarkBytes(r, files, in.ann)
	checkAnnotations(r, in.ann, files)
	ver := findVersion(r, in.ann, in.versions)
	checkTemplates(r, files, in.ann, ver)
	return r
}

func readFiles(r *report, fsys fs.FS) map[string][]byte {
	files := map[string][]byte{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			r.add("a-files", p, "not a regular file (%v)", d.Type())
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		files[p] = b
		return err
	})
	if err != nil {
		r.add("a-files", ".", "walk: %v", err)
	}
	r.st.files = len(files)
	return files
}

// V1 (a): templates/ is the 9, themes/light/ has {.css, .png, .woff2}, robots.txt
// is there, and there is no other path.
func checkFileSet(r *report, files map[string][]byte) {
	for _, n := range append(templateNames, "robots.txt") {
		p := n
		if n != "robots.txt" {
			p = "templates/" + n
		}
		if _, ok := files[p]; !ok {
			r.add("a-files", p, "missing")
		}
	}
	for p := range files {
		dir, name := path.Split(p)
		switch {
		case p == "robots.txt", dir == "templates/" && slices.Contains(templateNames, name):
		case dir == "themes/light/":
			if !slices.Contains(themeExts, path.Ext(name)) {
				r.add("a-ext", p, "extension outside {.css, .png, .woff2}")
			}
		default:
			r.add("a-files", p, "outside templates/ (the 9), themes/light/ and robots.txt")
		}
	}
}

// Addendum 1 (8): the first bytes of a theme file are what its extension says.
func checkFirstBytes(r *report, files map[string][]byte) {
	for p, b := range files {
		if !strings.HasPrefix(p, "themes/light/") {
			continue
		}
		ok := true
		switch path.Ext(p) {
		case ".png":
			ok = bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
		case ".woff2":
			ok = bytes.HasPrefix(b, []byte("wOF2"))
		case ".css":
			lead := bytes.TrimLeftFunc(b, func(c rune) bool { return unicode.IsSpace(c) || c == 0xFEFF })
			ok = utf8.Valid(b) && !bytes.HasPrefix(lead, []byte("<"))
		}
		if !ok {
			r.add("a-magic", p, "the first bytes are not those of a %s file", path.Ext(p))
		}
	}
}

// V1 (e), the CSS half: no absolute URL, no @import, no url( outside the
// directory, and no backslash at all (a CSS escape such as u\72l( or @\69mport
// would hide the other three from a textual check; the escapes are not decoded).
func checkCSS(r *report, files map[string][]byte) {
	for p, b := range files {
		if path.Ext(p) != ".css" {
			continue
		}
		if bytes.IndexByte(b, 0x5C) >= 0 {
			r.add("e-css-escape", p, "a backslash (a CSS escape)")
		}
		if absURL.Match(b) {
			r.add("e-abs-url", p, "an absolute URL literal")
		}
		if bytes.Contains(bytes.ToLower(b), []byte("@import")) {
			r.add("e-css-import", p, "@import")
		}
		for _, m := range cssURL.FindAllSubmatch(b, -1) {
			if v := string(m[1]); v == "" || strings.ContainsAny(v, `/\:`) || strings.HasPrefix(v, "..") {
				r.add("e-css-url", p, "url(%s) is not a file of themes/light/", v)
			}
		}
	}
}

// V1 (h): tokens.css (and any other copy T3b names) is a byte copy of its source.
func checkCopies(r *report, files map[string][]byte, copies map[string][]byte) {
	if _, ok := copies["themes/light/tokens.css"]; !ok {
		r.add("h-copy", "themes/light/tokens.css", "no source to compare with (D5: a byte copy of the app's tokens.css)")
	}
	for p, want := range copies {
		if got, ok := files[p]; !ok || !bytes.Equal(got, want) {
			r.add("h-copy", p, "not a byte copy of its source")
		}
	}
}

// V1 (g), addendum 2 (3) and (11) 3: platform's verify-auth finds the theme mark
// by its bytes, not by parsing HTML, so header.html's source holds the mark as
// exactly these bytes (name before content, double quotes, the contract version
// in decimal), once. The parsed value is g-mark, on every rendered page.
func checkMarkBytes(r *report, files map[string][]byte, a annotations) {
	src, ok := files["templates/header.html"]
	if !ok {
		return // a-files
	}
	mark := fmt.Sprintf(`<meta name="%s" content="%d">`, themeMark, a.contract)
	if n := bytes.Count(src, []byte(mark)); n != 1 {
		r.add("g-mark-bytes", "templates/header.html", "%s occurs %d times, want exactly once", mark, n)
	}
}

// V1 (i) without the rendered chart, and addendum 1 (2).
func checkAnnotations(r *report, a annotations, files map[string][]byte) {
	if !slices.Equal(a.csp, cspParts) {
		r.add("i-csp", "Chart.yaml", "the CSP is not D7's value with one dnsSuffix slot: %q", a.csp)
	}
	named := map[string]bool{}
	for k, p := range a.paths {
		if !configMapKey.MatchString(k) || k == "." || strings.HasPrefix(k, "..") {
			r.add("i-paths", k, "not a ConfigMap key")
		}
		if _, ok := files[p]; !ok || named[p] {
			r.add("i-paths", p, "the key -> path table names a path that is not a file, or names it twice")
		}
		named[p] = true
	}
	for p := range files {
		if !named[p] {
			r.add("i-paths", p, "a file the key -> path table does not name")
		}
	}
	if got := contentSHA256(files); a.sha256 != got {
		r.add("i-sha", "Chart.yaml", "sha256 %q is not the content's, %s", a.sha256, got)
	}
	if !slices.Equal(slices.Sorted(slices.Values(a.extra)), extraKeys) {
		r.add("i-extra", "Chart.yaml", "the extra keys %q are not %q", a.extra, extraKeys)
	}
	if a.tag == "" || !digestForm.MatchString(a.digest) {
		r.add("i-image", "Chart.yaml", "image tag %q and digest %q: both, the digest sha256:<64 lowercase hex>", a.tag, a.digest)
	}
	if a.contract < 1 {
		r.add("i-contract", "Chart.yaml", "contract version %d", a.contract)
	}
}

// contentSHA256 is D5 (ii): the files in path order, each as its path, NUL, its
// length in decimal, NUL and its bytes (the lengths keep two contents from
// hashing alike by moving bytes between a path and its neighbour).
func contentSHA256(files map[string][]byte) string {
	h := sha256.New()
	for _, p := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(h, "%s\x00%d\x00", p, len(files[p]))
		h.Write(files[p])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// V1 (j): the annotation's dex version has a data table and a form table, and the
// table's first line names its source.
func findVersion(r *report, a annotations, versions []dexVersion) *dexVersion {
	for i := range versions {
		v := &versions[i]
		if v.chart != a.chart || v.image != a.tag {
			continue
		}
		if m := sourceLine.FindStringSubmatch(v.source); m == nil || m[1] != v.image {
			r.add("j-source", v.image, "the first line is not dexidp/dex %s <commit>: %q", v.image, v.source)
		}
		for _, n := range pageNames {
			if p := v.page(n); p == nil || len(p.data) == 0 || p.forms == nil {
				r.add("j-table", n, "dex %s has no data table and form table for %s", v.image, n)
				return nil
			}
		}
		return v
	}
	r.add("j-table", "Chart.yaml", "no table for dex chart %q, image %q", a.chart, a.tag)
	return nil
}

func hasJapanese(s string) bool {
	for _, c := range s {
		if unicode.In(c, unicode.Han, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}
