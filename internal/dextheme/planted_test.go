package dextheme

// The planted cases of V1 (a)-(j) and addendum 1 (2)(8): the good set with one
// defect, and the exact set of rules it turns red. A case names more than one
// rule only where the one defect breaks two statements (the tag missing is both
// "no tag" and "no table for the version"; the contract version 0 is both "not a
// version" and "not the mark's value"; the data struct rendered whole is both
// "a whole value" in the parse tree and "ErrMsg / UsernamePrompt on the rendered
// page"; a contract version the mark does not carry, or a second mark, breaks
// both the parsed mark and its bytes).

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

type mut func(f map[string]string) bool

func del(p string) mut {
	return func(f map[string]string) bool {
		_, ok := f[p]
		delete(f, p)
		return ok
	}
}

func put(p, s string) mut {
	return func(f map[string]string) bool {
		f[p] = s
		return true
	}
}

func rep(p, old, to string) mut {
	return func(f map[string]string) bool {
		if strings.Count(f[p], old) != 1 {
			return false
		}
		f[p] = strings.Replace(f[p], old, to, 1)
		return true
	}
}

// ins puts s in a page's body, before its footer call.
func ins(page, s string) mut {
	return rep("templates/"+page, footerCall, s+footerCall)
}

func app(p, s string) mut {
	return func(f map[string]string) bool {
		_, ok := f[p]
		f[p] += s
		return ok
	}
}

type planted struct {
	name  string
	want  []string
	files []mut
	in    func(in *input)
}

const pw = "templates/password.html"

const hdr = "templates/header.html"

const css = "themes/light/dex.css"

var plantedCases = []planted{
	{"a: a required template is missing", []string{"a-files"}, []mut{del("templates/login.html")}, nil},
	{"a: an extra file in templates/", []string{"a-files"}, []mut{put("templates/extra.html", "<p>x</p>")}, nil},
	{"a: a path outside the three places", []string{"a-files"}, []mut{put("static/main.css", "body {}\n")}, nil},
	{"a: robots.txt is missing", []string{"a-files"}, []mut{del("robots.txt")}, nil},
	{"a: an .svg in themes/light/", []string{"a-ext"}, []mut{put("themes/light/logo.svg", "<svg></svg>")}, nil},
	{"a (8): HTML bytes named .png", []string{"a-magic"}, []mut{put("themes/light/favicon.png", "<html></html>")}, nil},
	{"a (8): PNG bytes named .woff2", []string{"a-magic"}, []mut{put("themes/light/font.woff2", goodPNG)}, nil},
	{"a (8): a .css that starts with <", []string{"a-magic"}, []mut{put(css, "  <style>\n.dx-body { color: red; }\n")}, nil},
	{"a (8): a .css that is not UTF-8", []string{"a-magic"}, []mut{put(css, "\xff.dx-body {}\n")}, nil},
	{"b: a sprig function (env)", []string{"b-parse"}, []mut{ins("error.html", `<p>{{ env "HOME" }}</p>`)}, nil},
	{"b: define overrides header.html", []string{"b-define"}, []mut{app(pw, `{{ define "header.html" }}`+goodHeader+`{{ end }}`)}, nil},
	{"b: call", []string{"b-call"}, []mut{ins("error.html", `{{ if false }}{{ call .ErrType }}{{ end }}`)}, nil},
	{"b: header.html calls a template", []string{"b-template"}, []mut{rep(hdr, `<main class="dx-main">`, `<main class="dx-main">{{ if false }}{{ template "footer.html" . }}{{ end }}`)}, nil},
	{"c: a field outside the data table", []string{"c-field"}, []mut{ins("error.html", `{{ if false }}{{ .Nope }}{{ end }}`)}, nil},
	{"c: error.html shows ErrMsg", []string{"c-forbidden"}, []mut{ins("error.html", `<p>{{ .ErrMsg }}</p>`)}, nil},
	{"c: password.html shows UsernamePrompt", []string{"c-forbidden"}, []mut{ins("password.html", `<p>{{ .UsernamePrompt }}</p>`)}, nil},
	{"c: a template that fails to render", []string{"c-render"}, []mut{ins("login.html", `<p>{{ index .Connectors 3 }}</p>`)}, nil},
	{"d: a literal action", []string{"d-form"}, []mut{rep(pw, `action="{{ .PostURL }}"`, `action="local"`)}, nil},
	{"d: a renamed field", []string{"d-form"}, []mut{rep(pw, `name="login"`, `name="email"`)}, nil},
	{"d: an added hidden field", []string{"d-form"}, []mut{rep(pw, `<button type="submit"`, `<input type="hidden" name="x" value="y"><button type="submit"`)}, nil},
	{"d: two forms", []string{"d-form"}, []mut{rep(pw, `</form>`, `</form><form method="post" action="{{ .PostURL }}"></form>`)}, nil},
	{"d: formaction on the button", []string{"d-override"}, []mut{rep(pw, `<button type="submit"`, `<button type="submit" formaction="local"`)}, nil},
	{"e: <script", []string{"e<script"}, []mut{ins("password.html", `<script></script>`)}, nil},
	{"e: <style", []string{"e<style"}, []mut{ins("password.html", `<style></style>`)}, nil},
	{"e: style=", []string{"estyle="}, []mut{ins("password.html", `<p style="color: red">x</p>`)}, nil},
	{"e: <iframe", []string{"e<iframe"}, []mut{ins("password.html", `<iframe></iframe>`)}, nil},
	{"e: <object", []string{"e<object"}, []mut{ins("password.html", `<object></object>`)}, nil},
	{"e: <embed", []string{"e<embed"}, []mut{ins("password.html", `<embed>`)}, nil},
	{"e: <base", []string{"e<base"}, []mut{ins("password.html", `<base>`)}, nil},
	{"e: <meta http-equiv", []string{"e<meta http-equiv"}, []mut{ins("password.html", `<meta http-equiv="refresh" content="5">`)}, nil},
	{"e: javascript:", []string{"ejavascript:"}, []mut{ins("password.html", `<p>javascript:</p>`)}, nil},
	{"e: an on...= attribute", []string{"e-on"}, []mut{ins("password.html", `<p onclick="">x</p>`)}, nil},
	{"e: an absolute URL in a template", []string{"e-abs-url"}, []mut{ins("password.html", `<p>https://example.invalid/</p>`)}, nil},
	{"e: an absolute URL in a CSS", []string{"e-abs-url"}, []mut{app(css, "/* https://example.invalid/ */\n")}, nil},
	{"e: @import", []string{"e-css-import"}, []mut{app(css, "@import \"tokens.css\";\n")}, nil},
	{"e: url( outside the directory", []string{"e-css-url"}, []mut{app(css, ".a { background: url(../favicon.png); }\n")}, nil},
	{"f: extra loginHint as an href", []string{"f-url"}, []mut{ins("password.html", `<p><a href="{{ extra "loginHint" }}">x</a></p>`)}, nil},
	{"f: url to a file outside D5's", []string{"f-url"}, []mut{ins("password.html", `<p><a href="{{ url .ReqPath "theme/missing.css" }}">x</a></p>`)}, nil},
	{"f: a <link> that is not stylesheet or icon", []string{"f-link-rel"}, []mut{rep(hdr, `rel="icon"`, `rel="preload"`)}, nil},
	{"g: no <!DOCTYPE html>", []string{"g-doctype"}, []mut{rep(hdr, "<!DOCTYPE html>\n", "")}, nil},
	{"g: lang is not ja", []string{"g-lang"}, []mut{rep(hdr, `lang="ja"`, `lang="en"`)}, nil},
	{"g: no robots noindex", []string{"g-robots"}, []mut{rep(hdr, "<meta name=\"robots\" content=\"noindex\">\n", "")}, nil},
	{"g: referrer is not no-referrer", []string{"g-referrer"}, []mut{rep(hdr, `content="no-referrer"`, `content="origin"`)}, nil},
	{"g: a heading without Japanese", []string{"g-heading"}, []mut{rep("templates/oob.html", "ログインしました", "Done")}, nil},
	{"h: tokens.css differs by 1 byte", []string{"h-copy"}, []mut{rep("themes/light/tokens.css", "#1d2330", "#1d2331")}, nil},
	{"i: a template uses an extra key outside the set", []string{"i-extra"}, []mut{ins("password.html", `<p>{{ extra "other" }}</p>`)}, nil},
	{"c: a page renders . whole", []string{"c-dot", "c-forbidden"}, []mut{ins("error.html", `<p>{{ . }}</p>`)}, nil},
	{"c: a page passes . to printf", []string{"c-dot", "c-forbidden"}, []mut{ins("error.html", `<p>{{ printf "%v" . }}</p>`)}, nil},
	{"c: a page renders $ whole", []string{"c-dot", "c-forbidden"}, []mut{ins("error.html", `<p>{{ $ }}</p>`)}, nil},
	{"c: header.html renders . whole", []string{"c-dot", "c-forbidden"}, []mut{rep(hdr, `<main class="dx-main">`, `<main class="dx-main">{{ . }}`)}, nil},
	{"c: a connector rendered whole", []string{"c-dot"}, []mut{ins("login.html", `<p>{{ range .Connectors }}{{ . }}{{ end }}</p>`)}, nil},
	{"g: a second referrer meta, upper case", []string{"g-referrer"}, []mut{rep(hdr, "<title>", "<meta name=\"Referrer\" content=\"unsafe-url\">\n<title>")}, nil},
	{"g: a second robots meta, upper case", []string{"g-robots"}, []mut{rep(hdr, "<title>", "<meta name=\"ROBOTS\" content=\"index\">\n<title>")}, nil},
	{"g: a referrerpolicy attribute", []string{"g-referrer"}, []mut{ins("password.html", `<p><a referrerpolicy="unsafe-url" href="{{ extra "appTopURL" }}">x</a></p>`)}, nil},
	{"f: a srcset attribute", []string{"f-url"}, []mut{ins("password.html", `<img srcset="favicon.png">`)}, nil},
	{"e: a CSS escape of url(", []string{"e-css-escape"}, []mut{app(css, ".a { background: u\x5c72l(favicon.png); }\n")}, nil},
	{"e: a CSS escape of @import", []string{"e-css-escape"}, []mut{app(css, "@\x5c69mport \"tokens.css\";\n")}, nil},
	// Addendum 2 (11) 3: the mark's bytes. The first two still parse to the right
	// value (g-mark is clean); only the bytes verify-auth looks for are gone.
	{"g (addendum 2): the mark's attributes in the other order", []string{"g-mark-bytes"}, []mut{rep(hdr, `<meta name="falco-ctf-dex-theme" content="1">`, `<meta content="1" name="falco-ctf-dex-theme">`)}, nil},
	{"g (addendum 2): the mark in single quotes", []string{"g-mark-bytes"}, []mut{rep(hdr, `<meta name="falco-ctf-dex-theme" content="1">`, `<meta name='falco-ctf-dex-theme' content='1'>`)}, nil},
	{"g (addendum 2): the mark twice", []string{"g-mark", "g-mark-bytes"}, []mut{rep(hdr, `<meta name="falco-ctf-dex-theme" content="1">`, `<meta name="falco-ctf-dex-theme" content="1">`+"\n"+`<meta name="falco-ctf-dex-theme" content="1">`)}, nil},
}

// plantedInputs are the cases whose defect is in the annotations, the copies or
// the version table rather than in the files.
var plantedInputs = []planted{
	{"g: the mark is not the contract version", []string{"g-mark", "g-mark-bytes"}, nil, func(in *input) {
		in.ann.contract = 2
	}},
	{"h: no source for tokens.css", []string{"h-copy"}, nil, func(in *input) {
		in.copies = map[string][]byte{}
	}},
	{"i: the CSP differs by one word", []string{"i-csp"}, nil, func(in *input) {
		in.ann.csp = []string{strings.Replace(cspParts[0], "img-src 'self'", "img-src *", 1), cspParts[1]}
	}},
	{"i: the CSP has two dnsSuffix slots", []string{"i-csp"}, nil, func(in *input) {
		in.ann.csp = []string{cspParts[0], "", cspParts[1]}
	}},
	{"i: the key -> path table lacks a row", []string{"i-paths"}, nil, func(in *input) {
		delete(in.ann.paths, keyOf("robots.txt"))
	}},
	{"i: the key -> path table names a missing file", []string{"i-paths"}, nil, func(in *input) {
		in.ann.paths["extra.css"] = "themes/light/extra.css"
	}},
	{"i: a key that is not a ConfigMap key", []string{"i-paths"}, nil, func(in *input) {
		delete(in.ann.paths, keyOf("robots.txt"))
		in.ann.paths["robots/txt"] = "robots.txt"
	}},
	{"i: sha256 is not the content's", []string{"i-sha"}, nil, func(in *input) {
		in.ann.sha256 = strings.Repeat("0", 64)
	}},
	{"i: the extra keys lack loginHint", []string{"i-extra"}, nil, func(in *input) {
		in.ann.extra = []string{"appTopURL", "appLoginURL"}
	}},
	{"i (2): no digest", []string{"i-image"}, nil, func(in *input) {
		in.ann.digest = ""
	}},
	{"i (2): a digest of 63 hex digits", []string{"i-image"}, nil, func(in *input) {
		in.ann.digest = in.ann.digest[:len(in.ann.digest)-1]
	}},
	{"i (2): an upper-case digest", []string{"i-image"}, nil, func(in *input) {
		in.ann.digest = strings.ToUpper(strings.TrimPrefix(in.ann.digest, "sha256:"))
		in.ann.digest = "sha256:" + in.ann.digest
	}},
	{"i (2) and j: no tag", []string{"i-image", "j-table"}, nil, func(in *input) {
		in.ann.tag = ""
	}},
	{"i and g: contract version 0", []string{"i-contract", "g-mark", "g-mark-bytes"}, nil, func(in *input) {
		in.ann.contract = 0
	}},
	{"j: a version without a table", []string{"j-table"}, nil, func(in *input) {
		in.ann.chart = "0.24.1"
	}},
	{"j: a table without a form table for a page", []string{"j-table"}, nil, func(in *input) {
		v := dexVersions[0]
		v.pages = slices.Clone(v.pages)
		v.pages[1].forms = nil
		in.versions = []dexVersion{v}
	}},
	{"j: a first line without the commit", []string{"j-source"}, nil, func(in *input) {
		v := dexVersions[0]
		v.source = "dexidp/dex v2.44.0 2dce750"
		in.versions = []dexVersion{v}
	}},
	{"j: a first line of another tag", []string{"j-source"}, nil, func(in *input) {
		v := dexVersions[0]
		v.source = strings.Replace(v.source, "v2.44.0", "v2.43.0", 1)
		in.versions = []dexVersion{v}
	}},
}

func TestADR0061_V1_PlantedCasesAreCaught(t *testing.T) {
	covered := map[string]bool{}
	for _, c := range append(slices.Clone(plantedCases), plantedInputs...) {
		t.Run(c.name, func(t *testing.T) {
			f := goodFiles()
			for i, m := range c.files {
				if !m(f) {
					t.Fatalf("edit %d does not apply to the good set", i)
				}
			}
			in := themeInput(f)
			if c.in != nil {
				c.in(&in)
			}
			r := checkTheme(in)
			if got, want := r.rules(), slices.Sorted(slices.Values(c.want)); !slices.Equal(got, want) {
				t.Fatalf("rules %v, want exactly %v: %+v", got, want, r.list)
			}
		})
		for _, w := range c.want {
			covered[w] = true
		}
	}
	for _, rule := range allRules {
		if !covered[rule] {
			t.Errorf("rule %s has no planted case", rule)
		}
	}
	for _, w := range slices.Sorted(maps.Keys(covered)) {
		if !slices.Contains(allRules, w) {
			t.Errorf("a planted case names %s, which is not a rule", w)
		}
	}
}
