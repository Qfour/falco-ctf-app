package dextheme

// V1 (b)-(g) on the templates: each is parsed alone (functions, define / block,
// the parse tree's calls and field references), then the 9 as one set are
// rendered with struct values built from the version's data table, and each
// rendered page is read with golang.org/x/net/html.

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"text/template/parse"

	"golang.org/x/net/html"
)

type fieldKind int

const (
	kString fieldKind = iota
	kBool
	kStrings
	kConnectors
	kURL
)

const kUnknown fieldKind = -1

// fieldSet is the fields a value has; nil is a value the table does not type.
type fieldSet map[string]fieldKind

// connector is dex's connectorInfo (server/templates.go).
type connector struct {
	ID   string
	Name string
	URL  template.URL
	Type string
}

var connectorFields = fieldSet{"ID": kString, "Name": kString, "URL": kURL, "Type": kString}

// stubs are the only functions V1 (b) lets a template call. They render a
// value checkPage can trace back to its expression.
var stubs = template.FuncMap{"url": stubURL, "extra": stubExtra}

func stubURL(reqPath, asset string) string {
	if reqPath != "dexfield-ReqPath" {
		return "bad-reqpath"
	}
	return "url-of/" + asset
}

func stubExtra(key string) string {
	return "extra-of/" + key
}

func fieldsOf(data []dexField) fieldSet {
	fs := fieldSet{}
	for _, f := range data {
		fs[f.name] = f.kind
	}
	return fs
}

// rootFields is the data a template runs with: its own table, and for
// header.html and footer.html (called with . by every page) the fields every page
// has.
func rootFields(v *dexVersion, name string) fieldSet {
	if p := v.page(name); p != nil {
		return fieldsOf(p.data)
	}
	var common fieldSet
	for _, p := range v.pages {
		fs := fieldsOf(p.data)
		if common == nil {
			common = fs
			continue
		}
		for k := range common {
			if _, ok := fs[k]; !ok {
				delete(common, k)
			}
		}
	}
	return common
}

func checkTemplates(r *report, files map[string][]byte, a annotations, ver *dexVersion) {
	set := template.New("").Funcs(stubs)
	used := map[string]bool{}
	complete := true
	for _, n := range templateNames {
		src, ok := files["templates/"+n]
		if !ok {
			complete = false
			continue
		}
		checkTemplateBytes(r, n, src)
		t, err := template.New(n).Funcs(stubs).Parse(string(src))
		if err == nil {
			_, err = set.New(n).Parse(string(src))
		}
		if err != nil {
			r.add("b-parse", n, "%v", err)
			complete = false
			continue
		}
		r.st.templates++
		for _, x := range t.Templates() {
			if x.Name() != n {
				r.add("b-define", n, "defines %q (define / block)", x.Name())
			}
		}
		if ver != nil && t.Tree != nil {
			w := &tmplWalk{r: r, file: n, page: slices.Contains(pageNames, n), used: used}
			root := rootFields(ver, n)
			w.node(t.Tree.Root, root, map[string]fieldSet{"$": root})
		}
	}
	r.st.extras = len(used)
	for k := range used {
		if !slices.Contains(a.extra, k) {
			r.add("i-extra", k, "a template uses extra %q, which the annotation does not list", k)
		}
	}
	if !complete || ver == nil {
		return
	}
	for _, n := range pageNames {
		p := ver.page(n)
		for _, data := range variants(p.data) {
			var buf bytes.Buffer
			if err := set.ExecuteTemplate(&buf, n, data); err != nil {
				r.add("c-render", n, "%v", err)
				break
			}
			r.st.pages++
			// V1 (c) without the walk: the rendered page does not hold the value of the
			// field it does not show, however a template reached it (header.html too).
			if f := forbiddenFields[n]; f != "" && bytes.Contains(buf.Bytes(), []byte("dexfield-"+f)) {
				r.add("c-forbidden", n, "the rendered page shows %s", f)
			}
			checkPage(r, n, buf.Bytes(), files, a, p.forms)
		}
	}
}

// V1 (e), the template half, on the source bytes.
func checkTemplateBytes(r *report, file string, src []byte) {
	low := bytes.ToLower(src)
	for _, b := range bannedBytes {
		if bytes.Contains(low, []byte(b)) {
			r.add("e"+b, file, "%s in the template", b)
		}
	}
	if onAttr.Match(low) {
		r.add("e-on", file, "an on...= attribute")
	}
	if absURL.Match(src) {
		r.add("e-abs-url", file, "an absolute URL literal")
	}
}

// tmplWalk walks one template's parse tree: V1 (b)'s call and template rules and
// V1 (c)'s field references, and it collects the extra keys.
type tmplWalk struct {
	r    *report
	file string
	page bool
	used map[string]bool
}

func (w *tmplWalk) node(n parse.Node, dot fieldSet, vars map[string]fieldSet) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			w.node(c, dot, vars)
		}
	case *parse.TextNode, *parse.CommentNode, *parse.BreakNode, *parse.ContinueNode:
	case *parse.ActionNode:
		k := w.pipe(n.Pipe, dot, vars, len(n.Pipe.Decl) == 0)
		for _, d := range n.Pipe.Decl {
			vars[d.Ident[0]] = valueFields(k)
		}
	case *parse.IfNode:
		w.pipe(n.Pipe, dot, vars, false)
		w.node(n.List, dot, maps.Clone(vars))
		w.node(n.ElseList, dot, maps.Clone(vars))
	case *parse.WithNode:
		inner := valueFields(w.pipe(n.Pipe, dot, vars, false))
		w.node(n.List, inner, declare(vars, n.Pipe, nil, inner))
		w.node(n.ElseList, dot, maps.Clone(vars))
	case *parse.RangeNode:
		elem := elemFields(w.pipe(n.Pipe, dot, vars, false))
		w.node(n.List, elem, declare(vars, n.Pipe, fieldSet{}, elem))
		w.node(n.ElseList, dot, maps.Clone(vars))
	case *parse.TemplateNode:
		dotArg := n.Pipe != nil && len(n.Pipe.Cmds) == 1 && len(n.Pipe.Cmds[0].Args) == 1
		if dotArg {
			_, dotArg = n.Pipe.Cmds[0].Args[0].(*parse.DotNode)
		}
		if !w.page || (n.Name != "header.html" && n.Name != "footer.html") || !dotArg {
			w.r.add("b-template", w.file, "{{template %q}}: only a page calls header.html and footer.html, with .", n.Name)
		}
	default:
		w.r.add("c-field", w.file, "a %T is not checked", n)
	}
}

// declare binds a range's or with's variables: one is the element (or value),
// two are the index and the element.
func declare(vars map[string]fieldSet, p *parse.PipeNode, index, elem fieldSet) map[string]fieldSet {
	inner := maps.Clone(vars)
	switch len(p.Decl) {
	case 1:
		inner[p.Decl[0].Ident[0]] = elem
	case 2:
		inner[p.Decl[0].Ident[0]] = index
		inner[p.Decl[1].Ident[0]] = elem
	}
	return inner
}

// valueFields is the fields of a field's value: none for a string, a bool or a
// list of strings; a list of connectors is a value the walk does not type, so
// rendering it whole is red (whole).
func valueFields(k fieldKind) fieldSet {
	if k == kUnknown || k == kConnectors {
		return nil
	}
	return fieldSet{}
}

func elemFields(k fieldKind) fieldSet {
	switch k {
	case kConnectors:
		return connectorFields
	case kStrings:
		return fieldSet{}
	}
	return nil
}

// pipe checks a pipeline's arguments and returns the kind of its value when it is
// one field. output is a pipeline whose value is written (an action without a
// variable declaration). An argument is consumed when it is a function's
// argument, the first value of a pipeline with more commands, or the value an
// action writes.
func (w *tmplWalk) pipe(p *parse.PipeNode, dot fieldSet, vars map[string]fieldSet, output bool) fieldKind {
	if p == nil {
		return kUnknown
	}
	for ci, c := range p.Cmds {
		for i, a := range c.Args {
			consumed := i > 0 || (ci == 0 && (output || len(p.Cmds) > 1))
			w.arg(a, c, i, dot, vars, consumed)
		}
	}
	if len(p.Cmds) == 1 && len(p.Cmds[0].Args) == 1 {
		switch a := p.Cmds[0].Args[0].(type) {
		case *parse.FieldNode:
			if k, ok := dot[a.Ident[0]]; ok && len(a.Ident) == 1 {
				return k
			}
		case *parse.VariableNode:
			if k, ok := vars[a.Ident[0]][a.Ident[len(a.Ident)-1]]; ok && len(a.Ident) == 2 {
				return k
			}
		}
	}
	return kUnknown
}

func (w *tmplWalk) arg(a parse.Node, c *parse.CommandNode, i int, dot fieldSet, vars map[string]fieldSet, consumed bool) {
	switch a := a.(type) {
	case *parse.FieldNode:
		w.field(a.Ident, dot)
	case *parse.DotNode:
		if consumed {
			w.whole(".", dot)
		}
	case *parse.VariableNode:
		if len(a.Ident) > 1 {
			w.field(a.Ident[1:], vars[a.Ident[0]])
		} else if consumed {
			w.whole(a.Ident[0], vars[a.Ident[0]])
		}
	case *parse.IdentifierNode:
		switch a.Ident {
		case "call":
			w.r.add("b-call", w.file, "call")
		case "extra":
			if s, ok := c.Args[len(c.Args)-1].(*parse.StringNode); ok && i == 0 && len(c.Args) == 2 {
				w.used[s.Text] = true
				return
			}
			w.r.add("i-extra", w.file, "extra takes one string literal: %s", c)
		}
	case *parse.PipeNode:
		w.pipe(a, dot, vars, true)
	case *parse.ChainNode:
		w.r.add("c-field", w.file, "a field of a parenthesised value is not checked: %s", a)
	}
}

// field is V1 (c): a reference is a field of the version's data table, and
// error.html / password.html do not show ErrMsg / UsernamePrompt.
func (w *tmplWalk) field(idents []string, set fieldSet) {
	w.r.st.refs++
	name := idents[0]
	if forbiddenFields[w.file] == name {
		w.r.add("c-forbidden", w.file, ".%s is not shown", name)
	}
	if _, ok := set[name]; !ok || len(idents) > 1 {
		w.r.add("c-field", w.file, ".%s is not a field of dex's data here", strings.Join(idents, "."))
	}
}

// forbiddenFields is V1 (c)'s field per page that the page does not show.
var forbiddenFields = map[string]string{"error.html": "ErrMsg", "password.html": "UsernamePrompt"}

// whole is a dot or a variable that is written or passed on as a value. It is
// red unless the value is one field's (a string, a bool, a list of strings):
// the data struct, a connector and an untyped value render every field they
// hold, ErrMsg and UsernamePrompt included.
func (w *tmplWalk) whole(name string, set fieldSet) {
	if set == nil || len(set) > 0 {
		w.r.add("c-dot", w.file, "%s is rendered or passed on whole (the data struct, a connector or an untyped value)", name)
		return
	}
	w.r.st.refs++
}

// variants are V1 (c)'s cases, built from the table: every field set, then each
// bool true, each optional string empty, each optional list with 0 and 2 items.
func variants(fields []dexField) []any {
	sf := make([]reflect.StructField, len(fields))
	for i, f := range fields {
		sf[i] = reflect.StructField{Name: f.name, Type: reflect.TypeOf(sample(f, 1))}
	}
	typ := reflect.StructOf(sf)
	base := reflect.New(typ).Elem()
	for i, f := range fields {
		base.Field(i).Set(reflect.ValueOf(sample(f, 1)))
	}
	out := []any{base.Interface()}
	for i, f := range fields {
		var alts []any
		switch {
		case f.kind == kBool:
			alts = []any{true}
		case f.opt && f.kind == kString:
			alts = []any{""}
		case f.opt:
			alts = []any{sample(f, 0), sample(f, 2)}
		}
		for _, alt := range alts {
			v := reflect.New(typ).Elem()
			v.Set(base)
			v.Field(i).Set(reflect.ValueOf(alt))
			out = append(out, v.Interface())
		}
	}
	return out
}

func sample(f dexField, n int) any {
	switch f.kind {
	case kBool:
		return false
	case kURL:
		return template.URL("dexfield-" + f.name)
	case kStrings:
		s := []string{}
		for i := range n {
			s = append(s, fmt.Sprintf("dexfield-%s-%d", f.name, i))
		}
		return s
	case kConnectors:
		c := []connector{}
		for i := range n {
			c = append(c, connector{fmt.Sprintf("c%d", i), fmt.Sprintf("dexfield-Name-%d", i), template.URL(fmt.Sprintf("connector-url-%d", i)), "local"})
		}
		return c
	}
	return "dexfield-" + f.name
}

type form struct {
	method   string
	action   string
	controls []string
}

func (f *form) sig() string {
	return "method=" + f.method + " action=" + f.action + " controls=" + strings.Join(slices.Sorted(slices.Values(f.controls)), " | ")
}

func control(name string, at map[string]string) string {
	switch name {
	case "input":
		typ := strings.ToLower(at["type"])
		if typ == "" {
			typ = "text"
		}
		s := "input name=" + at["name"] + " type=" + typ
		if typ == "hidden" {
			s += " value=" + at["value"]
		}
		return s
	case "button":
		return "button name=" + at["name"] + " value=" + at["value"]
	}
	return name + " name=" + at["name"]
}

var bannedElems = []string{"script", "style", "iframe", "object", "embed", "base"}

var overrideAttrs = []string{"form", "formaction", "formenctype", "formmethod", "formtarget"}

// urlAttrNames are the attributes that carry a URL, after a data- prefix and a
// namespace prefix are dropped: html/template's URL and srcset attributes and the
// HTML ones it does not list. A name with src, uri or url in it counts too (the
// html/template heuristic).
var urlAttrNames = []string{"action", "archive", "background", "cite", "classid", "codebase", "data", "formaction", "href",
	"icon", "imagesrcset", "itemid", "itemtype", "longdesc", "manifest", "ping", "poster", "profile", "src", "srcset", "usemap", "xmlns"}

func urlAttr(key string) bool {
	k := strings.TrimPrefix(key, "data-")
	if i := strings.IndexByte(k, ':'); i >= 0 {
		k = k[i+1:]
	}
	return slices.Contains(urlAttrNames, k) || strings.Contains(k, "src") || strings.Contains(k, "uri") || strings.Contains(k, "url")
}

// urlAllowed is V1 (f)'s closed set of href / src values, as the stubs render them.
func urlAllowed(page, v string, files map[string][]byte) bool {
	switch {
	case v == "extra-of/appTopURL", v == "extra-of/appLoginURL":
		return true
	case strings.HasPrefix(v, "url-of/theme/"):
		_, ok := files["themes/light/"+strings.TrimPrefix(v, "url-of/theme/")]
		return ok
	case page == "login.html" && strings.HasPrefix(v, "connector-url-"):
		return true
	}
	return page == "password.html" && v == "dexfield-BackLink"
}

// checkPage reads one rendered page: V1 (d) forms, (e) elements and attributes,
// (f) URLs and links, (g) the required parts.
func checkPage(r *report, page string, out []byte, files map[string][]byte, a annotations, wantForms []string) {
	if !bytes.HasPrefix(out, []byte("<!DOCTYPE html>")) {
		r.add("g-doctype", page, "the page does not start with <!DOCTYPE html>")
	}
	var forms []*form
	var cur *form
	var heading *strings.Builder
	japanese := false
	var langs []string
	meta := map[string][]string{}
	z := html.NewTokenizer(bytes.NewReader(out))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() != io.EOF {
				r.add("c-render", page, "html: %v", z.Err())
			}
			break
		}
		tok := z.Token()
		switch tt {
		case html.TextToken:
			if heading != nil {
				heading.WriteString(tok.Data)
			}
		case html.EndTagToken:
			switch tok.Data {
			case "form":
				cur = nil
			case "h1", "h2", "h3", "h4", "h5", "h6":
				japanese = japanese || (heading != nil && hasJapanese(heading.String()))
				heading = nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			at := map[string]string{}
			for _, x := range tok.Attr {
				at[x.Key] = x.Val
				switch {
				case x.Key == "style":
					r.add("estyle=", page, "a style attribute")
				case strings.HasPrefix(x.Key, "on"):
					r.add("e-on", page, "an %s attribute", x.Key)
				case slices.Contains(overrideAttrs, x.Key):
					r.add("d-override", page, "a %s attribute overrides the form", x.Key)
				case x.Key == "referrerpolicy":
					r.add("g-referrer", page, "a referrerpolicy attribute (the page's policy is the one meta)")
				}
				if strings.Contains(strings.ToLower(x.Val), "javascript:") {
					r.add("ejavascript:", page, "javascript: in %s", x.Key)
				}
				switch {
				case x.Key == "href" || x.Key == "src":
					r.st.urls++
					if !urlAllowed(page, x.Val, files) {
						r.add("f-url", page, "%s=%q is outside V1 (f)'s set", x.Key, x.Val)
					}
				case x.Key != "action" && !slices.Contains(overrideAttrs, x.Key) && urlAttr(x.Key):
					r.add("f-url", page, "%s carries a URL; only href and src may (V1 (f))", x.Key)
				}
			}
			if slices.Contains(bannedElems, tok.Data) {
				r.add("e<"+tok.Data, page, "a <%s> element", tok.Data)
			}
			switch tok.Data {
			case "meta":
				if _, ok := at["http-equiv"]; ok {
					r.add("e<meta http-equiv", page, "a <meta http-equiv>")
				}
				if n, ok := at["name"]; ok {
					n = strings.ToLower(n)
					meta[n] = append(meta[n], at["content"])
				}
			case "html":
				langs = append(langs, at["lang"])
			case "link":
				if rel := at["rel"]; rel != "stylesheet" && rel != "icon" {
					r.add("f-link-rel", page, "<link rel=%q>", rel)
				}
			case "h1", "h2", "h3", "h4", "h5", "h6":
				heading = &strings.Builder{}
			case "form":
				cur = &form{method: strings.ToLower(at["method"]), action: at["action"]}
				forms = append(forms, cur)
			case "input", "button", "select", "textarea":
				if cur != nil {
					cur.controls = append(cur.controls, control(tok.Data, at))
				}
			}
		}
	}
	if !slices.Equal(langs, []string{"ja"}) {
		r.add("g-lang", page, "<html lang> is %q, not one ja", langs)
	}
	if !slices.Equal(meta["robots"], []string{"noindex"}) {
		r.add("g-robots", page, "<meta name=robots> is %q", meta["robots"])
	}
	if !slices.Equal(meta["referrer"], []string{"no-referrer"}) {
		r.add("g-referrer", page, "<meta name=referrer> is %q", meta["referrer"])
	}
	if !slices.Equal(meta[themeMark], []string{strconv.Itoa(a.contract)}) {
		r.add("g-mark", page, "the theme mark is %q, the contract version %d", meta[themeMark], a.contract)
	}
	if !japanese {
		r.add("g-heading", page, "no heading with Japanese text")
	}
	got := []string{}
	for _, f := range forms {
		got = append(got, f.sig())
	}
	r.st.forms += len(forms)
	if want := slices.Sorted(slices.Values(wantForms)); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		r.add("d-form", page, "forms %q, the version's form table %q", got, want)
	}
}
