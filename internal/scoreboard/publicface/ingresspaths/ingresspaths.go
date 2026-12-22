// Package ingresspaths is the Go copy of the public Ingress's paths and the one
// function that splits a request path by them (ADR-0059 D6, D11, V7 (d); the
// ADR names the table publicface.IngressPaths, addendum 2 moves it here). The
// canonical list is charts/scoreboard/templates/ingress-public.yaml.
//
// The package holds one table and one pure function, imports nothing but path
// and strings, and has no func init, no method and no package variable that
// calls a function (internal/apispec/ingressparity/publicpaths_test.go checks
// its shape, the table against the chart's render, and the function against
// ingressparity's Ingress matcher). The e2e harness reads it without importing
// publicface (whose only importer is cmd/scoreboard's main.go, V3 (d)) and
// without an import cycle through internal/apispec. publicface does not import
// it, so it is outside the public mode's D1 closure.
package ingresspaths

import (
	"path"
	"strings"
)

// IngressPath is one path of the public Ingress: the path and its k8s pathType
// ("Exact" or "Prefix").
type IngressPath struct {
	Path     string
	PathType string
}

// Paths is the public Ingress's paths: `/static/` Prefix from S5 and `/` Exact
// from S6b-3, in the chart's order. A path goes here in the same change that
// makes the public mode serve it and the chart route it (otherwise the
// portal's CSS, or the page, is a 404).
var Paths = []IngressPath{{Path: "/static/", PathType: "Prefix"}, {Path: "/", PathType: "Exact"}}

// RoutesToPublic reports whether table sends the request path p to the public
// face; every other path goes to the scoreboard. It judges path.Clean("/"+p),
// the path the e2e proxy's refusal judges too. Exact is string equality. Prefix
// is k8s's element-wise match that ignores one trailing "/" of the declared
// path, so Prefix "/static/" takes "/static" and "/static/a" but not
// "/staticx". Prefix "/" (a catch-all) and any other pathType match nothing.
func RoutesToPublic(table []IngressPath, p string) bool {
	c := path.Clean("/" + p)
	for _, e := range table {
		np := strings.TrimSuffix(e.Path, "/")
		switch {
		case e.PathType == "Exact" && c == e.Path:
			return true
		case e.PathType == "Prefix" && np != "" && (c == np || strings.HasPrefix(c, np+"/")):
			return true
		}
	}
	return false
}
