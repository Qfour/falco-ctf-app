package ingressparity

// ADR-0059 D6 / V7 (stage S2; I15 from S5): the app host's Ingresses are
// allow-lists, one per audience, with no catch-all, checked against the
// Ingress -> audience table (public, participant, operator: D10's I15).
// CheckAppHostIngresses lists what it checks. The routes it is given are the
// binary's two muxes together (the public mode's and the main one).

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
)

// AllowListAudience maps "<chart>/<Ingress name>" to the audience it reaches.
var AllowListAudience = map[string]apispec.Audience{
	"scoreboard/scoreboard-public":  apispec.AudiencePublic,
	"scoreboard/scoreboard-journey": apispec.AudienceParticipant,
	"scoreboard/scoreboard":         apispec.AudienceOperator,
}

// OtherAppHostIngresses serve no scoreboard route: disjointness only.
var OtherAppHostIngresses = map[string]bool{"docs/docs-admin": true}

// ReservedOAuth2Prefix is oauth2-proxy's path on the app host.
const ReservedOAuth2Prefix = "/oauth2"

// HostIngress is a rendered Ingress and the chart that rendered it.
type HostIngress struct {
	Chart string
	AuthIngress
}

func (h HostIngress) ID() string { return h.Chart + "/" + h.Name }

// RenderAppHost renders the Recipes() of the two charts with an app-host Ingress.
func RenderAppHost() ([]HostIngress, error) {
	var res []HostIngress
	for _, r := range Recipes() {
		if r.Chart != "scoreboard" && r.Chart != "docs" {
			continue
		}
		got, err := RenderIngresses(r)
		if err != nil {
			return nil, err
		}
		for _, g := range got {
			res = append(res, HostIngress{r.Chart, g})
		}
	}
	return res, nil
}

// prefixMatches: does the k8s Prefix entry p match request path r (element-wise)?
func prefixMatches(p, r string) bool {
	np := normalize(p)
	return np == "" || r == np || strings.HasPrefix(r, np+"/")
}

// Overlaps reports whether some request path matches both entries. An unknown
// pathType overlaps everything (fail closed).
func Overlaps(a, b IngressEntry) bool {
	switch a.PathType + "/" + b.PathType {
	case "Exact/Exact":
		return a.Path == b.Path
	case "Prefix/Exact":
		return prefixMatches(a.Path, b.Path)
	case "Exact/Prefix":
		return prefixMatches(b.Path, a.Path)
	case "Prefix/Prefix":
		return prefixMatches(a.Path, normalize(b.Path)) || prefixMatches(b.Path, normalize(a.Path))
	}
	return true
}

// CheckAppHostIngresses returns one violation per problem (none = pass), given
// the scoreboard's full route table: the rendered set equals the table plus
// OtherAppHostIngresses, each once; each row reaches every route of its audience
// and no other (so no internal / infra route); entries of different Ingresses
// and the reserved /oauth2 are disjoint; no Prefix "/", no path under /oauth2,
// only Exact / Prefix; every rule has a host, the scoreboard chart's one host.
func CheckAppHostIngresses(routes []apispec.Route, ings []HostIngress) []string {
	var v []string
	bad := func(f string, a ...any) { v = append(v, fmt.Sprintf(f, a...)) }
	seen, sbHosts := map[string]int{}, map[string]bool{}
	reserved := HostIngress{"reserved", AuthIngress{Name: "oauth2-proxy", Paths: []IngressEntry{{ReservedOAuth2Prefix, "Prefix"}}}}
	for i, ing := range ings {
		id := ing.ID()
		if seen[id]++; seen[id] == 2 {
			bad("%s: rendered more than once", id)
		}
		aud, row := AllowListAudience[id]
		if !row && !OtherAppHostIngresses[id] {
			bad("%s: Ingress is not in the Ingress -> audience table (ADR-0059 D6)", id)
		}
		if len(ing.Hosts) == 0 || len(ing.Paths) == 0 {
			bad("%s: renders no rule or no path: extraction is broken", id)
		}
		for _, h := range ing.Hosts {
			if h == "" {
				bad("%s: a rule without a host (it matches every host)", id)
			}
			if ing.Chart == "scoreboard" {
				sbHosts[h] = true
			}
		}
		for _, e := range ing.Paths {
			if e.PathType != "Exact" && e.PathType != "Prefix" {
				bad("%s: pathType %q of %s is not Exact or Prefix", id, e.PathType, e.Path)
			}
			if e.PathType == "Prefix" && normalize(e.Path) == "" {
				bad("%s: Prefix / is a catch-all", id)
			}
			if strings.HasPrefix(e.Path, ReservedOAuth2Prefix) {
				bad("%s: path %s is under the reserved %s", id, e.Path, ReservedOAuth2Prefix)
			}
		}
		if row {
			uncovered, foreign := AudienceDiff(routes, ing.Paths, aud)
			for _, u := range uncovered {
				bad("%s: %s route %s is not reachable through it", id, aud, u)
			}
			for _, f := range foreign {
				bad("%s: reaches a route outside audience %s: %s", id, aud, f)
			}
		}
		for _, o := range append([]HostIngress{reserved}, ings[:i]...) {
			for _, a := range ing.Paths {
				for _, b := range o.Paths {
					if o.ID() != id && Overlaps(a, b) {
						bad("%s %s %s and %s %s %s overlap", id, a.PathType, a.Path, o.ID(), b.PathType, b.Path)
					}
				}
			}
		}
	}
	if len(sbHosts) > 1 {
		bad("the scoreboard chart's rules have %d different hosts, want one", len(sbHosts))
	}
	for id, aud := range AllowListAudience {
		n := 0
		for _, rt := range routes {
			if rt.Audience == aud {
				n++
			}
		}
		if seen[id] == 0 || n == 0 {
			bad("%s: rendered %d times with %d routes of audience %s: want both non-zero", id, seen[id], n, aud)
		}
	}
	sort.Strings(v)
	return v
}
