package scoreboard_test

// ADR-0059 V7 (a)(c), stage S2: the real routes against the real render of the
// scoreboard and docs charts. FAILS without helm. I15's own test is unchanged.

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	ip "github.com/Qfour/falco-ctf-app/internal/apispec/ingressparity"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface"
)

func appHostRender(t *testing.T) ([]apispec.Route, []ip.HostIngress) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm is not on PATH: ADR-0059 V7 may not be skipped (Dockerfile.test installs helm)")
	}
	ings, err := ip.RenderAppHost()
	if err != nil {
		t.Fatal(err)
	}
	// journeyHost given: scoreboard 3 (operator, participant, public; S5) + docs-admin 1.
	if len(ings) != 4 {
		t.Fatalf("rendered %d Ingresses on the app host, want 4: %+v", len(ings), ings)
	}
	// The binary's two muxes: the main one and the public mode's (D8).
	return append(newSpecFixture(t).srv.Routes(), publicface.New().Routes()...), ings
}

func TestADR0059_V7_AppHostAllowLists(t *testing.T) {
	routes, ings := appHostRender(t)
	for _, v := range ip.CheckAppHostIngresses(routes, ings) {
		t.Error(v)
	}
}

// V7 (c) for the three rows (public from S5): each mutation of the real render
// (add / drop a path, edit an Ingress) or of the real routes must be caught.
func TestADR0059_V7_MutationsAreCaught(t *testing.T) {
	routes, ings := appHostRender(t)
	if v := ip.CheckAppHostIngresses(routes, ings); len(v) != 0 {
		t.Fatalf("control already violates: %v", v)
	}
	const op, pt, pb = "scoreboard/scoreboard", "scoreboard/scoreboard-journey", "scoreboard/scoreboard-public"
	type ingMut func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress
	muts := []struct {
		name, id, op, path, pathType string // op: add | drop | edit | route
		edit                         ingMut
		route                        apispec.Route
	}{
		{name: "operator adds the catch-all Prefix /", id: op, op: "add", path: "/", pathType: "Prefix"},
		{name: "participant drops /portal", id: pt, op: "drop", path: "/portal"},
		{name: "operator drops /api/admin/", id: op, op: "drop", path: "/api/admin/"},
		{name: "participant adds /api/state", id: pt, op: "add", path: "/api/state", pathType: "Exact"},
		{name: "/static/ on the operator row too", id: op, op: "add", path: "/static/", pathType: "Prefix"},
		{name: "/static/ on the public and participant rows", id: pt, op: "add", path: "/static/", pathType: "Prefix"},
		{name: "public drops /static/", id: pb, op: "drop", path: "/static/"},
		{name: "public adds /api/state", id: pb, op: "add", path: "/api/state", pathType: "Exact"},
		{name: "public adds /portal", id: pb, op: "add", path: "/portal", pathType: "Exact"},
		{name: "public adds the catch-all Prefix /", id: pb, op: "add", path: "/", pathType: "Prefix"},
		{name: "public adds /healthz (infra)", id: pb, op: "add", path: "/healthz", pathType: "Exact"},
		// S6b-3: `/` Exact is the public row's alone.
		{name: "public drops /", id: pb, op: "drop", path: "/"},
		{name: "/ on the operator row too", id: op, op: "add", path: "/", pathType: "Exact"},
		{name: "/ on the participant row too", id: pt, op: "add", path: "/", pathType: "Exact"},
		{name: "public's / is a Prefix", id: pb, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			for i := range g.Paths {
				if g.Paths[i].Path == "/" && g.Paths[i].PathType == "Exact" {
					g.Paths[i].PathType = "Prefix"
					return in
				}
			}
			panic("the public Ingress has no / Exact: the mutation is vacuous")
		}},
		{name: "public rule without a host", id: pb, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			g.Hosts[0] = ""
			return in
		}},
		{name: "the public Ingress is missing", id: pb, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			*g = in[len(in)-1]
			return in[:len(in)-1]
		}},
		{name: "a public route nobody listed", op: "route", route: apispec.Route{Method: "GET", Pattern: "/public-new", Audience: apispec.AudiencePublic}},
		{name: "a participant route under the public Prefix", op: "route", route: apispec.Route{Method: "GET", Pattern: "/static/me/{user}", Audience: apispec.AudienceParticipant}},
		{name: "/portal on both rows", id: op, op: "add", path: "/portal", pathType: "Exact"},
		{name: "participant drops /login", id: pt, op: "drop", path: "/login"},
		{name: "/login on both rows", id: op, op: "add", path: "/login", pathType: "Exact"},
		// ADR-0060 S1 (V7′, the participant row): /home. The /enter rows moved
		// to TestADR0061_V2_LoginAndHomeAreParticipantExactAndEnterIsGone: since
		// ADR-0061 D3 /enter reaches no route, and an entry that reaches no
		// route is not what this check sees (DeadExact is advisory, I15 V-3).
		{name: "participant drops /home", id: pt, op: "drop", path: "/home"},
		{name: "/home on the public row too", id: pb, op: "add", path: "/home", pathType: "Exact"},
		{name: "operator drops /admin", id: op, op: "drop", path: "/admin"},
		{name: "participant adds /admin", id: pt, op: "add", path: "/admin", pathType: "Exact"},
		{name: "operator adds /healthz (infra)", id: op, op: "add", path: "/healthz", pathType: "Exact"},
		{name: "operator adds /falco/events (internal)", id: op, op: "add", path: "/falco/events", pathType: "Exact"},
		{name: "participant adds /internal/ (internal)", id: pt, op: "add", path: "/internal/", pathType: "Prefix"},
		{name: "participant adds /oauth2/ (reserved)", id: pt, op: "add", path: "/oauth2/", pathType: "Prefix"},
		{name: "operator adds Exact /oauth2", id: op, op: "add", path: "/oauth2", pathType: "Exact"},
		{name: "operator overlaps docs-admin", id: op, op: "add", path: "/docs-admin/x", pathType: "Exact"},
		{name: "a pathType other than Exact or Prefix", id: op, op: "add", path: "/x", pathType: "ImplementationSpecific"},
		{name: "operator rule without a host", id: op, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			g.Hosts[0] = ""
			return in
		}},
		{name: "participant on another host", id: pt, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			g.Hosts[0] = "journey.example.invalid"
			return in
		}},
		{name: "an Ingress outside the table", id: op, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			return append(in, ip.HostIngress{Chart: "scoreboard", AuthIngress: ip.AuthIngress{Name: "scoreboard-extra", Hosts: g.Hosts, Paths: []ip.IngressEntry{{Path: "/extra", PathType: "Exact"}}}})
		}},
		{name: "the operator Ingress is missing", id: op, op: "edit", edit: func(in []ip.HostIngress, g *ip.HostIngress) []ip.HostIngress {
			*g = in[len(in)-1] // overwrite with the last, then drop the last
			return in[:len(in)-1]
		}},
		{name: "a participant route nobody listed (#95)", op: "route", route: apispec.Route{Method: "GET", Pattern: "/newpage", Audience: apispec.AudienceParticipant}},
		{name: "an operator route nobody listed", op: "route", route: apispec.Route{Method: "GET", Pattern: "/api/operator-only", Audience: apispec.AudienceOperator}},
		{name: "an operator route under a participant Prefix", op: "route", route: apispec.Route{Method: "GET", Pattern: "/api/users/{user}/audit", Audience: apispec.AudienceOperator}},
		{name: "an internal route under the operator Prefix", op: "route", route: apispec.Route{Method: "POST", Pattern: "/api/admin/ingest", Audience: apispec.AudienceInternal}},
	}
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			in, rts := make([]ip.HostIngress, len(ings)), append([]apispec.Route(nil), routes...)
			var g *ip.HostIngress
			for i, x := range ings {
				in[i] = ip.HostIngress{Chart: x.Chart, AuthIngress: ip.AuthIngress{Name: x.Name, Hosts: append([]string(nil), x.Hosts...), Paths: append([]ip.IngressEntry(nil), x.Paths...)}}
				if x.ID() == m.id {
					g = &in[i]
				}
			}
			if g == nil && m.op != "route" {
				t.Fatalf("no Ingress %s in the real render: the mutation is vacuous", m.id)
			}
			switch m.op {
			case "add":
				g.Paths = append(g.Paths, ip.IngressEntry{Path: m.path, PathType: m.pathType})
			case "drop":
				var keep []ip.IngressEntry
				for _, e := range g.Paths {
					if e.Path != m.path {
						keep = append(keep, e)
					}
				}
				if len(keep) == len(g.Paths) {
					t.Fatalf("%s has no path %s: the mutation is vacuous", m.id, m.path)
				}
				g.Paths = keep
			case "edit":
				in = m.edit(in, g)
			case "route":
				rts = append(rts, m.route)
			}
			if v := ip.CheckAppHostIngresses(rts, in); len(v) == 0 {
				t.Fatalf("mutation %q went undetected", m.name)
			}
		})
	}
}

// fixedExactViolations is ADR-0061 D2 / ADR-0060 D6 for /login and /home: each
// is on the app host once, on the participant row, as an Exact entry.
// CheckAppHostIngresses cannot see a Prefix there (a Prefix /home reaches no
// route of another audience), so the pathType is pinned here. It is also
// ADR-0061 V2 (b) for the Ingresses: /enter, or a path under it, is on no row
// of the app host (an entry that reaches no route is not what
// CheckAppHostIngresses sees).
func fixedExactViolations(ings []ip.HostIngress) []string {
	var v []string
	for _, ing := range ings {
		for _, e := range ing.Paths {
			if p := strings.TrimSuffix(e.Path, "/"); p == "/enter" || strings.HasPrefix(p, "/enter/") {
				v = append(v, fmt.Sprintf("%s carries %s %s: ADR-0061 D3 removed /enter", ing.ID(), e.PathType, e.Path))
			}
		}
	}
	for _, want := range []string{"/login", "/home"} {
		n := 0
		for _, ing := range ings {
			for _, e := range ing.Paths {
				if strings.TrimSuffix(e.Path, "/") != want {
					continue
				}
				n++
				if ing.ID() != "scoreboard/scoreboard-journey" || e.Path != want || e.PathType != "Exact" {
					v = append(v, fmt.Sprintf("%s carries %s %s, want only the participant row's Exact %s", ing.ID(), e.PathType, e.Path, want))
				}
			}
		}
		if n != 1 {
			v = append(v, fmt.Sprintf("%s is on the app host %d times, want once (participant, Exact)", want, n))
		}
	}
	return v
}

func TestADR0061_V2_LoginAndHomeAreParticipantExactAndEnterIsGone(t *testing.T) {
	_, ings := appHostRender(t)
	if v := fixedExactViolations(ings); len(v) != 0 {
		t.Fatalf("the real render: %v", v)
	}
	// rewrite copies the real render with the one entry for path turned into
	// {to, pathType}; an entry that is not there makes the mutation vacuous.
	rewrite := func(path, to, pathType string) []ip.HostIngress {
		out := make([]ip.HostIngress, len(ings))
		hit := 0
		for i, x := range ings {
			out[i] = ip.HostIngress{Chart: x.Chart, AuthIngress: ip.AuthIngress{Name: x.Name, Hosts: x.Hosts, Paths: append([]ip.IngressEntry(nil), x.Paths...)}}
			for j := range out[i].Paths {
				if out[i].Paths[j].Path == path {
					out[i].Paths[j] = ip.IngressEntry{Path: to, PathType: pathType}
					hit++
				}
			}
		}
		if hit != 1 {
			t.Fatalf("%s is in the real render %d times, want 1: the mutation is vacuous", path, hit)
		}
		return out
	}
	// add copies the real render with {path, pathType} appended to Ingress id.
	add := func(id, path, pathType string) []ip.HostIngress {
		out := make([]ip.HostIngress, len(ings))
		hit := 0
		for i, x := range ings {
			out[i] = ip.HostIngress{Chart: x.Chart, AuthIngress: ip.AuthIngress{Name: x.Name, Hosts: x.Hosts, Paths: append([]ip.IngressEntry(nil), x.Paths...)}}
			if x.ID() == id {
				out[i].Paths = append(out[i].Paths, ip.IngressEntry{Path: path, PathType: pathType})
				hit++
			}
		}
		if hit != 1 {
			t.Fatalf("no Ingress %s in the real render: the mutation is vacuous", id)
		}
		return out
	}
	const op, pt, pb = "scoreboard/scoreboard", "scoreboard/scoreboard-journey", "scoreboard/scoreboard-public"
	for name, in := range map[string][]ip.HostIngress{
		"/login is a Prefix":               rewrite("/login", "/login", "Prefix"),
		"/home is a Prefix":                rewrite("/home", "/home", "Prefix"),
		"/login/ as a Prefix":              rewrite("/login", "/login/", "Prefix"),
		"/home/ as an Exact":               rewrite("/home", "/home/", "Exact"),
		"participant drops /login":         rewrite("/login", "/logins", "Exact"),
		"participant drops /home":          rewrite("/home", "/homes", "Exact"),
		"/login is ImplementationSpecific": rewrite("/login", "/login", "ImplementationSpecific"),
		// ADR-0061 D3: /enter back on any row, in any form.
		"/enter back on the participant row":     add(pt, "/enter", "Exact"),
		"/enter on the operator row":             add(op, "/enter", "Exact"),
		"/enter on the public row":               add(pb, "/enter", "Exact"),
		"/enter/ as a participant Prefix":        add(pt, "/enter/", "Prefix"),
		"/enter/x as a participant Exact":        add(pt, "/enter/x", "Exact"),
		"/enter as a participant ImplSpecific":   add(pt, "/enter", "ImplementationSpecific"),
		"/home renamed to /enter on its own row": rewrite("/home", "/enter", "Exact"),
	} {
		if len(fixedExactViolations(in)) == 0 {
			t.Errorf("mutation %q went undetected", name)
		}
	}
}
