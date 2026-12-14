package specparity

import (
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
)

// publicBaseline is a clean table: the two public routes ADR-0059 D8 ends
// with (the page and the asset route, {asset} and the {$} anchor allowed),
// next to one route of every other audience, including words a public route
// must not carry (admin, origin-guard, a collector forward, {user}).
func publicBaseline() []apispec.Route {
	return []apispec.Route{
		{Method: "GET", Pattern: "/{$}", Audience: apispec.AudiencePublic, Authz: apispec.AuthzNone},
		{Method: "GET", Pattern: "/static/{asset}", Audience: apispec.AudiencePublic, Authz: apispec.AuthzNone},
		{Method: "POST", Pattern: "/api/users/{user}/profile", Audience: apispec.AudienceParticipant, Authz: apispec.AuthzSelfOrAdmin, OriginGuarded: true},
		{Method: "POST", Pattern: "/api/challenges/{cid}/submit", Audience: apispec.AudienceParticipant, Authz: apispec.AuthzClaimedIdentity, CollectorForward: true},
		{Method: "POST", Pattern: "/api/admin/reset", Audience: apispec.AudienceOperator, Authz: apispec.AuthzAdmin, OriginGuarded: true},
		{Method: "POST", Pattern: "/falco/events", Audience: apispec.AudienceInternal, Authz: apispec.AuthzInternalClaimedIdentity},
		{Method: "GET", Pattern: "/healthz", Audience: apispec.AudienceInfra, Authz: apispec.AuthzNone},
	}
}

func TestPublicAudienceViolations_CleanBaseline(t *testing.T) {
	public, v := PublicAudienceViolations(publicBaseline())
	if len(v) != 0 {
		t.Fatalf("clean baseline must have no violations, got %v", v)
	}
	if public != 2 {
		t.Fatalf("baseline has 2 public routes, scan saw %d", public)
	}
	if public, v := PublicAudienceViolations(nil); public != 0 || len(v) != 0 {
		t.Fatalf("empty table: public=%d violations=%v", public, v)
	}
}

// TestPublicAudienceViolations_Mutations is ADR-0059 V3 (c): each planted
// table is red with exactly one violation that names the route and the reason.
func TestPublicAudienceViolations_Mutations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]apispec.Route) []apispec.Route
		want   string
	}{
		{"public route with authz admin", func(rs []apispec.Route) []apispec.Route {
			rs[0].Authz = apispec.AuthzAdmin
			return rs
		}, "GET /{$}: Audience=public with Authz=admin"},
		{"public route with authz self-or-admin", func(rs []apispec.Route) []apispec.Route {
			rs[1].Authz = apispec.AuthzSelfOrAdmin
			return rs
		}, "Audience=public with Authz=self-or-admin"},
		{"public route with authz rostered (proven, but still not none)", func(rs []apispec.Route) []apispec.Route {
			rs[1].Authz = apispec.AuthzRostered
			return rs
		}, "Audience=public with Authz=rostered"},
		{"public route with no authz word", func(rs []apispec.Route) []apispec.Route {
			rs[1].Authz = ""
			return rs
		}, "Audience=public with Authz= "},
		{"public route behind origin-guard", func(rs []apispec.Route) []apispec.Route {
			rs[0].OriginGuarded = true
			return rs
		}, "Audience=public with OriginGuarded=true"},
		{"public route the collector forwards", func(rs []apispec.Route) []apispec.Route {
			rs[1].CollectorForward = true
			return rs
		}, "Audience=public with CollectorForward=true"},
		{"public route with {user} in its path", func(rs []apispec.Route) []apispec.Route {
			return append(rs, apispec.Route{Method: "GET", Pattern: "/u/{user}", Audience: apispec.AudiencePublic, Authz: apispec.AuthzNone})
		}, "Audience=public with path parameter {user}"},
		{"public route with the identity parameter renamed ({seat...})", func(rs []apispec.Route) []apispec.Route {
			rs[1].Pattern = "/static/{seat...}"
			return rs
		}, "Audience=public with path parameter {seat}"},
		{"audience misspelled (outside the closed set)", func(rs []apispec.Route) []apispec.Route {
			rs[4].Audience = apispec.Audience("pubilc")
			return rs
		}, "Audience=pubilc is not in apispec.Audiences()"},
		{"audience empty", func(rs []apispec.Route) []apispec.Route {
			rs[6].Audience = ""
			return rs
		}, "GET /healthz: Audience= is not in apispec.Audiences()"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, v := PublicAudienceViolations(tc.mutate(publicBaseline()))
			if len(v) != 1 {
				t.Fatalf("want exactly 1 violation, got %v", v)
			}
			if !strings.Contains(v[0], tc.want) {
				t.Fatalf("violation does not say why (want %q): %q", tc.want, v[0])
			}
		})
	}
}

func publicSpecBaseline() map[string]map[string]any {
	op := func(aud, authz string, og, fwd bool) map[string]any {
		return map[string]any{"x-ctf-audience": aud, "x-ctf-authz": authz, "x-ctf-origin-guard": og, "x-ctf-collector-forward": fwd}
	}
	return map[string]map[string]any{
		"GET /static/{asset}":          op("public", "none", false, false),
		"GET /api/state":               op("operator", "admin", false, false),
		"POST /api/challenges/{c}/sub": op("participant", "claimed-identity", false, true),
	}
}

// TestPublicAudienceSpecViolations_Mutations is the spec side of V3 (c),
// including the absent keys that must not read as defaults.
func TestPublicAudienceSpecViolations_Mutations(t *testing.T) {
	if public, v := PublicAudienceSpecViolations(publicSpecBaseline()); public != 1 || len(v) != 0 {
		t.Fatalf("clean spec: public=%d violations=%v", public, v)
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]map[string]any)
		want   string
	}{
		{"public operation declared admin", func(o map[string]map[string]any) {
			o["GET /static/{asset}"]["x-ctf-authz"] = "admin"
		}, "Audience=public with Authz=admin"},
		{"public operation without x-ctf-authz", func(o map[string]map[string]any) {
			delete(o["GET /static/{asset}"], "x-ctf-authz")
		}, "Audience=public with Authz= "},
		{"public operation without x-ctf-origin-guard", func(o map[string]map[string]any) {
			delete(o["GET /static/{asset}"], "x-ctf-origin-guard")
		}, "without a boolean x-ctf-origin-guard"},
		{"public operation with a string x-ctf-collector-forward", func(o map[string]map[string]any) {
			o["GET /static/{asset}"]["x-ctf-collector-forward"] = "false"
		}, "without a boolean x-ctf-origin-guard and x-ctf-collector-forward"},
		{"operator operation relabelled public", func(o map[string]map[string]any) {
			o["GET /api/state"]["x-ctf-audience"] = "public"
		}, "GET /api/state: Audience=public with Authz=admin"},
		{"operation without x-ctf-audience", func(o map[string]map[string]any) {
			delete(o["GET /api/state"], "x-ctf-audience")
		}, "GET /api/state: no x-ctf-audience"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := publicSpecBaseline()
			tc.mutate(ops)
			_, v := PublicAudienceSpecViolations(ops)
			if len(v) != 1 {
				t.Fatalf("want exactly 1 violation, got %v", v)
			}
			if !strings.Contains(v[0], tc.want) {
				t.Fatalf("violation does not say why (want %q): %q", tc.want, v[0])
			}
		})
	}
}
