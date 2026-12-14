package specparity

import (
	"sort"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
)

// PublicAudienceViolations is ADR-0059 D8's rule for the audience `public`:
// a route an anonymous browser reaches through an Ingress with no auth-url.
// Such a route has nobody to authorise, no browser session to protect from a
// cross-site write, no collector caller, and no caller to take from its path,
// so it must declare all four:
//
//   - Authz = none (the word itself, not merely a word whose identity source
//     is none)
//   - OriginGuarded = false
//   - CollectorForward = false
//   - every path parameter in nonIdentityPathParam (the allowlist the none
//     rule of IdentitySourceViolations reads; checked here again so this
//     rule does not depend on that one)
//
// It also refuses an Audience outside apispec.Audiences(), the empty word
// included: the rule keys on the word, so a word outside the closed set
// (a misspelling, a new word) could carry an anonymous route past it.
//
// public is how many public routes the scan saw; the caller pins it, so a
// route that moves into or out of the audience is a named change.
func PublicAudienceViolations(routes []apispec.Route) (public int, violations []string) {
	rows := make([]audienceRow, 0, len(routes))
	for _, rt := range routes {
		rows = append(rows, audienceRow{rt.MuxPattern(), rt.Pattern, rt.Audience, rt.Authz, rt.OriginGuarded, rt.CollectorForward})
	}
	return publicRowViolations(rows)
}

// PublicAudienceSpecViolations is the same rule on a spec's operations
// (ADR-0059 D8 states it for the scoreboard spec, whichever mux serves the
// operation). Absent keys are not defaults (ADR-0005): an operation with no
// x-ctf-audience is a violation, and a public operation must state
// x-ctf-origin-guard and x-ctf-collector-forward as booleans. An absent
// x-ctf-authz reads as the empty word, which is not none.
func PublicAudienceSpecViolations(ops map[string]map[string]any) (public int, violations []string) {
	rows := make([]audienceRow, 0, len(ops))
	for key, op := range ops {
		_, pattern, _ := strings.Cut(key, " ")
		aud, ok := StringExt(op, "x-ctf-audience")
		if !ok {
			violations = append(violations, key+": no x-ctf-audience — an operation without one cannot be shown not to be public (ADR-0005, ADR-0059 D8)")
			continue
		}
		authz, _ := StringExt(op, "x-ctf-authz")
		og, ogOK := BoolExt(op, "x-ctf-origin-guard")
		fwd, fwdOK := BoolExt(op, "x-ctf-collector-forward")
		if apispec.Audience(aud) == apispec.AudiencePublic && (!ogOK || !fwdOK) {
			violations = append(violations, key+": Audience=public without a boolean x-ctf-origin-guard and x-ctf-collector-forward — an absent key is not false (ADR-0005, ADR-0059 D8)")
		}
		rows = append(rows, audienceRow{key, pattern, apispec.Audience(aud), apispec.Authz(authz), og, fwd})
	}
	public, v := publicRowViolations(rows)
	violations = append(violations, v...)
	sort.Strings(violations)
	return public, violations
}

// audienceRow is what the rule reads off a Route or a spec operation. It is
// not an apispec.Route on purpose: a Route literal in non-test code must name
// an Authz constant (authz_vocabulary_test.go), and a spec operation's word is
// read, not declared.
type audienceRow struct {
	key, pattern  string
	audience      apispec.Audience
	authz         apispec.Authz
	originGuarded bool
	forward       bool
}

func publicRowViolations(rows []audienceRow) (public int, violations []string) {
	known := map[apispec.Audience]bool{}
	for _, a := range apispec.Audiences() {
		known[a] = true
	}
	for _, r := range rows {
		head := r.key + ": Audience=" + string(r.audience)
		if !known[r.audience] {
			violations = append(violations, head+" is not in apispec.Audiences() — the public rule keys on the word, so an unknown word could carry an anonymous route past it (ADR-0059 D8)")
			continue
		}
		if r.audience != apispec.AudiencePublic {
			continue
		}
		public++
		if r.authz != apispec.AuthzNone {
			violations = append(violations, head+" with Authz="+string(r.authz)+" — no Ingress authenticates a public route, so its authz is none (ADR-0059 D8)")
		}
		if r.originGuarded {
			violations = append(violations, head+" with OriginGuarded=true — a public route is not a browser write behind a session (ADR-0059 D8)")
		}
		if r.forward {
			violations = append(violations, head+" with CollectorForward=true — the collector forwards nothing to a public route (ADR-0059 D8)")
		}
		for _, m := range pathParam.FindAllStringSubmatch(r.pattern, -1) {
			if name := strings.TrimSuffix(m[1], "..."); name != "$" && !nonIdentityPathParam(name) {
				violations = append(violations, head+" with path parameter {"+name+"}, which is not a known non-identity parameter — an anonymous request must not choose whose data is used (ADR-0059 D8)")
			}
		}
	}
	sort.Strings(violations)
	return public, violations
}
