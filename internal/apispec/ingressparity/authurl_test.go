package ingressparity

// ADR-0034 V12 — see ingressauth.go for the premise. Unlike this package's
// other helm tests (requireHelm SKIPS when helm is missing), these FAIL: a
// skipped V12 would be a silently-green "no Ingress is unauthenticated".

import (
	"os/exec"
	"strings"
	"testing"
)

func v12MustHelm(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm is not on PATH: ADR-0034 V12 renders every chart and may not be skipped (Dockerfile.test installs helm; a local run needs it too)")
	}
}

// v12Rendered renders every recipe once and returns chart -> username -> ingresses.
func v12Rendered(t *testing.T) map[string]map[string][]AuthIngress {
	t.Helper()
	v12MustHelm(t)
	res := map[string]map[string][]AuthIngress{}
	for _, r := range Recipes() {
		got, err := RenderIngresses(r)
		if err != nil {
			t.Fatalf("render %s (%s): %v (did `helm dependency build` run for every chart? Dockerfile.test does it)", r.Chart, r.Username, err)
		}
		if res[r.Chart] == nil {
			res[r.Chart] = map[string][]AuthIngress{}
		}
		res[r.Chart][r.Username] = got
	}
	return res
}

// V12: every chart's Ingress count is pinned, each Ingress carries exactly its
// role's auth-policy endpoint, none lacks an auth-url, and all three identity
// headers are listed. A NEW chart without a recipe fails.
func TestV12_EveryIngressUsesItsRolesAuthEndpoint(t *testing.T) {
	rendered := v12Rendered(t)

	charts, err := AppCharts()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, r := range Recipes() {
		have[r.Chart] = true
	}
	for _, c := range charts {
		if !have[c] {
			t.Errorf("chart %q has no V12 render recipe: add one to Recipes() (and pin its Ingress count) so a new chart cannot add an unauthenticated Ingress unseen", c)
		}
	}
	if len(charts) < 5 {
		t.Fatalf("AppCharts() = %v: extraction is broken (want at least scoreboard, docs, ctf-user, auth-policy, collector)", charts)
	}

	total := 0
	var withoutAuthURL []string
	for _, r := range Recipes() {
		got := rendered[r.Chart][r.Username]
		for _, g := range got {
			total++
			if g.Annotations["nginx.ingress.kubernetes.io/auth-url"] == "" {
				withoutAuthURL = append(withoutAuthURL, r.Chart+"/"+g.Name)
			}
		}
		for _, v := range CheckAuthIngresses(r.Chart, r.Username, got) {
			t.Errorf("%s", v)
		}
	}
	// Non-vacuous: scoreboard 3 + docs 1 + ctf-user 1 x 2 usernames.
	if total != 6 {
		t.Fatalf("rendered %d Ingress objects in total, want 6 (scoreboard 3, docs 1, ctf-user 1 per username x2): the extraction is broken, not clean", total)
	}
	// ADR-0059 V8: the one Ingress without an auth-url is the public one.
	if len(withoutAuthURL) != 1 || withoutAuthURL[0] != "scoreboard/"+PublicIngressName {
		t.Errorf("Ingress objects without auth-url: %v, want exactly [scoreboard/%s]", withoutAuthURL, PublicIngressName)
	}
}

// V12: the pin has teeth. Each mutation of a real rendered Ingress set must
// produce at least one violation, the unmutated set none.
func TestV12_MutationsAreCaught(t *testing.T) {
	rendered := v12Rendered(t)
	clone := func(in []AuthIngress) []AuthIngress {
		out := make([]AuthIngress, len(in))
		for i, g := range in {
			cp := AuthIngress{Name: g.Name, Hosts: append([]string(nil), g.Hosts...), Annotations: map[string]string{},
				Paths: append([]IngressEntry(nil), g.Paths...), Backends: append([]string(nil), g.Backends...)}
			for k, v := range g.Annotations {
				cp.Annotations[k] = v
			}
			out[i] = cp
		}
		return out
	}
	set := func(in []AuthIngress, name, key, val string) {
		for i := range in {
			if in[i].Name == name {
				if val == "\x00delete" {
					delete(in[i].Annotations, key)
				} else {
					in[i].Annotations[key] = val
				}
				return
			}
		}
		panic("no ingress " + name)
	}
	const authKey = "nginx.ingress.kubernetes.io/auth-url"
	const hdrKey = "nginx.ingress.kubernetes.io/auth-response-headers"
	// backend points the last path of Ingress name at Service svc.
	backend := func(in []AuthIngress, name, svc string) {
		for i := range in {
			if in[i].Name == name && len(in[i].Backends) > 0 {
				in[i].Backends[len(in[i].Backends)-1] = svc
				return
			}
		}
		panic("no ingress with a backend: " + name)
	}

	sb := rendered["scoreboard"][""]
	ws := rendered["ctf-user"]["user7"]
	docs := rendered["docs"][""]
	if len(sb) != 3 || len(ws) != 1 || len(docs) != 1 {
		t.Fatalf("unexpected real render: scoreboard=%d ctf-user=%d docs=%d", len(sb), len(ws), len(docs))
	}
	// controls
	for _, c := range []struct {
		chart, user string
		in          []AuthIngress
	}{{"scoreboard", "", sb}, {"ctf-user", "user7", ws}, {"docs", "", docs}} {
		if v := CheckAuthIngresses(c.chart, c.user, c.in); len(v) != 0 {
			t.Fatalf("control (%s) already violates: %v", c.chart, v)
		}
	}

	type mut struct {
		name, chart, user string
		apply             func([]AuthIngress) []AuthIngress
	}
	muts := []mut{
		{"journey -> oauth2-proxy directly (the old any-login door)", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard-journey", authKey, "http://oauth2-proxy.oauth2-proxy.svc.cluster.local:80/oauth2/auth")
			return in
		}},
		{"journey -> /check-workspace", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard-journey", authKey, AuthPolicyBase+"/check-workspace?host=user7")
			return in
		}},
		{"journey -> /check-admin (participants locked out)", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard-journey", authKey, AuthPolicyBase+"/check-admin")
			return in
		}},
		{"admin -> /check-participant (any rostered participant reaches the operator dashboard)", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard", authKey, AuthPolicyBase+"/check-participant")
			return in
		}},
		{"endpoints swapped between journey and admin", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard-journey", authKey, AuthPolicyBase+"/check-admin")
			set(in, "scoreboard", authKey, AuthPolicyBase+"/check-participant")
			return in
		}},
		{"workspace -> /check-participant", "ctf-user", "user7", func(in []AuthIngress) []AuthIngress {
			set(in, "ttyd", authKey, AuthPolicyBase+"/check-participant")
			return in
		}},
		{"workspace -> another user's host=", "ctf-user", "user7", func(in []AuthIngress) []AuthIngress {
			set(in, "ttyd", authKey, AuthPolicyBase+"/check-workspace?host=user8")
			return in
		}},
		{"workspace -> /check-workspace without host=", "ctf-user", "user7", func(in []AuthIngress) []AuthIngress {
			set(in, "ttyd", authKey, AuthPolicyBase+"/check-workspace")
			return in
		}},
		{"workspace host not under the username", "ctf-user", "user7", func(in []AuthIngress) []AuthIngress {
			in[0].Hosts = []string{"user8.ctf.example.invalid"}
			return in
		}},
		{"workspace without any auth-url (the old auth.enabled=false)", "ctf-user", "user7", func(in []AuthIngress) []AuthIngress {
			set(in, "ttyd", authKey, "\x00delete")
			return in
		}},
		{"journey without any auth-url", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard-journey", authKey, "\x00delete")
			return in
		}},
		{"docs-admin -> oauth2-proxy", "docs", "", func(in []AuthIngress) []AuthIngress {
			set(in, "docs-admin", authKey, "http://oauth2-proxy.oauth2-proxy.svc.cluster.local:80/oauth2/auth")
			return in
		}},
		{"docs-admin -> /check-participant", "docs", "", func(in []AuthIngress) []AuthIngress {
			set(in, "docs-admin", authKey, AuthPolicyBase+"/check-participant")
			return in
		}},
		{"auth-url with a look-alike host", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard-journey", authKey, "http://auth-policy.evil.svc.cluster.local:80/check-participant")
			return in
		}},
		{"an extra, unpinned Ingress appears", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			return append(in, AuthIngress{Name: "scoreboard-extra", Annotations: map[string]string{authKey: AuthPolicyBase + "/check-participant", hdrKey: strings.Join(IdentityHeaders, ",")}})
		}},
		{"an Ingress disappears", "scoreboard", "", func(in []AuthIngress) []AuthIngress { return in[:1] }},
		// ADR-0059 V8: the main Service is behind the auth-url Ingresses only.
		{"admin without any auth-url", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, "scoreboard", authKey, "\x00delete")
			return in
		}},
		{"journey sends a path to the public face's Service", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			backend(in, "scoreboard-journey", PublicService)
			return in
		}},
		{"admin sends a path to another Service", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			backend(in, "scoreboard", "scoreboard-x")
			return in
		}},
		{"public sends a path to the main Service", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			backend(in, PublicIngressName, MainService)
			return in
		}},
		{"public gains an auth-url", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, PublicIngressName, authKey, AuthPolicyBase+"/check-participant")
			return in
		}},
		{"public gains a passthrough annotation", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			set(in, PublicIngressName, "nginx.ingress.kubernetes.io/ssl-redirect", "true")
			return in
		}},
		{"a new chart's Ingress with no pin", "newchart", "", func(in []AuthIngress) []AuthIngress { return in[:1] }},
	}
	for _, id := range IdentityHeaders {
		id := id
		muts = append(muts, mut{"journey drops " + id + " from auth-response-headers", "scoreboard", "", func(in []AuthIngress) []AuthIngress {
			var keep []string
			for _, h := range IdentityHeaders {
				if h != id {
					keep = append(keep, h)
				}
			}
			set(in, "scoreboard-journey", hdrKey, strings.Join(keep, ","))
			return in
		}})
	}
	muts = append(muts,
		mut{"docs-admin has no auth-response-headers", "docs", "", func(in []AuthIngress) []AuthIngress {
			set(in, "docs-admin", hdrKey, "\x00delete")
			return in
		}},
	)
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			var base []AuthIngress
			switch m.chart {
			case "scoreboard", "newchart":
				base = sb
			case "ctf-user":
				base = ws
			case "docs":
				base = docs
			}
			got := m.apply(clone(base))
			if v := CheckAuthIngresses(m.chart, m.user, got); len(v) == 0 {
				t.Fatalf("mutation %q went undetected by CheckAuthIngresses", m.name)
			}
		})
	}
}

// ADR-0059 V8 on the public Ingress's own rule: no annotation, every path to the
// public face's Service. A well-formed one is clean; each one-thing-wrong copy
// is red for that thing.
func TestV8_PublicIngressRule(t *testing.T) {
	good := func() AuthIngress {
		return AuthIngress{Name: PublicIngressName, Hosts: []string{"app.example.invalid"},
			Paths: []IngressEntry{{"/static/", "Prefix"}}, Backends: []string{PublicService}}
	}
	if v := publicIngressViolations(good()); len(v) != 0 {
		t.Fatalf("the well-formed public Ingress: %v", v)
	}
	annotate := func(k, v string) func(*AuthIngress) {
		return func(g *AuthIngress) { g.Annotations = map[string]string{k: v} }
	}
	for name, c := range map[string]struct {
		mut  func(*AuthIngress)
		want string
	}{
		"a path to the main Service":  {func(g *AuthIngress) { g.Backends[0] = MainService }, `goes to Service "scoreboard"`},
		"an auth-url":                 {annotate("nginx.ingress.kubernetes.io/auth-url", AuthPolicyBase+"/check-participant"), "carries annotations"},
		"a passthrough annotation":    {annotate("nginx.ingress.kubernetes.io/ssl-redirect", "true"), "carries annotations"},
		"a path with no backend read": {func(g *AuthIngress) { g.Backends = nil }, "extraction is broken"},
	} {
		g := good()
		c.mut(&g)
		if v := publicIngressViolations(g); !strings.Contains(strings.Join(v, "\n"), c.want) {
			t.Errorf("%s: violations %v, want one with %q", name, v, c.want)
		}
	}
}

// ADR-0059 V8 on the real scoreboard render (journeyHost): a spec.defaultBackend
// or a rule with no http path, planted in the rendered text of the public or the
// participant Ingress, is read by the parser and red; the control is clean.
func TestV8_NoDefaultBackendNorPathlessRule(t *testing.T) {
	v12MustHelm(t)
	out, err := helmTemplate("scoreboard", Recipes()[0].Args...)
	if err != nil {
		t.Fatal(err)
	}
	base := string(out)
	check := func(doc string) []string {
		got, err := parseAuthIngresses([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return CheckAuthIngresses("scoreboard", "", got)
	}
	if v := check(base); len(v) != 0 {
		t.Fatalf("control already violates: %v", v)
	}
	const host = "  rules:\n    - host: \"app.example.invalid\"\n      http:\n"
	const toMain = "  defaultBackend:\n    service:\n      name: scoreboard\n      port:\n        number: 80\n"
	public, journey := host+"        paths:\n          - path: /static/", host+"        # Participant allow-list"
	for _, m := range []struct{ name, old, new, want string }{
		{"the public Ingress gains defaultBackend scoreboard", public, toMain + public, "spec.defaultBackend"},
		{"the participant Ingress gains defaultBackend scoreboard", journey, toMain + journey, "spec.defaultBackend"},
		{"the public Ingress gains a rule with no http path", public, "  rules:\n    - host: \"other.example.invalid\"\n" + strings.TrimPrefix(public, "  rules:\n"), "no http path"},
	} {
		if strings.Count(base, m.old) != 1 {
			t.Fatalf("%s: anchor occurs %d times, want 1", m.name, strings.Count(base, m.old))
		}
		if v := check(strings.Replace(base, m.old, m.new, 1)); !strings.Contains(strings.Join(v, "\n"), m.want) {
			t.Errorf("%s: violations %v, want one with %q", m.name, v, m.want)
		}
	}
}

// V12: the free-form annotation passthroughs cannot replace the gate, and the
// obsolete values that used to choose the auth endpoint (or turn the gate off)
// fail the render instead of being silently ignored. Each case is the ONLY
// change to an otherwise-valid recipe.
func TestV12_RenderTimeGuards(t *testing.T) {
	v12MustHelm(t)
	base := map[string][]string{}
	for _, r := range Recipes() {
		if _, ok := base[r.Chart]; !ok {
			base[r.Chart] = r.Args
		}
	}
	type tc struct {
		name, chart, set, wantErr string
	}
	var cases []tc
	// D4 / R1#1: the passthrough is an ALLOWLIST (falco-ctf-common
	// .ingressPassthrough), not a refused-prefix list. Every key below is
	// refused: the auth-* family (auth-cache-key / auth-cache-duration reuse one
	// caller's 200 for another or keep a removed seat admitted;
	// auth-snippet / auth-proxy-set-headers change the subrequest; auth-signin is
	// owned by the dedicated ingress.authSignin value), satisfy and the
	// source-range keys (`satisfy: any` plus a source-range admits a caller
	// WITHOUT the auth subrequest, so no canonical identity headers are
	// stamped), and unknown keys of any prefix (an annotation nobody has
	// reviewed against the gate).
	refused := []string{
		"nginx.ingress.kubernetes.io/auth-url", "nginx.ingress.kubernetes.io/auth-response-headers",
		"nginx.ingress.kubernetes.io/auth-cache-key", "nginx.ingress.kubernetes.io/auth-cache-duration",
		"nginx.ingress.kubernetes.io/auth-snippet", "nginx.ingress.kubernetes.io/auth-proxy-set-headers",
		"nginx.ingress.kubernetes.io/auth-signin", "nginx.ingress.kubernetes.io/auth-method",
		"nginx.ingress.kubernetes.io/auth-tls-secret",
		"nginx.ingress.kubernetes.io/satisfy",
		"nginx.ingress.kubernetes.io/whitelist-source-range",
		"nginx.ingress.kubernetes.io/allowlist-source-range",
		"nginx.ingress.kubernetes.io/configuration-snippet",
		"nginx.ingress.kubernetes.io/proxy-read-timeout", // a real, harmless nginx key that is simply not allowed
		"example.invalid/team",                           // unknown key, foreign prefix
	}
	// helm --set needs the dots inside a key escaped.
	esc := func(k string) string { return strings.ReplaceAll(k, ".", `\.`) }
	for _, key := range refused {
		cases = append(cases,
			tc{"scoreboard admin passthrough sets " + key, "scoreboard", "ingress.annotations." + esc(key) + "=x", "must not set " + key},
			tc{"scoreboard journey passthrough sets " + key, "scoreboard", "ingress.journeyAnnotations." + esc(key) + "=x", "must not set " + key},
			tc{"docs passthrough sets " + key, "docs", "ingress.annotations." + esc(key) + "=x", "must not set " + key},
		)
	}
	cases = append(cases,
		tc{"stale ingress.journeyAuthUrl", "scoreboard", "ingress.journeyAuthUrl=http://oauth2-proxy.invalid/oauth2/auth", "journeyAuthUrl was removed"},
		tc{"stale ingress.adminAuthUrl", "docs", "ingress.adminAuthUrl=http://x.invalid/check-admin", "adminAuthUrl was removed"},
		tc{"stale auth.enabled=false (an Ingress with no gate)", "ctf-user", "auth.enabled=false", "auth.enabled was removed"},
		tc{"stale auth.enabled=true", "ctf-user", "auth.enabled=true", "auth.enabled was removed"},
		tc{"stale auth.authUrl", "ctf-user", "auth.authUrl=http://oauth2-proxy.invalid/oauth2/auth", "auth.authUrl was removed"},
	)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append(append([]string(nil), base[c.chart]...), "--set-string", c.set)
			msg, err := HelmTemplateExpectFailure(c.chart, args...)
			if err == nil {
				t.Fatalf("helm template succeeded with %s; want a render-time failure:\n%s", c.set, msg)
			}
			if !strings.Contains(msg, c.wantErr) {
				t.Fatalf("helm template failed, but not with the guard (%q): an unrelated error would make this test vacuous:\n%s", c.wantErr, msg)
			}
		})
	}
	// The new dedicated value for auth-signin is not the passthrough and still works.
	signinArgs := append(append([]string(nil), base["scoreboard"]...), "--set-string", "ingress.authSignin=https://login.example.invalid/start")
	if msg, err := HelmTemplateExpectFailure("scoreboard", signinArgs...); err != nil {
		t.Fatalf("ingress.authSignin was rejected: %v\n%s", err, msg)
	}
	// The allowed keys still work on each of the three passthroughs (the guard is
	// not "reject all annotations"), and they reach the rendered Ingress.
	allowed := []string{"nginx.ingress.kubernetes.io/ssl-redirect", "nginx.ingress.kubernetes.io/proxy-body-size", "cert-manager.io/cluster-issuer"}
	for _, p := range []struct{ chart, field, ingress string }{
		{"scoreboard", "ingress.annotations", "scoreboard"},
		{"scoreboard", "ingress.journeyAnnotations", "scoreboard-journey"},
		{"docs", "ingress.annotations", "docs-admin"},
	} {
		args := append([]string(nil), base[p.chart]...)
		for _, key := range allowed {
			args = append(args, "--set-string", p.field+"."+esc(key)+"=v")
		}
		out, err := helmTemplate(p.chart, args...)
		if err != nil {
			t.Fatalf("%s %s: an allowed passthrough key was rejected: %v", p.chart, p.field, err)
		}
		ings, err := parseAuthIngresses(out)
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, g := range ings {
			if g.Name != p.ingress {
				continue
			}
			found = true
			for _, key := range allowed {
				if g.Annotations[key] != "v" {
					t.Errorf("%s: allowed key %s did not reach the rendered Ingress (annotations %v)", p.ingress, key, g.Annotations)
				}
			}
		}
		if !found {
			t.Errorf("%s: Ingress not in the render: extraction is broken", p.ingress)
		}
	}
}

// goodAllowIngress is the scoreboard-allow ingress block as the chart renders it.
const goodAllowIngress = `
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: falco
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
    - from:
        - namespaceSelector:
            matchLabels:
              app.kubernetes.io/name: collector
`

// npDeployment is the Pod template the NetworkPolicies must select.
const npDeployment = `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: scoreboard
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: scoreboard
  template:
    metadata:
      labels:
        app.kubernetes.io/name: scoreboard
        app.kubernetes.io/part-of: falco-ctf
`

// npDocs builds a scoreboard NetworkPolicy render from the two policies' bodies
// plus any extra documents, so each mutation below is a one-line difference.
func npDocs(allowIngress, denyIngress, extra string) []byte {
	return []byte(npDeployment + `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: scoreboard-default-deny
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
` + denyIngress + `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: scoreboard-allow
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: scoreboard
  policyTypes: [Ingress, Egress]
  ingress:` + allowIngress + npPublicAllow + extra)
}

// npPublicAllow is ADR-0059 D7's policy of the public face (its own checks are in
// selectors_test.go, on the real render).
const npPublicAllow = `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: scoreboard-public-allow
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: scoreboard-public
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
      ports:
        - port: 8000
`

// V12 / I8 premise: the scoreboard accepts connections only from ingress-nginx
// (after auth-policy), the collector, and falco. The whole chart is rendered
// (no --show-only), so a NetworkPolicy added by any template is seen.
func TestV12_ScoreboardNetworkPolicyAllowsOnlyTheThreeSources(t *testing.T) {
	v12MustHelm(t)
	var args []string
	for _, r := range Recipes() {
		if r.Chart == "scoreboard" {
			args = r.Args
		}
	}
	out, err := helmTemplate("scoreboard", args...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "kind: NetworkPolicy") {
		t.Fatal("no NetworkPolicy in the scoreboard render: extraction is broken, not clean")
	}
	for _, v := range CheckScoreboardNetworkPolicies(out) {
		t.Errorf("%s", v)
	}
}

// V12: the NetworkPolicy pin has teeth. The control is clean; each mutation (a
// source that would let a workspace reach the scoreboard directly) is caught.
func TestV12_ScoreboardNetworkPolicyMutationsAreCaught(t *testing.T) {
	if v := CheckScoreboardNetworkPolicies(npDocs(goodAllowIngress, "", "")); len(v) != 0 {
		t.Fatalf("control already violates: %v", v)
	}
	muts := []struct{ name, allow, deny, extra string }{
		{"a rule with ports but no from (all sources)", goodAllowIngress + "    - ports:\n        - port: 8000\n", "", ""},
		{"an empty rule (all sources)", goodAllowIngress + "    - {}\n", "", ""},
		{"from: [] (all sources)", goodAllowIngress + "    - from: []\n", "", ""},
		{"namespaceSelector: {} (every namespace)", goodAllowIngress + "    - from:\n        - namespaceSelector: {}\n", "", ""},
		{"namespaceSelector with matchExpressions only", goodAllowIngress + "    - from:\n        - namespaceSelector:\n            matchExpressions:\n              - {key: kubernetes.io/metadata.name, operator: Exists}\n", "", ""},
		{"matchLabels plus matchExpressions on a pinned source", strings.Replace(goodAllowIngress, "kubernetes.io/metadata.name: falco\n", "kubernetes.io/metadata.name: falco\n            matchExpressions:\n              - {key: x, operator: Exists}\n", 1), "", ""},
		{"a podSelector-only source", goodAllowIngress + "    - from:\n        - podSelector: {}\n", "", ""},
		{"an ipBlock source", goodAllowIngress + "    - from:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n", "", ""},
		{"an extra labelled namespace (ctf-user)", goodAllowIngress + "    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: ctf-user1\n", "", ""},
		{"a pinned source removed", strings.Replace(goodAllowIngress, "kubernetes.io/metadata.name: falco", "kubernetes.io/metadata.name: falco-gone", 1), "", ""},
		{"default-deny admits everything", goodAllowIngress, "  ingress:\n    - {}\n", ""},
		{"a second NetworkPolicy under another name", goodAllowIngress, "", "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: scoreboard-open\nspec:\n  podSelector: {}\n  ingress:\n    - {}\n"},
	}
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			if v := CheckScoreboardNetworkPolicies(npDocs(m.allow, m.deny, m.extra)); len(v) == 0 {
				t.Fatalf("mutation %q went undetected", m.name)
			}
		})
	}
	// R1#4: the policies must SELECT the scoreboard Pod. Each is a one-line
	// difference from the control render.
	base := string(npDocs(goodAllowIngress, "", ""))
	sel := []struct{ name, old, new string }{
		{"default-deny selects only some Pods", "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n", "  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: other\n  policyTypes: [Ingress, Egress]\n"},
		{"default-deny has no Ingress policyType", "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n", "  podSelector: {}\n  policyTypes: [Egress]\n"},
		{"scoreboard-allow selects a label no scoreboard Pod carries", "      app.kubernetes.io/name: scoreboard\n  policyTypes", "      app.kubernetes.io/name: scoreboard-typo\n  policyTypes"},
		{"scoreboard-allow has no Ingress policyType", "metadata:\n  name: scoreboard-allow\nspec:\n  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n  policyTypes: [Ingress, Egress]", "metadata:\n  name: scoreboard-allow\nspec:\n  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n  policyTypes: [Egress]"},
		{"scoreboard-allow podSelector is {} (not tied to the scoreboard Pod)", "  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n  policyTypes: [Ingress, Egress]\n  ingress:", "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n  ingress:"},
		{"the Pod template loses the label the allow policy selects", "      labels:\n        app.kubernetes.io/name: scoreboard\n", "      labels:\n        app.kubernetes.io/name: renamed\n"},
		{"the scoreboard Deployment is missing from the render", npDeployment, ""},
	}
	for _, m := range sel {
		t.Run(m.name, func(t *testing.T) {
			if !strings.Contains(base, m.old) {
				t.Fatalf("mutation anchor %q not found in the control render: the test is vacuous", m.old)
			}
			if v := CheckScoreboardNetworkPolicies([]byte(strings.Replace(base, m.old, m.new, 1))); len(v) == 0 {
				t.Fatalf("mutation %q went undetected", m.name)
			}
		})
	}
	t.Run("a required policy is missing", func(t *testing.T) {
		if v := CheckScoreboardNetworkPolicies([]byte("kind: ConfigMap\nmetadata:\n  name: x\n")); len(v) == 0 {
			t.Fatal("a render with no NetworkPolicy must not read as clean")
		}
	})
}

// ADR-0034 V17 (scoreboard half, 条件 14): the roster is personal data and
// belongs to auth-policy alone — the scoreboard Deployment mounts no roster
// volume and has no ROSTER_FILE.
func TestV17_ScoreboardDeploymentHasNoRoster(t *testing.T) {
	v12MustHelm(t)
	out, err := helmTemplate("scoreboard", "--show-only", "templates/deployment.yaml",
		"--set", "env.expectedEmailDomain=ctf.local", "--set", "env.adminEmails=admin@ctf.local")
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "kind: Deployment") || !strings.Contains(text, "EXPECTED_EMAIL_DOMAIN") {
		t.Fatalf("scoreboard Deployment did not render as expected: extraction is broken\n%s", text)
	}
	for _, bad := range []string{"roster", "ROSTER_FILE", "auth-policy-roster"} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(bad)) {
			t.Errorf("scoreboard Deployment mentions %q: the identity roster must never reach the scoring process", bad)
		}
	}
}
