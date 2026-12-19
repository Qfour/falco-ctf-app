package ingressparity

import (
	"strings"
	"testing"
)

// ADR-0059 V9: on the whole render (PDB and ServiceMonitor on), every selector
// picks exactly what D7's table says, and the public Pod's policy admits
// ingress-nginx alone with no egress rule.
func TestV9_SelectorSetsMatchD7(t *testing.T) {
	v12MustHelm(t)
	out, err := helmTemplate("scoreboard", scoreboardEverythingOn...)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range CheckScoreboardSelectors(out) {
		t.Errorf("%s", v)
	}
	for _, v := range CheckScoreboardNetworkPolicies(out) {
		t.Errorf("%s", v)
	}
}

// V9's planted cases, each a one-place change to the real render: the four of the
// ADR, then the rest of D7's rules. Each must be caught by its check.
func TestV9_SelectorAndPolicyMutationsAreCaught(t *testing.T) {
	v12MustHelm(t)
	out, err := helmTemplate("scoreboard", scoreboardEverythingOn...)
	if err != nil {
		t.Fatal(err)
	}
	base := string(out)
	if v := append(CheckScoreboardSelectors(out), CheckScoreboardNetworkPolicies(out)...); len(v) != 0 {
		t.Fatalf("control already violates: %v", v)
	}
	const pubSel = "      app.kubernetes.io/name: scoreboard-public\n  policyTypes:\n    - Ingress\n    - Egress\n"
	const pubRule = pubSel + "  ingress:\n    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: ingress-nginx\n"
	const port = "      ports:\n        - protocol: TCP\n          port: 8000\n"
	const smSel = "spec:\n  selector:\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n  namespaceSelector:"
	const allowSel = "  name: scoreboard-allow\n  namespace: scoreboard\nspec:\n  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n"
	const denySel = "  name: scoreboard-default-deny\n  namespace: scoreboard\nspec:\n  podSelector: {}\n"
	const svcDoc = "\n---\n# Source: scoreboard/templates/service.yaml\n"
	selectors := []struct{ name, old, new string }{
		{"the public Pod carries name=scoreboard", "      labels:\n        app.kubernetes.io/name: scoreboard-public\n", "      labels:\n        app.kubernetes.io/name: scoreboard\n"},
		{"the public Service selects the scoreboard Pod", "  selector:\n    app.kubernetes.io/name: scoreboard-public\n", "  selector:\n    app.kubernetes.io/name: scoreboard\n"},
		{"scoreboard-allow podSelector is {}", allowSel, "  name: scoreboard-allow\n  namespace: scoreboard\nspec:\n  podSelector: {}\n"},
		{"the ServiceMonitor has no selector", smSel, "spec:\n  namespaceSelector:"},
		{"matchExpressions on a selector", pubSel, strings.Replace(pubSel, "\n  policyTypes:", "\n    matchExpressions:\n      - {key: x, operator: DoesNotExist}\n  policyTypes:", 1)},
		{"default-deny selects the scoreboard Pod only", denySel, strings.Replace(denySel, "{}\n", "\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n", 1)},
		{"the PDB selects every falco-ctf Pod", "  maxUnavailable: 0\n  selector:\n    matchLabels:\n      app.kubernetes.io/name: scoreboard\n", "  maxUnavailable: 0\n  selector:\n    matchLabels:\n      app.kubernetes.io/part-of: falco-ctf\n"},
		{"another Service selects the scoreboard Pod", svcDoc, "\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: scoreboard-extra\nspec:\n  selector:\n    app.kubernetes.io/name: scoreboard" + svcDoc},
	}
	policies := []struct{ name, old, new string }{
		{"the public policy opens egress", pubSel, pubSel + "  egress:\n    - {}\n"},
		{"the public policy has no Egress policyType", pubSel, strings.Replace(pubSel, "    - Egress\n", "", 1)},
		{"the public policy admits the collector", pubRule + port, pubRule + port + "    - from:\n        - namespaceSelector:\n            matchLabels:\n              app.kubernetes.io/name: collector\n" + port},
		{"the public policy admits another port", pubRule + port, pubRule + strings.Replace(port, "8000", "9090", 1)},
		{"the public policy admits every port", pubRule + port, pubRule},
		{"the public policy is gone", "  name: scoreboard-public-allow\n", "  name: scoreboard-public-open\n"},
	}
	for _, set := range []struct {
		check func([]byte) []string
		muts  []struct{ name, old, new string }
	}{{CheckScoreboardSelectors, selectors}, {CheckScoreboardNetworkPolicies, policies}} {
		for _, m := range set.muts {
			t.Run(m.name, func(t *testing.T) {
				if strings.Count(base, m.old) != 1 {
					t.Fatalf("anchor %q occurs %d times in the render, want 1: the case is vacuous", m.old, strings.Count(base, m.old))
				}
				if v := set.check([]byte(strings.Replace(base, m.old, m.new, 1))); len(v) == 0 {
					t.Fatalf("planted %q went undetected", m.name)
				}
			})
		}
	}
}
