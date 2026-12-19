package ingressparity

// ADR-0034 V12 / Hard Invariant I8's other premise: the scoreboard treats
// X-Auth-Request-Email as proof of identity (selfOrAdmin / isAdmin), so the only
// ways to reach it are ingress-nginx (after auth-policy rewrote the header), the
// collector, and falco. Any other source that can open a connection to the pod
// (a rule with no `from`, a selector that matches every namespace, an ipBlock, a
// second NetworkPolicy under another name) lets a workspace supply its own
// X-Auth-Request-Email. The check below is therefore a SET pin over the whole
// rendered chart, not a look at one named policy's matchLabels.
//
// ADR-0059 V9 extends it to the public face (Deployment scoreboard-public): its
// policy admits ingress-nginx alone and has no egress rule, and every selector in
// the chart picks exactly what D7's table says (CheckScoreboardSelectors), so the
// public Pod is never behind the scoring process's Service and the reverse.
//
// Imported only from *_test.go files, like the rest of this package.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ScoreboardNetworkPolicyNames is the exact set of NetworkPolicy objects the
// scoreboard chart may render. A new NetworkPolicy is a new way in until a
// reviewer has seen it, so adding one must change this pin.
var ScoreboardNetworkPolicyNames = []string{"scoreboard-allow", "scoreboard-default-deny", "scoreboard-public-allow"}

// ScoreboardAllowedSources is the exact set of namespace labels the
// scoreboard-allow policy may admit.
var ScoreboardAllowedSources = []string{
	"app.kubernetes.io/name=collector",
	"kubernetes.io/metadata.name=falco",
	"kubernetes.io/metadata.name=ingress-nginx",
}

// PublicAllowedSources is the exact set scoreboard-public-allow may admit, on
// port 8000 only (ADR-0059 D7).
var PublicAllowedSources = []string{"kubernetes.io/metadata.name=ingress-nginx"}

type npSelector struct {
	MatchLabels      map[string]string `yaml:"matchLabels"`
	MatchExpressions []yaml.Node       `yaml:"matchExpressions"`
}

type npPeer struct {
	NamespaceSelector *npSelector `yaml:"namespaceSelector"`
	PodSelector       *yaml.Node  `yaml:"podSelector"`
	IPBlock           *yaml.Node  `yaml:"ipBlock"`
}

type npRule struct {
	From  []npPeer `yaml:"from"`
	Ports []struct {
		Protocol string `yaml:"protocol"`
		Port     string `yaml:"port"`
		EndPort  string `yaml:"endPort"`
	} `yaml:"ports"`
}

type npObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		PodSelector *npSelector `yaml:"podSelector"`
		PolicyTypes []string    `yaml:"policyTypes"`
		Ingress     []npRule    `yaml:"ingress"`
		Egress      []yaml.Node `yaml:"egress"`
		// Deployment only: the labels the scoreboard Pod actually carries.
		Template struct {
			Metadata struct {
				Labels map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

func hasPolicyType(types []string, want string) bool {
	for _, t := range types {
		if t == want {
			return true
		}
	}
	return false
}

// CheckScoreboardNetworkPolicies takes the full `helm template charts/scoreboard`
// output and returns one violation per problem (empty = clean).
func CheckScoreboardNetworkPolicies(doc []byte) []string {
	var viol []string
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	var names []string
	var allow, deny, public, deployment *npObject
	for {
		var o npObject
		if err := dec.Decode(&o); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return append(viol, fmt.Sprintf("parse helm output: %v", err))
		}
		if o.Kind == "Deployment" && o.Metadata.Name == "scoreboard" {
			d := o
			deployment = &d
			continue
		}
		if o.Kind != "NetworkPolicy" {
			continue
		}
		cp := o
		names = append(names, cp.Metadata.Name)
		switch cp.Metadata.Name {
		case "scoreboard-allow":
			allow = &cp
		case "scoreboard-default-deny":
			deny = &cp
		case "scoreboard-public-allow":
			public = &cp
		}
	}
	sort.Strings(names)
	if strings.Join(names, ",") != strings.Join(ScoreboardNetworkPolicyNames, ",") {
		viol = append(viol, fmt.Sprintf("scoreboard chart renders NetworkPolicy %v, want exactly %v (an unreviewed policy can add a source)", names, ScoreboardNetworkPolicyNames))
	}
	if allow == nil || deny == nil {
		// Extraction broken or a policy was renamed/removed: never read as clean.
		return append(viol, "scoreboard-allow and scoreboard-default-deny must both be present in the render")
	}
	if len(deny.Spec.Ingress) != 0 {
		viol = append(viol, "scoreboard-default-deny has ingress rules: it must admit nothing")
	}
	// The two policies must actually SELECT the scoreboard Pod. Without this a
	// default-deny that selects nothing, or an allow whose podSelector matches
	// no Pod, leaves the Pod unrestricted while the sources below still look
	// right (R1#4).
	if !hasPolicyType(deny.Spec.PolicyTypes, "Ingress") {
		viol = append(viol, "scoreboard-default-deny does not list Ingress in policyTypes: it would not deny any ingress")
	}
	if sel := deny.Spec.PodSelector; sel == nil || len(sel.MatchLabels) != 0 || len(sel.MatchExpressions) != 0 {
		viol = append(viol, "scoreboard-default-deny podSelector must be {} (every Pod in the namespace)")
	}
	if !hasPolicyType(allow.Spec.PolicyTypes, "Ingress") {
		viol = append(viol, "scoreboard-allow does not list Ingress in policyTypes")
	}
	switch sel := allow.Spec.PodSelector; {
	case deployment == nil:
		viol = append(viol, "no Deployment named scoreboard in the render: cannot confirm scoreboard-allow selects the scoreboard Pod")
	case sel == nil || len(sel.MatchLabels) == 0 || len(sel.MatchExpressions) != 0:
		viol = append(viol, "scoreboard-allow podSelector must be a non-empty matchLabels (no matchExpressions)")
	default:
		for k, v := range sel.MatchLabels {
			if deployment.Spec.Template.Metadata.Labels[k] != v {
				viol = append(viol, fmt.Sprintf("scoreboard-allow podSelector %s=%s does not match the scoreboard Pod template's labels %v: the allow policy would select no Pod", k, v, deployment.Spec.Template.Metadata.Labels))
			}
		}
	}

	sources := npSources("scoreboard-allow", allow.Spec.Ingress, &viol)
	if strings.Join(sources, ",") != strings.Join(ScoreboardAllowedSources, ",") {
		viol = append(viol, fmt.Sprintf("scoreboard ingress sources = %v, want exactly %v (ADR-0034 D7: the header-completeness premise)", sources, ScoreboardAllowedSources))
	}
	return append(viol, checkPublicAllow(public)...)
}

// npSources returns the sorted namespace labels a policy's ingress rules admit,
// and reports every rule that admits more than a plain labelled namespace.
func npSources(policy string, rules []npRule, viol *[]string) []string {
	var sources []string
	for i, rule := range rules {
		if len(rule.From) == 0 {
			*viol = append(*viol, fmt.Sprintf("%s ingress rule %d has no `from`: that admits every source", policy, i))
			continue
		}
		for j, f := range rule.From {
			switch {
			case f.NamespaceSelector == nil || f.PodSelector != nil || f.IPBlock != nil:
				*viol = append(*viol, fmt.Sprintf("%s rule %d from[%d] is not a plain namespaceSelector with matchLabels", policy, i, j))
			case len(f.NamespaceSelector.MatchExpressions) != 0:
				*viol = append(*viol, fmt.Sprintf("%s rule %d from[%d] uses matchExpressions: the allowed sources are pinned as exact labels", policy, i, j))
			case len(f.NamespaceSelector.MatchLabels) != 1:
				*viol = append(*viol, fmt.Sprintf("%s rule %d from[%d] namespaceSelector has %d matchLabels, want exactly 1 (0 = every namespace)", policy, i, j, len(f.NamespaceSelector.MatchLabels)))
			default:
				for k, v := range f.NamespaceSelector.MatchLabels {
					sources = append(sources, k+"="+v)
				}
			}
		}
	}
	sort.Strings(sources)
	return sources
}

// checkPublicAllow is ADR-0059 V9's policy half: the public Pod takes ingress-nginx
// on 8000 alone, and its policy has no egress rule (Egress listed = it sends nothing).
func checkPublicAllow(p *npObject) []string {
	if p == nil {
		return []string{"scoreboard-public-allow is not in the render (ADR-0059 D7)"}
	}
	var viol []string
	if !hasPolicyType(p.Spec.PolicyTypes, "Ingress") || !hasPolicyType(p.Spec.PolicyTypes, "Egress") {
		viol = append(viol, "scoreboard-public-allow must list both Ingress and Egress in policyTypes")
	}
	if len(p.Spec.Egress) != 0 {
		viol = append(viol, "scoreboard-public-allow has egress rules: the public Pod sends nothing (ADR-0059 D7)")
	}
	if s := npSources("scoreboard-public-allow", p.Spec.Ingress, &viol); strings.Join(s, ",") != strings.Join(PublicAllowedSources, ",") {
		viol = append(viol, fmt.Sprintf("scoreboard-public-allow sources = %v, want exactly %v", s, PublicAllowedSources))
	}
	for i, r := range p.Spec.Ingress {
		if len(r.Ports) == 0 {
			viol = append(viol, fmt.Sprintf("scoreboard-public-allow rule %d has no ports: that admits every port", i))
		}
		for _, pt := range r.Ports {
			if pt.Port != "8000" || pt.EndPort != "" || (pt.Protocol != "" && pt.Protocol != "TCP") {
				viol = append(viol, fmt.Sprintf("scoreboard-public-allow rule %d admits %s/%s-%s, want TCP 8000 only", i, pt.Protocol, pt.Port, pt.EndPort))
			}
		}
	}
	return viol
}

// ScoreboardSelects is ADR-0059 D7's table: for every selector the scoreboard chart
// renders, the set it picks. A Deployment, Service, NetworkPolicy or PDB picks
// Deployments by their Pod template's labels; the ServiceMonitor picks Services by
// their labels. V9 holds the whole render to it both ways (a missing row, an extra
// row and a different set are all violations). Deployments' own selectors are rows
// too: D7 restricts them to their own Pod.
var ScoreboardSelects = map[string]string{
	"Deployment/scoreboard":                 "Deployment/scoreboard",
	"Deployment/scoreboard-public":          "Deployment/scoreboard-public",
	"Service/scoreboard":                    "Deployment/scoreboard",
	"Service/scoreboard-public":             "Deployment/scoreboard-public",
	"NetworkPolicy/scoreboard-allow":        "Deployment/scoreboard",
	"NetworkPolicy/scoreboard-public-allow": "Deployment/scoreboard-public",
	"NetworkPolicy/scoreboard-default-deny": "Deployment/scoreboard,Deployment/scoreboard-public",
	"PodDisruptionBudget/scoreboard":        "Deployment/scoreboard",
	"ServiceMonitor/scoreboard":             "Service/scoreboard",
}

type selObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name   string            `yaml:"name"`
		Labels map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Selector    yaml.Node   `yaml:"selector"`
		PodSelector *npSelector `yaml:"podSelector"`
		Template    *struct {
			Metadata struct {
				Labels map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// CheckScoreboardSelectors takes the full `helm template charts/scoreboard` output
// (PDB and ServiceMonitor enabled) and returns one violation per difference from
// ScoreboardSelects. Each selector is read with the API's own meaning of an absent
// or empty selector: a Service without one picks nothing; a NetworkPolicy or
// ServiceMonitor without one, and an empty matchLabels, pick everything; a PDB
// without one picks nothing. Any matchExpressions is a violation (D7: matchLabels only).
func CheckScoreboardSelectors(doc []byte) []string {
	var objs []selObject
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	for {
		var o selObject
		if err := dec.Decode(&o); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return []string{fmt.Sprintf("parse helm output: %v", err)}
		}
		objs = append(objs, o)
	}
	var viol []string
	pods, svcs := map[string]map[string]string{}, map[string]map[string]string{}
	for _, o := range objs {
		switch {
		case o.Kind == "Deployment" && o.Spec.Template != nil:
			pods["Deployment/"+o.Metadata.Name] = o.Spec.Template.Metadata.Labels
		case o.Kind == "Service":
			svcs["Service/"+o.Metadata.Name] = o.Metadata.Labels
		case o.Kind == "Pod" || o.Spec.Template != nil:
			viol = append(viol, fmt.Sprintf("%s/%s: a Pod outside a Deployment is not in ADR-0059 D7's table", o.Kind, o.Metadata.Name))
		}
	}
	got := map[string]string{}
	for _, o := range objs {
		id := o.Kind + "/" + o.Metadata.Name
		var sel *npSelector // nil = picks nothing
		targets := pods
		switch o.Kind {
		case "Service":
			var m map[string]string
			if o.Spec.Selector.Kind != 0 {
				if err := o.Spec.Selector.Decode(&m); err != nil {
					viol = append(viol, fmt.Sprintf("%s: selector: %v", id, err))
				}
			}
			if len(m) != 0 {
				sel = &npSelector{MatchLabels: m}
			}
		case "NetworkPolicy":
			if sel = o.Spec.PodSelector; sel == nil {
				sel = &npSelector{}
			}
		case "Deployment", "PodDisruptionBudget", "ServiceMonitor":
			if o.Kind == "ServiceMonitor" {
				targets, sel = svcs, &npSelector{}
			}
			if o.Spec.Selector.Kind != 0 {
				sel = &npSelector{}
				if err := o.Spec.Selector.Decode(sel); err != nil {
					viol = append(viol, fmt.Sprintf("%s: selector: %v", id, err))
				}
			}
		default:
			continue
		}
		if _, dup := got[id]; dup {
			viol = append(viol, id+": rendered twice")
		}
		var picked []string
		if sel != nil {
			if len(sel.MatchExpressions) != 0 {
				viol = append(viol, id+": uses matchExpressions (ADR-0059 D7: matchLabels only)")
			}
			for name, labels := range targets {
				if labelsMatch(sel.MatchLabels, labels) {
					picked = append(picked, name)
				}
			}
		}
		sort.Strings(picked)
		got[id] = strings.Join(picked, ",")
	}
	ids := map[string]bool{}
	for id := range got {
		ids[id] = true
	}
	for id := range ScoreboardSelects {
		ids[id] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	for _, id := range sorted {
		want, inTable := ScoreboardSelects[id]
		have, rendered := got[id]
		switch {
		case !inTable:
			viol = append(viol, fmt.Sprintf("%s picks [%s] and is not in ADR-0059 D7's table: a new selector must be reviewed", id, have))
		case !rendered:
			viol = append(viol, fmt.Sprintf("%s is not in the render: extraction is broken or D7's object is gone", id))
		case have != want:
			viol = append(viol, fmt.Sprintf("%s picks [%s], want exactly [%s] (ADR-0059 D7)", id, have, want))
		}
	}
	return viol
}

func labelsMatch(sel, labels map[string]string) bool {
	for k, v := range sel {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}
