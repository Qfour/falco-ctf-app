package ingressparity

// ADR-0059 V7 (b) (stage S2a). FAILS without helm.

import (
	"sort"
	"strings"
	"testing"
)

// V7 (b): the host rules and the Ingress count (defaults 1, journeyHost 2).
func TestV7b_AppHostRules(t *testing.T) {
	v12MustHelm(t)
	const host = "app.example.invalid"
	for _, c := range []struct {
		name  string
		args  []string
		names string
	}{
		{"chart defaults", nil, "scoreboard"},
		{"journeyHost = host", []string{"--set", "ingress.host=" + host, "--set", "ingress.journeyHost=" + host}, "scoreboard,scoreboard-journey"},
	} {
		got, err := RenderIngresses(Recipe{Chart: "scoreboard", Args: c.args})
		if err != nil {
			t.Fatalf("%s: the render failed: %v", c.name, err)
		}
		var names []string
		for _, ing := range got {
			names = append(names, ing.Name)
			for _, h := range ing.Hosts {
				if h == "" || (c.args != nil && h != host) {
					t.Errorf("%s: %s has a rule with host %q", c.name, ing.Name, h)
				}
			}
			if len(ing.Hosts) == 0 {
				t.Errorf("%s: %s renders no rule", c.name, ing.Name)
			}
		}
		if sort.Strings(names); strings.Join(names, ",") != c.names {
			t.Errorf("%s: renders Ingresses %v, want %s", c.name, names, c.names)
		}
	}
	for _, c := range []struct {
		name, want string
		args       []string
	}{
		{"journeyHost differs from host", "must be empty or equal to ingress.host",
			[]string{"--set", "ingress.host=" + host, "--set", "ingress.journeyHost=journey.example.invalid"}},
		{"host empty, journeyHost empty", "ingress.host is empty", []string{"--set", "ingress.host="}},
		{"host empty, journeyHost set", "ingress.host is empty", []string{"--set", "ingress.host=", "--set", "ingress.journeyHost=" + host}},
	} {
		msg, err := HelmTemplateExpectFailure("scoreboard", c.args...)
		if err == nil || !strings.Contains(msg, c.want) {
			t.Errorf("%s: want the render to fail with %q, got err=%v:\n%s", c.name, c.want, err, msg)
		}
	}
}
