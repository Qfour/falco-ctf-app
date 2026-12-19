package ingressparity

// ADR-0059 V7 (stage S2). The table check with the real routes and its
// mutations: internal/scoreboard/ingress_apphost_test.go. FAILS without helm.

import (
	"sort"
	"strings"
	"testing"
)

func TestOverlaps(t *testing.T) {
	ex := func(p string) IngressEntry { return IngressEntry{p, "Exact"} }
	px := func(p string) IngressEntry { return IngressEntry{p, "Prefix"} }
	for _, c := range []struct {
		a, b IngressEntry
		want bool
	}{
		{ex("/portal"), ex("/portal"), true},
		{ex("/portal"), ex("/api/state"), false},
		{ex("/api/admin/reset"), px("/api/admin/"), true},
		{ex("/api/admin"), px("/api/admin/"), true}, // Prefix ignores its trailing "/"
		{ex("/api/adminx"), px("/api/admin/"), false},
		{px("/api/"), px("/api/admin/"), true},
		{px("/api/admin/"), px("/api/administer/"), false},
		{px("/"), ex("/portal"), true},
		{px("/static/"), px("/"), true},
		{ex("/"), px("/static/"), false},
		{px("/oauth2"), ex("/oauth2x"), false}, // element-wise
		{IngressEntry{"/x", "ImplementationSpecific"}, ex("/y"), true},
	} {
		if Overlaps(c.a, c.b) != c.want || Overlaps(c.b, c.a) != c.want {
			t.Errorf("Overlaps(%v, %v) (either order) != %v", c.a, c.b, c.want)
		}
	}
}

// V7 (b): the host rules and the Ingress count (defaults 1, journeyHost 3 from
// S5: operator, participant, public).
func TestV7b_AppHostRules(t *testing.T) {
	v12MustHelm(t)
	const host = "app.example.invalid"
	for _, c := range []struct {
		name  string
		args  []string
		names string
	}{
		{"chart defaults", nil, "scoreboard"},
		{"journeyHost = host", []string{"--set", "ingress.host=" + host, "--set", "ingress.journeyHost=" + host}, "scoreboard,scoreboard-journey,scoreboard-public"},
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
