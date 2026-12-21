package ingressparity

// ADR-0059 addendum 3 (10): the review floor puts the scoreboard chart's
// templates/*-public.yaml in T3 by file name. This test closes the weakness of a
// rule by name: in the render, an object's name begins with scoreboard-public if
// and only if the template it came from (helm's `# Source:` line) ends in
// -public.yaml. A public object in another file, or another object in a -public
// file, is red.

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// publicSource is the review floor's rule (^charts/scoreboard/templates/[^/]*-public\.yaml$)
// in the form helm writes a `# Source:` line: the chart's name, then the path
// under it. A -public.yaml in a directory below templates/ is not public.
var publicSource = regexp.MustCompile(`^scoreboard/templates/[^/]*-public\.yaml$`)

// publicNameViolations reads helm's output document by document (a line `---`
// starts one) and returns the violations, the number of objects and the number of
// public ones. An object without exactly one `# Source:` line is a violation:
// extraction that cannot pair a name with a file proves nothing.
func publicNameViolations(out string) (viol []string, objects, public int) {
	for _, doc := range strings.Split("\n"+out, "\n---\n") {
		var sources []string
		for _, line := range strings.Split(doc, "\n") {
			if s, ok := strings.CutPrefix(line, "# Source: "); ok {
				sources = append(sources, s)
			}
		}
		var obj struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
		}
		if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
			viol = append(viol, fmt.Sprintf("parse %v: %v", sources, err))
			continue
		}
		if obj.Kind == "" && obj.Metadata.Name == "" {
			continue
		}
		objects++
		if len(sources) != 1 {
			viol = append(viol, fmt.Sprintf("%s %s has %d `# Source:` lines, want 1", obj.Kind, obj.Metadata.Name, len(sources)))
			continue
		}
		byName := strings.HasPrefix(obj.Metadata.Name, PublicDeploymentName)
		byFile := publicSource.MatchString(sources[0])
		if byName {
			public++
		}
		if byName != byFile {
			viol = append(viol, fmt.Sprintf("%s %s comes from %s: a name beginning %s and a file ending -public.yaml go together (ADR-0059 addendum 3 (10))", obj.Kind, obj.Metadata.Name, sources[0], PublicDeploymentName))
		}
	}
	return viol, objects, public
}

func TestPublicObjectsComeFromPublicFiles(t *testing.T) {
	v12MustHelm(t)
	var recipe []string
	for _, r := range Recipes() {
		if r.Chart == "scoreboard" {
			recipe = r.Args
		}
	}
	if recipe == nil {
		t.Fatal("Recipes() has no scoreboard recipe")
	}
	for name, args := range map[string][]string{"defaults": nil, "V12 recipe": recipe, "everything on": scoreboardEverythingOn} {
		out, err := helmTemplate("scoreboard", args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		viol, objects, public := publicNameViolations(string(out))
		for _, v := range viol {
			t.Errorf("%s: %s", name, v)
		}
		if public == 0 || objects == public {
			t.Errorf("%s: %d objects, %d public: the render must hold both kinds, or the check proves nothing", name, objects, public)
		}
	}
}

// The planted cases, each a one-place change to the real render.
func TestPublicObjectsComeFromPublicFiles_PlantedCases(t *testing.T) {
	v12MustHelm(t)
	out, err := helmTemplate("scoreboard", scoreboardEverythingOn...)
	if err != nil {
		t.Fatal(err)
	}
	base := string(out)
	if v, _, _ := publicNameViolations(base); len(v) != 0 {
		t.Fatalf("control already violates: %v", v)
	}
	for _, m := range []struct{ name, old, new string }{
		{"a public object in a file not named -public", "# Source: scoreboard/templates/service-public.yaml\n", "# Source: scoreboard/templates/service-extra.yaml\n"},
		{"a public object in a -public file below templates/", "# Source: scoreboard/templates/service-public.yaml\n", "# Source: scoreboard/templates/sub/service-public.yaml\n"},
		{"another object in a -public file", "  name: scoreboard-public-allow\n", "  name: scoreboard-allow-2\n"},
		{"an object without a Source line", "# Source: scoreboard/templates/deployment-public.yaml\n", ""},
	} {
		t.Run(m.name, func(t *testing.T) {
			if strings.Count(base, m.old) != 1 {
				t.Fatalf("anchor %q occurs %d times in the render, want 1: the case is vacuous", m.old, strings.Count(base, m.old))
			}
			if v, _, _ := publicNameViolations(strings.Replace(base, m.old, m.new, 1)); len(v) == 0 {
				t.Fatalf("planted %q went undetected", m.name)
			}
		})
	}
}
