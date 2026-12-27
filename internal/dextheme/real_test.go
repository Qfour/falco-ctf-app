package dextheme

// T3b: V1 on the real theme. checkTheme runs on charts/dex-theme/files with the
// annotations parseChart decodes from charts/dex-theme/Chart.yaml (V1 (a)-(j),
// addendum 1 (2)(8)), and the rules that need the rendered chart run on
// `helm template charts/dex-theme` (V1 (a)'s 512 KiB, V1 (h)'s LICENSE outside
// the ConfigMap, V1 (i)'s keys, placement and contents). helm missing is a
// failure, not a skip (the V12 type: a skipped render check is a silently green
// one).

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// configMapLimit is D5's bound on the rendered ConfigMap, binaryData's base64
// included.
const configMapLimit = 512 * 1024

func realInput(t *testing.T) input {
	t.Helper()
	root := repoRoot(t)
	a, err := parseChart(realChartYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := os.ReadFile(filepath.Join(root, "internal", "scoreboard", "assets", "static", "tokens.css"))
	if err != nil {
		t.Fatal(err)
	}
	return input{os.DirFS(filepath.Join(root, "charts", "dex-theme", "files")), a, map[string][]byte{"themes/light/tokens.css": tokens}, dexVersions}
}

func readAll(t *testing.T, fsys fs.FS) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		files[p] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestADR0061_T3b_RealThemeIsClean(t *testing.T) {
	in := realInput(t)
	r := checkTheme(in)
	for _, v := range r.list {
		t.Errorf("%s %s: %s", v.rule, v.file, v.detail)
	}
	// What the checks extracted from the real theme is not empty: the 9 templates
	// parsed, every file a row of the table, each of the 7 pages rendered, the forms
	// of password, approval and device, URLs, field references and the 3 extra keys.
	st := r.st
	if st.templates != 9 || st.files != len(in.ann.paths) || st.files < 12 || st.pages < 7 || st.forms < 4 || st.urls == 0 || st.refs == 0 || st.extras != 3 {
		t.Fatalf("the checks read too little of the real theme: %+v", st)
	}
	files := readAll(t, in.fsys)
	// V1 (h), said once more without checkTheme: the copy is the app's tokens.css.
	if !bytes.Equal(files["themes/light/tokens.css"], in.copies["themes/light/tokens.css"]) {
		t.Error("themes/light/tokens.css is not a byte copy of internal/scoreboard/assets/static/tokens.css")
	}
	// T3b copies no font and no image. A font needs V1 (h)'s vendor copy and its
	// LICENSE outside the ConfigMap, and a binary file needs a row of
	// internal/sourcehygiene's closed set of binary paths; neither is checked or
	// listed yet, so adding one is red here until it is.
	for p := range files {
		if ext := path.Ext(p); ext == ".woff2" || ext == ".png" {
			t.Errorf("%s: a binary theme file without V1 (h)'s font checks and a binary-paths row", p)
		}
	}
}

// helmTemplateDexTheme renders charts/dex-theme the way platform's release does
// (no values) and returns helm's stdout.
func helmTemplateDexTheme(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	return helmTemplateChart(t, filepath.Join(repoRoot(t), "charts", "dex-theme"), args...)
}

// helmTemplateChart renders the chart at dir as the release dex-theme.
func helmTemplateChart(t *testing.T, dir string, args ...string) ([]byte, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm is not on PATH: ADR-0061 V1 (i) renders charts/dex-theme and may not be skipped (Dockerfile.test installs helm; a local run needs it too)")
	}
	cmd := exec.Command("helm", append([]string{"template", "dex-theme", dir}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, stderr.String())
	}
	return out, nil
}

// checkRendered is V1 (a)'s size, V1 (h)'s LICENSE and V1 (i)'s rendered half:
// the render is one ConfigMap named dex-theme and nothing else, at most
// configMapLimit bytes; data and binaryData share no key and together have
// exactly the table's keys; text is in data and .png / .woff2 in binaryData;
// each value is its file's bytes; no key is a LICENSE.
func checkRendered(out []byte, a annotations, files map[string][]byte) []string {
	bad := map[string]bool{}
	if len(out) > configMapLimit {
		bad["a-size"] = true
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	var docs []map[string]any
	for {
		var d map[string]any
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return []string{"i-render"}
		}
		if d != nil {
			docs = append(docs, d)
		}
	}
	if len(docs) != 1 {
		return append(slices.Sorted(maps.Keys(bad)), "i-render")
	}
	doc := docs[0]
	meta, _ := doc["metadata"].(map[string]any)
	if doc["apiVersion"] != "v1" || doc["kind"] != "ConfigMap" || meta == nil || meta["name"] != "dex-theme" || meta["namespace"] != nil {
		bad["i-render"] = true
	}
	for k := range doc {
		if !slices.Contains([]string{"apiVersion", "kind", "metadata", "data", "binaryData"}, k) {
			bad["i-render"] = true
		}
	}
	strs := func(v any) map[string]string {
		m := map[string]string{}
		if v == nil {
			return m
		}
		vm, ok := v.(map[string]any)
		if !ok {
			bad["i-render"] = true
			return m
		}
		for k, x := range vm {
			s, ok := x.(string)
			if !ok {
				bad["i-render"] = true
			}
			m[k] = s
		}
		return m
	}
	data, binary := strs(doc["data"]), strs(doc["binaryData"])
	keys := map[string]bool{}
	for k := range data {
		keys[k] = true
		if _, ok := binary[k]; ok {
			bad["i-keys"] = true
		}
	}
	for k := range binary {
		keys[k] = true
	}
	for k := range keys {
		if strings.Contains(strings.ToLower(k), "license") {
			bad["h-license"] = true
		}
		if _, ok := a.paths[k]; !ok {
			bad["i-keys"] = true
		}
	}
	for k, p := range a.paths {
		if !keys[k] {
			bad["i-keys"] = true
			continue
		}
		want := files[p]
		ext := path.Ext(p)
		if s, ok := binary[k]; ok {
			got, err := base64.StdEncoding.DecodeString(s)
			if ext != ".png" && ext != ".woff2" {
				bad["i-place"] = true
			} else if err != nil || !bytes.Equal(got, want) {
				bad["i-content"] = true
			}
			continue
		}
		if ext == ".png" || ext == ".woff2" {
			bad["i-place"] = true
		} else if data[k] != string(want) {
			bad["i-content"] = true
		}
	}
	return slices.Sorted(maps.Keys(bad))
}

func TestADR0061_V1i_RenderedConfigMapIsTheTable(t *testing.T) {
	in := realInput(t)
	out, err := helmTemplateDexTheme(t)
	if err != nil {
		t.Fatalf("helm template charts/dex-theme: %v", err)
	}
	if got := checkRendered(out, in.ann, readAll(t, in.fsys)); len(got) > 0 {
		t.Fatalf("the rendered ConfigMap breaks %v", got)
	}
	// The render read something: every row of the table is a key (checked above),
	// and the table has the 9 templates, the stylesheets and robots.txt. (T3b has no
	// .png or .woff2, so the render has no binaryData; the planted cases below hold
	// its placement.)
	if !bytes.Contains(out, []byte("\ndata:\n")) || !bytes.Contains(out, []byte("templates__password.html: |")) || len(in.ann.paths) < 12 {
		t.Fatalf("the render looks empty:\n%.400s", out)
	}
	// The chart takes no values (D5 / I7): any value fails the render.
	if out, err := helmTemplateDexTheme(t, "--set", "loginHint=x"); err == nil || !strings.Contains(err.Error(), "takes no values") {
		t.Fatalf("helm template charts/dex-theme --set loginHint=x: err %v, out %.200s", err, out)
	}
}

// chartCopy copies charts/dex-theme into a temporary directory and adds the
// given files under its files/.
func chartCopy(t *testing.T, extra map[string][]byte) string {
	t.Helper()
	src := filepath.Join(repoRoot(t), "charts", "dex-theme")
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	for p, b := range extra {
		if err := os.WriteFile(filepath.Join(dst, "files", filepath.FromSlash(p)), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// review R2#2: the template's two other branches, on a copy of the chart. The
// real theme has no binary file, so the real render never takes the binaryData
// branch, and no file outside the closed set reaches the fail.
func TestADR0061_V1i_ChartTemplateBranches(t *testing.T) {
	out, err := helmTemplateChart(t, chartCopy(t, map[string][]byte{"themes/light/x.png": []byte(goodPNG)}))
	if err != nil {
		t.Fatalf("helm template of the copy with a .png: %v", err)
	}
	var doc struct {
		Data       map[string]string `yaml:"data"`
		BinaryData map[string]string `yaml:"binaryData"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(doc.BinaryData["themes__light__x.png"])
	if err != nil || !bytes.Equal(got, []byte(goodPNG)) || len(doc.BinaryData) != 1 {
		t.Errorf("the .png is not binaryData themes__light__x.png with its bytes: binaryData %v (%v)", doc.BinaryData, err)
	}
	if _, ok := doc.Data["themes__light__x.png"]; ok || doc.Data["robots.txt"] == "" {
		t.Errorf("data has the .png, or lost robots.txt: %d keys", len(doc.Data))
	}
	out, err = helmTemplateChart(t, chartCopy(t, map[string][]byte{"themes/light/x.js": []byte("0\n")}))
	if err == nil || !strings.Contains(err.Error(), "files/themes/light/x.js is not .html, .css, .png, .woff2 or robots.txt") {
		t.Fatalf("helm template of the copy with a .js: err %v, out %.200s", err, out)
	}
}

// The planted cases of checkRendered, on a small theme and its render written
// out by hand.
func TestADR0061_V1i_PlantedRendersAreCaught(t *testing.T) {
	files := map[string][]byte{"robots.txt": []byte("User-agent: *\nDisallow: /\n"), "themes/light/a.png": []byte(goodPNG), "themes/light/a.css": []byte(".a { color: red; }\n")}
	a := annotations{paths: map[string]string{"robots.txt": "robots.txt", "themes__light__a.png": "themes/light/a.png", "themes__light__a.css": "themes/light/a.css"}}
	b64 := base64.StdEncoding.EncodeToString([]byte(goodPNG))
	render := func(data, binary map[string]string, more string) []byte {
		doc := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "dex-theme"}, "data": data, "binaryData": binary}
		b, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return append(append([]byte("---\n"), b...), more...)
	}
	goodData := func() map[string]string {
		return map[string]string{"robots.txt": string(files["robots.txt"]), "themes__light__a.css": string(files["themes/light/a.css"])}
	}
	goodBin := func() map[string]string { return map[string]string{"themes__light__a.png": b64} }
	with := func(m map[string]string, k, v string) map[string]string { m[k] = v; return m }
	without := func(m map[string]string, k string) map[string]string { delete(m, k); return m }
	big := map[string][]byte{}
	maps.Copy(big, files)
	big["robots.txt"] = bytes.Repeat([]byte("Disallow: /\n"), configMapLimit/12+1)
	cases := []struct {
		name  string
		out   []byte
		files map[string][]byte
		want  []string
	}{
		{"good", render(goodData(), goodBin(), ""), files, nil},
		{"a key in data and binaryData", render(with(goodData(), "themes__light__a.png", "x"), goodBin(), ""), files, []string{"i-keys"}},
		{"a key the table does not name", render(with(goodData(), "extra.css", "x"), goodBin(), ""), files, []string{"i-keys"}},
		{"a row of the table not rendered", render(without(goodData(), "robots.txt"), goodBin(), ""), files, []string{"i-keys"}},
		{"a .png in data", render(with(goodData(), "themes__light__a.png", "x"), map[string]string{}, ""), files, []string{"i-place"}},
		{"a .css in binaryData", render(without(goodData(), "themes__light__a.css"), with(goodBin(), "themes__light__a.css", "LmEge30K"), ""), files, []string{"i-place"}},
		{"a text value that is not its file", render(with(goodData(), "robots.txt", "User-agent: *\n"), goodBin(), ""), files, []string{"i-content"}},
		{"a binary value that is not its file", render(goodData(), with(goodBin(), "themes__light__a.png", "AAAA"), ""), files, []string{"i-content"}},
		{"a second document", render(goodData(), goodBin(), "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: x\n"), files, []string{"i-render"}},
		{"a Secret, not a ConfigMap", bytes.Replace(render(goodData(), goodBin(), ""), []byte("kind: ConfigMap"), []byte("kind: Secret"), 1), files, []string{"i-render"}},
		{"a namespace", bytes.Replace(render(goodData(), goodBin(), ""), []byte("    name: dex-theme\n"), []byte("    name: dex-theme\n    namespace: dex\n"), 1), files, []string{"i-render"}},
		{"another top-level field", render(goodData(), goodBin(), "immutable: true\n"), files, []string{"i-render"}},
		{"over 512 KiB", render(with(goodData(), "robots.txt", string(big["robots.txt"])), goodBin(), ""), big, []string{"a-size"}},
		{"a LICENSE key", render(with(goodData(), "LICENSE", "x"), goodBin(), ""), files, []string{"h-license", "i-keys"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := checkRendered(c.out, a, c.files); !slices.Equal(got, c.want) {
				t.Fatalf("rules %v, want exactly %v", got, c.want)
			}
		})
	}
}
