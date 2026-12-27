package dextheme

// T3b: the parser of charts/dex-theme's Chart.yaml annotation (ADR-0061 D5
// (i)-(vi), addendum 1 (2)) into the annotations checkTheme reads, and its
// planted cases. The encoding, decided here and recorded in the ADR's addendum:
//
//   - Chart.yaml has exactly one annotation, falco-ctf.dev/dex-theme, and no
//     other (a second annotation, under this prefix or not, is red).
//   - Its value is one JSON object (JSON is YAML, so platform's helmfile reads
//     Chart.yaml with readFile | fromYaml and the value with one more fromYaml)
//     with exactly the members contract, items, sha256, dex {chart, imageTag,
//     imageDigest}, csp and extraKeys, the names compared byte for byte (case
//     included): none missing, none null, no unknown member, no member twice
//     (at any depth), nothing after the object.
//   - contract is a JSON integer written without sign, fraction, exponent or
//     leading zero, >= 1. items maps a ConfigMap key to a path (strings).
//     extraKeys is a list of strings in strictly ascending order (no repeat).
//     csp holds the slot <dnsSuffix>; the parser splits at it and checkTheme
//     wants exactly one slot (i-csp).
//   - The value's bytes are printable ASCII (0x20-0x7E) and newlines, without a
//     backslash (addendum 2 (11) 2), checked before anything else.
//
// The values (the table against files/, the hash, the digest's form, the CSP's
// text, the key set, the version's tables) are checkTheme's rules, not the
// parser's: the parser only refuses an encoding that two readers could read
// two ways.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// annotationName is the one annotation of charts/dex-theme/Chart.yaml.
const annotationName = "falco-ctf.dev/dex-theme"

// cspSlot is the one place platform writes its dnsSuffix into the CSP.
const cspSlot = "<dnsSuffix>"

var contractForm = regexp.MustCompile(`^[1-9][0-9]*$`)

type themeJSON struct {
	Contract  json.RawMessage   `json:"contract"`
	Items     map[string]string `json:"items"`
	SHA256    *string           `json:"sha256"`
	Dex       *dexJSON          `json:"dex"`
	CSP       *string           `json:"csp"`
	ExtraKeys []string          `json:"extraKeys"`
}

type dexJSON struct {
	Chart       *string `json:"chart"`
	ImageTag    *string `json:"imageTag"`
	ImageDigest *string `json:"imageDigest"`
}

// parseChart reads Chart.yaml's bytes into the annotations checkTheme reads.
func parseChart(b []byte) (annotations, error) {
	var meta struct {
		Annotations map[string]string `yaml:"annotations"`
	}
	if err := yaml.Unmarshal(b, &meta); err != nil {
		return annotations{}, fmt.Errorf("Chart.yaml: %w", err)
	}
	return decodeAnnotations(meta.Annotations)
}

func decodeAnnotations(ann map[string]string) (annotations, error) {
	var a annotations
	for _, k := range slices.Sorted(maps.Keys(ann)) {
		if k != annotationName {
			return a, fmt.Errorf("an annotation other than %s: %q", annotationName, k)
		}
	}
	val, ok := ann[annotationName]
	if !ok {
		return a, fmt.Errorf("no annotation %s", annotationName)
	}
	// Addendum 2 (11) 2: the value is printable ASCII and newlines only, and has no
	// backslash, so no escape is left that JSON (encoding/json here) and YAML
	// (helmfile's fromYaml) could read two ways.
	for i := 0; i < len(val); i++ {
		if c := val[i]; c != '\n' && (c < 0x20 || c > 0x7E || c == 0x5C) {
			return a, fmt.Errorf("%s: byte 0x%02X at offset %d is not printable ASCII or a newline, or is a backslash", annotationName, c, i)
		}
	}
	if err := noDuplicateMembers([]byte(val)); err != nil {
		return a, err
	}
	// The member names are compared byte for byte before the struct decode:
	// encoding/json matches a struct field without regard to case, so "Sha256" or
	// "ImageDigest" would fill the field, while platform reads the exact name and
	// would find nothing there.
	dec := json.NewDecoder(strings.NewReader(val))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return a, fmt.Errorf("%s: %w", annotationName, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return a, fmt.Errorf("%s: something after the JSON object", annotationName)
	}
	if err := exactMembers("the object", top, topMembers); err != nil {
		return a, err
	}
	var dexTop map[string]json.RawMessage
	if err := json.Unmarshal(top["dex"], &dexTop); err != nil {
		return a, fmt.Errorf("%s: dex: %w", annotationName, err)
	}
	if err := exactMembers("dex", dexTop, dexMembers); err != nil {
		return a, err
	}
	sdec := json.NewDecoder(strings.NewReader(val))
	sdec.DisallowUnknownFields()
	var t themeJSON
	if err := sdec.Decode(&t); err != nil {
		return a, fmt.Errorf("%s: %w", annotationName, err)
	}
	var missing []string
	for name, absent := range map[string]bool{
		"contract": t.Contract == nil || string(t.Contract) == "null", "items": t.Items == nil, "sha256": t.SHA256 == nil,
		"dex": t.Dex == nil, "csp": t.CSP == nil, "extraKeys": t.ExtraKeys == nil,
	} {
		if absent {
			missing = append(missing, name)
		}
	}
	if t.Dex != nil {
		for name, absent := range map[string]bool{"dex.chart": t.Dex.Chart == nil, "dex.imageTag": t.Dex.ImageTag == nil, "dex.imageDigest": t.Dex.ImageDigest == nil} {
			if absent {
				missing = append(missing, name)
			}
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return a, fmt.Errorf("%s: missing or null members %q", annotationName, missing)
	}
	if !contractForm.Match(t.Contract) {
		return a, fmt.Errorf("%s: contract %s is not an integer >= 1 written plainly", annotationName, t.Contract)
	}
	contract, err := strconv.Atoi(string(t.Contract))
	if err != nil {
		return a, fmt.Errorf("%s: contract: %w", annotationName, err)
	}
	for i := 1; i < len(t.ExtraKeys); i++ {
		if t.ExtraKeys[i-1] >= t.ExtraKeys[i] {
			return a, fmt.Errorf("%s: extraKeys %q are not in strictly ascending order", annotationName, t.ExtraKeys)
		}
	}
	a.paths = t.Items
	a.sha256 = *t.SHA256
	a.chart = *t.Dex.Chart
	a.tag = *t.Dex.ImageTag
	a.digest = *t.Dex.ImageDigest
	a.csp = strings.Split(*t.CSP, cspSlot)
	a.extra = t.ExtraKeys
	a.contract = contract
	return a, nil
}

// topMembers and dexMembers are the member names of the annotation's object and
// of its dex member, sorted; exactly these, case included.
var (
	topMembers = []string{"contract", "csp", "dex", "extraKeys", "items", "sha256"}
	dexMembers = []string{"chart", "imageDigest", "imageTag"}
)

// exactMembers wants the object's member names to be exactly want, byte for byte.
func exactMembers(where string, obj map[string]json.RawMessage, want []string) error {
	if got := slices.Sorted(maps.Keys(obj)); !slices.Equal(got, want) {
		return fmt.Errorf("%s: the members of %s are %q, not exactly %q", annotationName, where, got, want)
	}
	return nil
}

// noDuplicateMembers refuses a JSON text in which an object names a member twice
// (encoding/json keeps the last one, other readers may keep the first).
func noDuplicateMembers(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		object bool
		seen   map[string]bool
		key    bool // the next token of this object is a member name
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", annotationName, err)
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name := tok.(string)
			if top.seen[name] {
				return fmt.Errorf("%s: member %q twice in one object", annotationName, name)
			}
			top.seen[name] = true
			top.key = false
			continue
		}
		if top != nil && top.object {
			top.key = true
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, seen: map[string]bool{}, key: true})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
	}
}

// repoRoot is the module root, found from the package directory go test runs in.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the package directory")
		}
		dir = parent
	}
}

func realChartYAML(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "charts", "dex-theme", "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func realAnnotationValue(t *testing.T) string {
	t.Helper()
	var meta struct {
		Annotations map[string]string `yaml:"annotations"`
	}
	if err := yaml.Unmarshal(realChartYAML(t), &meta); err != nil {
		t.Fatal(err)
	}
	v, ok := meta.Annotations[annotationName]
	if !ok {
		t.Fatalf("charts/dex-theme/Chart.yaml has no annotation %s", annotationName)
	}
	return v
}

func TestADR0061_T3b_ChartAnnotationParses(t *testing.T) {
	a, err := parseChart(realChartYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	if a.contract != 1 || !digestForm.MatchString(a.digest) {
		t.Errorf("contract %d, dex image digest %q", a.contract, a.digest)
	}
	// The dex version is one the version tables have (rule (j) checks the tables
	// themselves); no version literal here, so raising dex touches only
	// dex_versions_test.go and Chart.yaml.
	if !slices.ContainsFunc(dexVersions, func(v dexVersion) bool { return v.chart == a.chart && v.image == a.tag }) {
		t.Errorf("dex chart %q, image tag %q: no entry of dexVersions", a.chart, a.tag)
	}
	if !slices.Equal(a.csp, cspParts) || !slices.Equal(a.extra, extraKeys) {
		t.Errorf("csp %q, extraKeys %q", a.csp, a.extra)
	}
	// Every file of files/ is a row: the 9 templates, two stylesheets and robots.txt
	// at least.
	if len(a.paths) < 12 || len(a.sha256) != 64 {
		t.Errorf("items %d rows, sha256 %q", len(a.paths), a.sha256)
	}
}

// member rewrites one member of the annotation's JSON object (nil deletes it).
func member(t *testing.T, val, name string, raw any) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(val), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[name]; !ok && raw == nil {
		t.Fatalf("no member %s to delete", name)
	}
	// Encoded without HTML escaping: json.Marshal writes < and > (the CSP's slot) as
	// < / >, a backslash the parser refuses before the planted defect.
	encode := func(v any) []byte {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	}
	if raw == nil {
		delete(m, name)
	} else {
		m[name] = encode(raw)
	}
	return string(encode(m))
}

// textual replaces old (which must occur once) in the annotation's text.
func textual(t *testing.T, val, old, to string) string {
	t.Helper()
	if strings.Count(val, old) != 1 {
		t.Fatalf("%q does not occur exactly once in the annotation", old)
	}
	return strings.Replace(val, old, to, 1)
}

func TestADR0061_T3b_PlantedAnnotationsAreRefused(t *testing.T) {
	val := realAnnotationValue(t)
	good, err := decodeAnnotations(map[string]string{annotationName: val})
	if err != nil {
		t.Fatal(err)
	}
	dex := map[string]string{"chart": good.chart, "imageTag": good.tag, "imageDigest": good.digest}
	only := func(v string) map[string]string { return map[string]string{annotationName: v} }
	cases := []struct {
		name string
		ann  map[string]string
		want string
	}{
		{"no annotation", map[string]string{}, "no annotation"},
		{"a second annotation under the prefix", map[string]string{annotationName: val, "falco-ctf.dev/dex-theme-v2": "{}"}, "other than"},
		{"a second annotation outside the prefix", map[string]string{annotationName: val, "example.invalid/note": "x"}, "other than"},
		{"broken JSON", only(textual(t, val, `"contract": 1,`, `"contract": 1`)), "invalid character"},
		{"something after the object", only(val + "{}"), "after the JSON object"},
		{"an array, not an object", only(`[` + val + `]`), "cannot unmarshal array"},
		{"an unknown member", only(member(t, val, "note", "x")), "not exactly"},
		{"an unknown member of dex", only(member(t, val, "dex", map[string]string{"chart": good.chart, "imageTag": good.tag, "imageDigest": good.digest, "repository": "x"})), "not exactly"},
		{"contract missing", only(member(t, val, "contract", nil)), "not exactly"},
		{"items missing", only(member(t, val, "items", nil)), "not exactly"},
		{"sha256 missing", only(member(t, val, "sha256", nil)), "not exactly"},
		{"dex missing", only(member(t, val, "dex", nil)), "not exactly"},
		{"csp missing", only(member(t, val, "csp", nil)), "not exactly"},
		{"extraKeys missing", only(member(t, val, "extraKeys", nil)), "not exactly"},
		{"dex.imageDigest missing (addendum 1 (2))", only(member(t, val, "dex", map[string]string{"chart": good.chart, "imageTag": good.tag})), "not exactly"},
		{"dex not an object", only(member(t, val, "dex", "x")), "cannot unmarshal string"},
		{"dex null", only(member(t, val, "dex", json.RawMessage("null"))), "not exactly"},
		// review R2#1: a name that differs from the contract's only in case. Go's
		// struct decode would take it for the field; platform would not.
		{"Sha256 instead of sha256", only(textual(t, val, `"sha256": "`, `"Sha256": "`)), "not exactly"},
		{"Items instead of items", only(textual(t, val, `"items": {`, `"Items": {`)), "not exactly"},
		{"Contract instead of contract", only(textual(t, val, `"contract": 1,`, `"Contract": 1,`)), "not exactly"},
		{"dex.ImageDigest instead of dex.imageDigest", only(textual(t, val, `"imageDigest":`, `"ImageDigest":`)), "not exactly"},
		{"dex.imagedigest instead of dex.imageDigest", only(textual(t, val, `"imageDigest":`, `"imagedigest":`)), "not exactly"},
		// Addendum 2 (11) 2: the value's bytes. Each would decode as JSON to the same
		// or a harmless value; the parser refuses the byte itself.
		{"a path written with the escape of a dot (backslash u002e)", only(textual(t, val, `"robots.txt": "robots.txt",`, "\"robots.txt\": \"robots\x5cu002etxt\",")), "byte 0x5C"},
		{"a backslash escape of a quote", only(textual(t, val, `"robots.txt": "robots.txt",`, `"robots.txt": "robots.txt\"",`)), "byte 0x5C"},
		{"a tab as whitespace", only(textual(t, val, `"contract": 1,`, "\"contract\":\t1,")), "byte 0x09"},
		{"a carriage return", only(textual(t, val, `"contract": 1,`, "\"contract\": 1,\r")), "byte 0x0D"},
		{"a byte outside ASCII", only(textual(t, val, `"robots.txt": "robots.txt",`, "\"robots.txt\": \"robots.txt\xc3\xa9\",")), "byte 0xC3"},
		{"a DEL byte", only(textual(t, val, `"contract": 1,`, "\"contract\": 1,\x7f")), "byte 0x7F"},
		{"contract and Contract both", only(textual(t, val, `"contract": 1,`, `"contract": 1, "Contract": 2,`)), "not exactly"},
		{"dex.imageTag and dex.ImageTag both", only(textual(t, val, `"imageTag": "`+good.tag+`",`, `"imageTag": "`+good.tag+`", "ImageTag": "v0.0.0",`)), "not exactly"},
		{"sha256 null", only(textual(t, val, `"sha256": "`+good.sha256+`"`, `"sha256": null`)), "missing"},
		{"contract null", only(textual(t, val, `"contract": 1,`, `"contract": null,`)), "missing"},
		{"a member twice", only(textual(t, val, `"contract": 1,`, `"contract": 1, "contract": 2,`)), "twice"},
		{"an items row twice", only(textual(t, val, `"robots.txt": "robots.txt",`, `"robots.txt": "robots.txt", "robots.txt": "templates/login.html",`)), "twice"},
		{"contract as a string", only(textual(t, val, `"contract": 1,`, `"contract": "1",`)), "not an integer"},
		{"contract 1.0", only(textual(t, val, `"contract": 1,`, `"contract": 1.0,`)), "not an integer"},
		{"contract 0", only(textual(t, val, `"contract": 1,`, `"contract": 0,`)), "not an integer"},
		{"contract 01", only(textual(t, val, `"contract": 1,`, `"contract": 01,`)), "invalid character"},
		{"an items value that is not a string", only(textual(t, val, `"robots.txt": "robots.txt",`, `"robots.txt": 1,`)), "cannot unmarshal number"},
		{"extraKeys out of order", only(member(t, val, "extraKeys", []string{"appTopURL", "appLoginURL", "loginHint"})), "ascending"},
		{"extraKeys with a repeat", only(member(t, val, "extraKeys", []string{"appLoginURL", "appTopURL", "appTopURL", "loginHint"})), "ascending"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeAnnotations(c.ann)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want one that says %q", err, c.want)
			}
		})
	}
	// The same text with nothing planted decodes, so the cases above are red for
	// their one defect; so does the same object re-encoded by encoding/json.
	for _, v := range []string{val, member(t, val, "dex", dex)} {
		if _, err := decodeAnnotations(only(v)); err != nil {
			t.Fatalf("the unplanted annotation is refused: %v", err)
		}
	}
	// Chart.yaml naming the annotation twice is a YAML error, not the last one.
	twice := textual(t, string(realChartYAML(t)), "annotations:\n", "annotations:\n  "+annotationName+": \"{}\"\n")
	if _, err := parseChart([]byte(twice)); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("Chart.yaml with the annotation twice: err %v", err)
	}
}
