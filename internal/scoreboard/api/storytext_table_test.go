package api

// ADR-0057 addendum 16 (2) and (9): the closed table of the string fields of GET /api/story's
// body (oapi.Story). Every string leaf is in one class: target (the story's text V21 holds to
// the hints, scope.StoryTextItems), card (scope.CardHintLeaks holds it; not held twice) or
// excluded (an identifier, an enum, a key or a value of the pinned ATT&CK table, with why).
//
// The tests: the string leaves of oapi.Story = the keys of the table; a story.yaml with a
// unique mark in every string field, through NewStoryView, has its marks at target paths only
// and at every one of them; those marks = the texts of scope.StoryTextItems (a bijection). The
// walker takes any type, so the table of the journey's rows (missionView, closedRow) can use it.
//
// Mutants (by hand, one at a time) and their killers: a row removed / a row of no field added
// (IsTheLeavesOfTheBody), acts[].intro classed excluded (TargetsCarryTheStoryText),
// StoryTextItems dropping the epilogue's text (TargetsAreStoryTextItems), the walker not going
// through a pointer (TestJSONStringWalker).

import (
	"encoding"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/attack"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak/scope"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/oapi"
)

// jsonLeaf is one string value of a body as encoding/json writes it, and its path: the json
// keys joined by ".", "[]" after the key of a slice ("acts[].title", "unranked[]"). A pointer
// is gone through (its target has the pointer's path).
type jsonLeaf struct{ path, value string }

var jsonMarshalerType, textMarshalerType = reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()

// walkJSON calls leaf for every string of t at its path. With v valid it walks the value (each
// element of a slice; a nil pointer has no leaf); with v the zero Value it walks the type (one
// element per slice). A field with no json name is under its Go name, as encoding/json writes
// it. What the walker cannot see as encoding/json does is an error, never a skipped field: a
// custom marshaler, a map, an interface, []byte, an embedded field.
func walkJSON(t reflect.Type, v reflect.Value, path string, leaf func(path string, v reflect.Value)) error {
	pt := reflect.PointerTo(t)
	if t.Implements(jsonMarshalerType) || pt.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) || pt.Implements(textMarshalerType) {
		return fmt.Errorf("%q: %s has its own marshaler", path, t)
	}
	switch t.Kind() {
	case reflect.Pointer:
		if !v.IsValid() {
			return walkJSON(t.Elem(), v, path, leaf)
		}
		if !v.IsNil() {
			return walkJSON(t.Elem(), v.Elem(), path, leaf)
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return fmt.Errorf("%q: %s is written as a string", path, t)
		}
		if !v.IsValid() {
			return walkJSON(t.Elem(), v, path+"[]", leaf)
		}
		for i := range v.Len() {
			if err := walkJSON(t.Elem(), v.Index(i), path+"[]", leaf); err != nil {
				return err
			}
		}
	case reflect.String:
		leaf(path, v)
	case reflect.Struct:
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			switch {
			case f.Anonymous: // encoding/json promotes its fields, exported or not
				return fmt.Errorf("%q: embedded field %s", path, f.Name)
			case !f.IsExported() || f.Tag.Get("json") == "-":
				continue
			case name == "":
				name = f.Name // what encoding/json writes for a field with no json name
			}
			if path != "" {
				name = path + "." + name
			}
			fv := reflect.Value{}
			if v.IsValid() {
				fv = v.Field(i)
			}
			if err := walkJSON(f.Type, fv, name, leaf); err != nil {
				return err
			}
		}
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint,
		reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
	default:
		return fmt.Errorf("%q: a %s (%s) is not a shape the walker reads", path, t.Kind(), t)
	}
	return nil
}

// jsonStringPaths is the set of paths of the string leaves of t, sorted.
func jsonStringPaths(t reflect.Type) ([]string, error) {
	set := map[string]bool{}
	err := walkJSON(t, reflect.Value{}, "", func(p string, _ reflect.Value) { set[p] = true })
	return slices.Sorted(maps.Keys(set)), err
}

// jsonStringLeaves is every string value of v with its path, in the order encoding/json
// writes them.
func jsonStringLeaves(v any) ([]jsonLeaf, error) {
	var out []jsonLeaf
	err := walkJSON(reflect.TypeOf(v), reflect.ValueOf(v), "", func(p string, s reflect.Value) { out = append(out, jsonLeaf{p, s.String()}) })
	return out, err
}

type storyTextClass string

const (
	classTarget   storyTextClass = "target"   // V21: scope.StoryTextItems
	classCard     storyTextClass = "card"     // scope.CardHintLeaks
	classExcluded storyTextClass = "excluded" // why says why
)

type storyTextRow struct {
	class storyTextClass
	why   string
}

const (
	whyStoryText = "the author's text, returned from start-up whatever the progress"
	whyCard      = "every card of the tree is a CardHintLeaks target"
	whyID        = "identifier with a closed grammar (ValidStoryName, ADR-0041; challenge id)"
	whyEnum      = "enum"
	whyATTACK    = "a value of the pinned ATT&CK table, not the author's (the card's techniqueId decides it)"
)

// storyStringTable is addendum 16 (2)'s table, one row per path. It is the source of truth.
var storyStringTable = map[string]storyTextRow{
	"title":          {classTarget, whyStoryText},
	"summary":        {classTarget, whyStoryText},
	"acts[].title":   {classTarget, whyStoryText + " (a journey row's chapter.title is the same value)"},
	"acts[].intro":   {classTarget, whyStoryText},
	"acts[].bridge":  {classTarget, whyStoryText},
	"epilogue.title": {classTarget, whyStoryText + " (the portal holds it back; the API does not)"},
	"epilogue.text":  {classTarget, whyStoryText + " (the portal holds it back; the API does not)"},

	"cards[].card.title":                      {classCard, whyCard},
	"cards[].card.summary":                    {classCard, whyCard},
	"cards[].card.attack.primary.techniqueId": {classCard, whyCard},
	"cards[].card.attack.also[].techniqueId":  {classCard, whyCard},
	"cards[].card.attack.primary.tacticName":  {classCard, whyCard + " (the same value as the card's attack.primary.tactic)"},
	"cards[].card.attack.also[].tacticName":   {classCard, whyCard + " (the same value as the card's attack.also[].tactic)"},

	"id":                            {classExcluded, whyID},
	"acts[].id":                     {classExcluded, whyID},
	"acts[].challenges[]":           {classExcluded, whyID},
	"unranked[]":                    {classExcluded, whyID},
	"cards[].id":                    {classExcluded, whyID},
	"matrix.columns[].challenges[]": {classExcluded, whyID},
	"landing":                       {classExcluded, whyEnum},
	"acts[].kind":                   {classExcluded, whyEnum},
	"cards[].type":                  {classExcluded, whyEnum},
	"cards[].lane":                  {classExcluded, whyEnum},
	"matrix.columns[].state":        {classExcluded, whyEnum},
	"matrix.columns[].reasonKey":    {classExcluded, "key (internal/attack, ^[a-z][a-z0-9-]*$); the sentence is the portal template's"},

	"matrix.version":                            {classExcluded, whyATTACK},
	"matrix.columns[].tacticId":                 {classExcluded, whyATTACK},
	"matrix.columns[].name":                     {classExcluded, whyATTACK},
	"cards[].card.attack.primary.tacticId":      {classExcluded, whyATTACK},
	"cards[].card.attack.also[].tacticId":       {classExcluded, whyATTACK},
	"cards[].card.attack.primary.techniqueName": {classExcluded, whyATTACK},
	"cards[].card.attack.also[].techniqueName":  {classExcluded, whyATTACK},
}

func TestStoryStringTable_IsTheLeavesOfTheBody(t *testing.T) {
	leaves, err := jsonStringPaths(reflect.TypeFor[oapi.Story]())
	if err != nil || len(leaves) == 0 {
		t.Fatalf("walking oapi.Story: %v leaves, %v (a walk that finds nothing is not a pass)", len(leaves), err)
	}
	for _, p := range leaves {
		if _, ok := storyStringTable[p]; !ok {
			t.Errorf("%q is a string leaf of oapi.Story and is not in the table (class it: target, card or excluded with why)", p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(storyStringTable)) {
		if !slices.Contains(leaves, p) {
			t.Errorf("the table's row %q is no string leaf of oapi.Story", p)
		}
		if r := storyStringTable[p]; !slices.Contains([]storyTextClass{classTarget, classCard, classExcluded}, r.class) || r.why == "" {
			t.Errorf("the table's row %q is %+v: a class of the three and a why are needed", p, r)
		}
	}
}

// The marks of the story.yaml and of the cards (markedStory).
var defMarkRE, cardMarkRE = regexp.MustCompile(`@d[0-9]{3}@`), regexp.MustCompile(`@c[0-9]{3}@`)

// fillMarks sets every string of v (fields, slices of 3, a map of 1, pointers) to a mark of next.
func fillMarks(v reflect.Value, next func() string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(next())
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillMarks(v.Elem(), next)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 3, 3))
		for i := range 3 {
			fillMarks(v.Index(i), next)
		}
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fillMarks(k, next)
		fillMarks(e, next)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(k, e)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillMarks(v.Field(i), next)
			}
		}
	}
}

// markedStory is a story.yaml with a unique mark ("@dNNN@") in every string field (but the id
// and the acts' ids and kinds, which NewStoryView holds to story.gen.yaml's), and its view: a
// prologue act, a main act, an act taken with from:, an unranked lane, a card outside the
// story and an excluded column. The cards' title and summary are marked "@cNNN@".
func markedStory(t *testing.T) (*catalog.StoryDef, *StoryView) {
	t.Helper()
	tbl, err := attack.Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.Check("Execution", "T1059.004"); err != nil {
		t.Fatalf("the synthetic card's technique: %v", err)
	}
	n := 0
	mark := func(kind string) func() string {
		return func() string { n++; return fmt.Sprintf("@%s%03d@", kind, n) }
	}
	def := &catalog.StoryDef{}
	fillMarks(reflect.ValueOf(def).Elem(), mark("d"))
	gen := &catalog.Story{
		ID: "story-s", Title: "story-s", Challenges: []string{"c-a", "c-b", "c-c"}, Unranked: []string{"c-u"},
		Source: catalog.StorySource{Acts: []catalog.StoryAct{
			{ID: "act-p", Kind: catalog.ActPrologue, Challenges: []string{"c-a"}},
			{ID: "act-m", Kind: catalog.ActMain, Challenges: []string{"c-b"}},
			{ID: "act-f", Kind: catalog.ActExtra, From: "other/act", Challenges: []string{"c-c"}},
		}},
	}
	def.ID = gen.ID
	for i, a := range gen.Source.Acts {
		def.Acts[i].ID, def.Acts[i].Kind = a.ID, a.Kind
	}
	ref, cardMark, prologue := catalog.TechniqueRef{Tactic: "Execution", TechniqueID: "T1059.004"}, mark("c"), true
	cards := catalog.Cards{"c-a": {Title: cardMark(), Summary: cardMark(), Prologue: &prologue}}
	matrix := catalog.Matrix{Version: "19", Columns: []catalog.MatrixColumn{
		{TacticID: "TA0002", Name: "Execution", Order: 1, State: catalog.ColumnCovered},
		{TacticID: "TA0043", Name: "Reconnaissance", Order: 2, State: catalog.ColumnExcluded, ReasonKey: "pre-compromise"},
	}}
	for _, id := range []string{"c-b", "c-c", "c-u", "c-x"} {
		cards[id] = catalog.Card{Title: cardMark(), Summary: cardMark(), Attack: &catalog.CardAttack{Primary: &ref, Also: []catalog.TechniqueRef{ref}}}
		matrix.Cards = append(matrix.Cards, catalog.MatrixCard{ChallengeID: id, Type: "trigger", TacticID: "TA0002"})
	}
	cat := catalog.Catalog{"c-a": {ID: "c-a", Type: "trigger"}}
	v, err := NewStoryView(StoryConfig{Story: gen, Def: def, Table: tbl, Cards: cards, Matrix: matrix}, cat, gen.Challenges)
	if err != nil {
		t.Fatalf("NewStoryView of the marked story: %v", err)
	}
	return def, v
}

// bodyLeaves are the string leaves of v's body (a leaf with no row is IsTheLeavesOfTheBody's).
func bodyLeaves(t *testing.T, v *StoryView) []jsonLeaf {
	t.Helper()
	leaves, err := jsonStringLeaves(v.body)
	if err != nil {
		t.Fatalf("walking the body: %v", err)
	}
	return leaves
}

func TestStoryStringTable_TargetsCarryTheStoryText(t *testing.T) {
	_, v := markedStory(t)
	marked := map[string]bool{}
	for _, l := range bodyLeaves(t, v) {
		class := storyStringTable[l.path].class
		if class == classTarget {
			if l.value == "" || defMarkRE.FindString(l.value) != l.value {
				t.Errorf("target %q is %q: a target carries the story.yaml's text and nothing else", l.path, l.value)
			}
			marked[l.path] = true
			continue
		}
		if m := defMarkRE.FindString(l.value); m != "" {
			t.Errorf("the story.yaml's text %s is at %q, which the table classes %s: text the body shows is a target", m, l.path, class)
		}
		if m := cardMarkRE.FindString(l.value); m != "" && class != classCard {
			t.Errorf("a card's text %s is at %q, which the table classes %s", m, l.path, class)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(storyStringTable)) {
		if storyStringTable[p].class == classTarget && !marked[p] {
			t.Errorf("target %q carries no text of the marked story.yaml (not in the body, or not from the story.yaml)", p)
		}
	}
}

func TestStoryStringTable_TargetsAreStoryTextItems(t *testing.T) {
	def, v := markedStory(t)
	var inBody, items []string
	for _, l := range bodyLeaves(t, v) {
		if storyStringTable[l.path].class == classTarget {
			inBody = append(inBody, l.value)
		}
	}
	for _, it := range scope.StoryTextItems(def) {
		items = append(items, it.Text)
	}
	slices.Sort(inBody)
	slices.Sort(items)
	if len(inBody) == 0 {
		t.Fatal("no target in the body of the marked story: a comparison of nothing is not a pass")
	}
	if !slices.Equal(inBody, items) {
		t.Errorf("the targets of GET /api/story and scope.StoryTextItems differ (V21 must hold exactly what the body shows):\n body:  %v\n items: %v", inBody, items)
	}
}

// The walker's own test: what it walks, and what it refuses.
type (
	walkName  string
	walkInner struct {
		S      string    `json:"s"`
		N      walkName  `json:"n"`
		P      *walkName `json:"p"`
		I      int       `json:"i"`
		Skip   string    `json:"-"`
		hidden string
	}
	walkOuter struct {
		Top   string       `json:"top,omitempty"`
		In    *walkInner   `json:"in"`
		PP    **walkInner  `json:"pp"`
		List  []walkInner  `json:"list"`
		PList []*walkInner `json:"plist"`
		Names []walkName   `json:"names"`
		Deep  [][]string   `json:"deep"`
		Bare  string
	}
	walkMap       struct{ M map[string]string }
	walkAny       struct{ A any }
	walkEmbedded  struct{ walkInner }
	walkMarshaler struct{ R json.RawMessage }
	walkBytes     struct{ B []byte }
)

func TestJSONStringWalker(t *testing.T) {
	got, err := jsonStringPaths(reflect.TypeFor[walkOuter]())
	want := []string{"Bare", "deep[][]", "in.n", "in.p", "in.s", "list[].n", "list[].p", "list[].s", "names[]", "plist[].n", "plist[].p", "plist[].s", "pp.n", "pp.p", "pp.s", "top"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("paths = %v, %v; want %v", got, err, want)
	}

	n := walkName("named")
	in := &walkInner{S: "s1", N: "n1", P: &n, Skip: "skipped", hidden: "hidden"}
	leaves, err := jsonStringLeaves(walkOuter{
		Top: "top", In: in, PP: &in, List: []walkInner{{S: "s2"}}, PList: []*walkInner{nil, {N: "n3"}},
		Names: []walkName{"a"}, Deep: [][]string{{"x", "y"}}, Bare: "b",
	})
	wantLeaves := []jsonLeaf{
		{"top", "top"}, {"in.s", "s1"}, {"in.n", "n1"}, {"in.p", "named"}, {"pp.s", "s1"}, {"pp.n", "n1"}, {"pp.p", "named"},
		{"list[].s", "s2"}, {"list[].n", ""}, {"plist[].s", ""}, {"plist[].n", "n3"},
		{"names[]", "a"}, {"deep[][]", "x"}, {"deep[][]", "y"}, {"Bare", "b"},
	}
	if err != nil || !slices.Equal(leaves, wantLeaves) {
		t.Errorf("leaves = %v, %v; want %v", leaves, err, wantLeaves)
	}

	// What the walker refuses: a leaf it cannot see is an error, not a skipped field.
	for _, x := range []any{walkMap{}, walkAny{}, walkEmbedded{}, walkMarshaler{}, walkBytes{}} {
		if p, err := jsonStringPaths(reflect.TypeOf(x)); err == nil {
			t.Errorf("%T: walked to %v, want an error", x, p)
		}
		if l, err := jsonStringLeaves(x); err == nil {
			t.Errorf("%T: leaves %v, want an error", x, l)
		}
	}
}
