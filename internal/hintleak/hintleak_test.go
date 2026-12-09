package hintleak_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/hintleak"
)

func one(src, text string) []hintleak.Item { return []hintleak.Item{{Source: src, Text: text}} }

// TestHintLeakChecker_Mutation is ADR-0026 V6: the checker must be able to
// fail. Synthetic inputs pin each clause of the D5 rule; the replica cases
// mutate an in-memory copy of the REAL catalog.
func TestHintLeakChecker_Mutation(t *testing.T) {
	t.Run("synthetic", func(t *testing.T) {
		const hintOfB = "tarで固めてから外へ送り出す手順を考える"
		tests := []struct {
			name    string
			in      hintleak.Input
			wantRed bool
		}{
			{
				name: "a hint sentence of another mission mixed into a fixture is RED",
				in: hintleak.Input{
					Hints:   one("B hints[2]", hintOfB),
					Free:    one("A briefing", "全く関係のない導入文だけがここにある"),
					Targets: one("A/fixtures/welcome.txt", "ようこそ。"+hintOfB+"。以上。"),
				},
				wantRed: true,
			},
			{
				name: "a sentence that is also free-display text is GREEN",
				in: hintleak.Input{
					Hints:   one("B hints[2]", hintOfB),
					Free:    one("B briefing", "導入: "+hintOfB),
					Targets: one("A/fixtures/welcome.txt", hintOfB),
				},
				wantRed: false,
			},
			{
				// The 10-rune run "abcdefghij" exists only across the boundary of
				// two free items. Cut per item it is NOT free; if items were
				// joined it would be (the loose side this rule closes).
				name: "a run that straddles two free items is NOT counted as free (RED)",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "abcdefghijklm"),
					Free:    []hintleak.Item{{Source: "x", Text: "xxabcde"}, {Source: "y", Text: "fghijklm"}},
					Targets: one("A/fixtures/f", "..abcdefghijklm.."),
				},
				wantRed: true,
			},
			{
				name: "whitespace is removed before matching (RED)",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "ab cd ef gh ij kl"),
					Targets: one("A/fixtures/f", "abcdefghijkl"),
				},
				wantRed: true,
			},
			{
				name: "case is not folded (GREEN)",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "abcdefghijklm"),
					Targets: one("A/fixtures/f", "ABCDEFGHIJKLM"),
				},
				wantRed: false,
			},
			{
				// Pins n = 10 exactly: the shared run is 10 runes inside longer
				// texts (a 11/12-rune n would find nothing; a 9-rune n is covered below).
				name: "a shared run of exactly 10 runes is RED",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "xxabcdefghijyy"),
					Targets: one("A/fixtures/f", "..abcdefghij.."),
				},
				wantRed: true,
			},
			{
				// Window loop boundary: the only window of a 10-rune item is its last.
				name: "a hint item of exactly 10 runes (whitespace excluded) is RED",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "abcde fghij"),
					Targets: one("A/fixtures/f", "abcdefghij"),
				},
				wantRed: true,
			},
			{
				name: "ideographic space U+3000 and NBSP U+00A0 are removed (RED)",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "abcde\u3000fghij\u00a0klm"),
					Targets: one("A/fixtures/f", "abcdefghijklm"),
				},
				wantRed: true,
			},
			{
				name: "no NFKC: full-width letters differ from ASCII (GREEN)",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "\uff41\uff42\uff43\uff44\uff45\uff46\uff47\uff48\uff49\uff4a\uff4b"),
					Targets: one("A/fixtures/f", "abcdefghijk"),
				},
				wantRed: false,
			},
			{
				name: "9 shared runes are below the n-gram length (GREEN)",
				in: hintleak.Input{
					Hints:   one("B hints[1]", "abcdefghi"),
					Targets: one("A/fixtures/f", "..abcdefghi.."),
				},
				wantRed: false,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				vs, err := hintleak.Check(tt.in)
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				if got := len(vs) > 0; got != tt.wantRed {
					t.Fatalf("red=%v, want %v; violations=%d\n%s", got, tt.wantRed, len(vs), describe(vs))
				}
			})
		}
	})

	t.Run("empty or malformed input is an error, never a clean result", func(t *testing.T) {
		valid := hintleak.Input{Hints: one("h", "abcdefghijk"), Targets: one("f", "abcdefghijk")}
		noHints := valid
		noHints.Hints = nil
		noFixtures := valid
		noFixtures.Targets = nil
		for name, in := range map[string]hintleak.Input{"zero input": {}, "no hint item": noHints, "no target item": noFixtures} {
			if _, err := hintleak.Check(in); !errors.Is(err, hintleak.ErrEmptyInput) {
				t.Errorf("%s: err = %v, want ErrEmptyInput", name, err)
			}
		}
		// every item group is validated, not only the fixtures
		badFixture, badFree, badHint := valid, valid, valid
		badFixture.Targets = one("A/fixtures/binary", "abc\xff\xfedefghijk")
		badFree.Free = one("A/rule.yaml", "abc\xff\xfedefghijk")
		badHint.Hints = one("B hints[1]", "abc\xff\xfedefghijk")
		for want, in := range map[string]hintleak.Input{"A/fixtures/binary": badFixture, "A/rule.yaml": badFree, "B hints[1]": badHint} {
			if _, err := hintleak.Check(in); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("non-UTF-8 item %q: err = %v, want an error naming the item", want, err)
			}
		}
		// boundary: items shorter than n are valid input and simply yield no n-gram
		short := hintleak.Input{Hints: one("h", "abcdefghi"), Targets: one("f", "abcdefghi")}
		if vs, err := hintleak.Check(short); err != nil || len(vs) != 0 {
			t.Errorf("9-rune items: violations=%d err=%v, want a clean result", len(vs), err)
		}
	})

	// --- ADR-0043 D1: the predicate is sourcehygiene.Hidden ---------------------
	// A rune that is not White_Space but is invisible would split every window
	// across it and let a verbatim copy through. Every case builds its rune with
	// string(rune(...)): the test file itself carries no raw invisible character.
	hiddenIn := func(side string, r rune) hintleak.Input {
		with, without := "abcde"+string(r)+"fghijklm", "abcdefghijklm"
		if side == "hint" {
			return hintleak.Input{Hints: one("B hints[1]", with), Targets: one("A/fixtures/f", without)}
		}
		return hintleak.Input{Hints: one("B hints[1]", without), Targets: one("A/fixtures/f", with)}
	}
	wantHidden := func(t *testing.T, side string, r rune) {
		t.Helper()
		_, err := hintleak.Check(hiddenIn(side, r))
		if !errors.Is(err, hintleak.ErrFormatChar) {
			t.Errorf("U+%04X in a %s: err = %v, want ErrFormatChar", r, side, err)
		} else if want := fmt.Sprintf("U+%04X", r); !strings.Contains(err.Error(), want) {
			t.Errorf("U+%04X in a %s: error does not name the code point: %v", r, side, err)
		}
	}

	t.Run("V-a: every Cf, Variation_Selector, Other_Default_Ignorable, bidi, Cc (but TAB and LF) and Zl/Zp rune in a hint or target is an error", func(t *testing.T) {
		set := []rune{0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
		for r := rune(0); r <= unicode.MaxRune; r++ {
			switch {
			case r == '\t' || r == '\n': // the only controls a text may carry
			case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Variation_Selector, r), unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r),
				unicode.Is(unicode.Cc, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r): // a CR is placed alone, so it is not "before LF"
				set = append(set, r)
			}
		}
		seen := map[rune]bool{}
		n := 0
		for _, r := range set {
			if seen[r] {
				continue
			}
			seen[r] = true
			n++
			wantHidden(t, "hint", r)
			wantHidden(t, "target", r)
		}
		if n == 0 {
			t.Fatal("checked 0 runes: the set is empty, so this test proves nothing")
		}
		t.Logf("V-a: %d distinct runes, each as a hint and as a target (%d Check calls)", n, 2*n)
	})

	t.Run("V-b: the runes named in #511 are errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			r    rune
		}{
			{"U+034F COMBINING GRAPHEME JOINER", 0x034F},
			{"U+FE00 VARIATION SELECTOR-1 after a letter", 0xFE00},
			{"U+FE0F after a letter", 0xFE0F},
			{"U+3164 HANGUL FILLER", 0x3164},
			{"U+115F HANGUL CHOSEONG FILLER", 0x115F},
			{"U+FFA0 HALFWIDTH HANGUL FILLER", 0xFFA0},
			{"U+E0041 TAG LATIN CAPITAL LETTER A", 0xE0041},
			{"U+E0100 VARIATION SELECTOR-17", 0xE0100},
			{"U+202E RIGHT-TO-LEFT OVERRIDE", 0x202E},
			{"U+2066 LEFT-TO-RIGHT ISOLATE", 0x2066},
			{"U+0001 START OF HEADING (C0)", 0x0001},
			{"U+001B ESCAPE (C0)", 0x001B},
			{"U+007F DELETE", 0x007F},
			{"U+009B CONTROL SEQUENCE INTRODUCER (C1)", 0x009B},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wantHidden(t, "hint", tc.r)
				wantHidden(t, "target", tc.r)
			})
		}
	})

	t.Run("V-c: a context-legitimate rune is not an error and its window is not skipped", func(t *testing.T) {
		warn := string(rune(0x26A0)) + string(rune(0xFE0F)) // a non-ASCII So + one U+FE0F
		sameText := "注意" + warn + "ここから先は読まない"
		vs, err := hintleak.Check(hintleak.Input{Hints: one("B hints[1]", sameText), Targets: one("A/fixtures/f", sameText)})
		if err != nil {
			t.Fatalf("U+26A0 U+FE0F in a hint and a fixture: err = %v, want none", err)
		}
		windowSeen := false
		for _, v := range vs {
			if strings.Contains(v.Gram, warn) {
				windowSeen = true
			}
		}
		if len(vs) == 0 || !windowSeen {
			t.Errorf("the identical sentence must be reported, and a window must cover U+26A0 U+FE0F (the rune is not skipped): violations=%d windowSeen=%v", len(vs), windowSeen)
		}

		// A ZWJ between two non-ASCII So (a symbol need not be an emoji) is allowed in
		// context (ADR-0043 D2: it is accepted residue). Its window is still scanned.
		zwj := string(rune(0x2603)) + string(rune(0x200D)) + string(rune(0x2605))
		zwjText := "注意" + zwj + "ここから先は読まない"
		vs, err = hintleak.Check(hintleak.Input{Hints: one("B hints[1]", zwjText), Targets: one("A/fixtures/f", zwjText)})
		if err != nil {
			t.Fatalf("So + U+200D + So in a hint and a fixture: err = %v, want none", err)
		}
		zwjSeen := false
		for _, v := range vs {
			if strings.Contains(v.Gram, string(rune(0x200D))) {
				zwjSeen = true
			}
		}
		if len(vs) == 0 || !zwjSeen {
			t.Errorf("the identical sentence must be reported, and a violating n-gram must carry U+200D: violations=%d zwjSeen=%v", len(vs), zwjSeen)
		}

		const hint = "abcdefghijklm"
		// A hint item that starts with U+FEFF: the BOM is judged at the start of the item.
		vs, err = hintleak.Check(hintleak.Input{Hints: one("B hints[1]", string(rune(0xFEFF))+hint), Targets: one("A/fixtures/f", hint)})
		if err != nil {
			t.Errorf("a leading U+FEFF in a hint item: err = %v, want none", err)
		} else if len(vs) == 0 {
			t.Errorf("a leading U+FEFF in a hint item: the copied run must be reported, got no violation")
		}

		for name, fixture := range map[string]string{
			"a leading U+FEFF (BOM) in a fixture": string(rune(0xFEFF)) + hint,
			"CRLF in a fixture":                   "abcde\r\nfghijklm",
		} {
			vs, err := hintleak.Check(hintleak.Input{Hints: one("B hints[1]", hint), Targets: one("A/fixtures/f", fixture)})
			if err != nil {
				t.Errorf("%s: err = %v, want none", name, err)
			} else if len(vs) == 0 {
				t.Errorf("%s: the copied run must be reported, got no violation", name)
			}
		}
	})

	t.Run("V-d: free items are not subject to the rule", func(t *testing.T) {
		// Free items only ever REMOVE violations (a stricter scan of them would
		// only add errors for no gain), so they stay out of scope (ADR-0043 D1).
		for _, r := range []rune{0x200B, 0x034F} {
			free := hintleak.Input{Hints: one("B hints[1]", "abcdefghijklm"), Free: one("A briefing", "x"+string(r)+"y"), Targets: one("A/fixtures/f", "abcdefghijklm")}
			if _, err := hintleak.Check(free); err != nil {
				t.Errorf("U+%04X in a free item: err = %v, want none", r, err)
			}
		}
	})

	// --- replicas of the real tree --------------------------------------------
	// Each case edits a COPY of the tracked files (copyRepo) and runs the real
	// loaders (loadRepo), so the loader sequence itself is under test.
	controlRoot := copyRepo(t)
	control := loadRepo(t, controlRoot)

	t.Run("replica: unmutated copy is green in every scope (control)", func(t *testing.T) {
		for _, s := range control.scopes {
			if vs := check(t, control, s.name); len(vs) > 0 {
				t.Fatalf("scope %s is not clean before any mutation:\n%s", s.name, describe(vs))
			}
		}
	})

	// redSet runs every scope and returns the names that are RED.
	redSet := func(t *testing.T, r repoData) map[string]bool {
		t.Helper()
		red := map[string]bool{}
		for _, s := range r.scopes {
			vs := check(t, r, s.name)
			red[s.name] = len(vs) > 0
			t.Logf("scope %-40s red=%v (%d violation(s))", s.name, red[s.name], len(vs))
		}
		return red
	}
	// wantRed fails unless red == the expected set (derived from the manifests),
	// and unless the expectation itself is non-trivial (some RED and some GREEN).
	wantRed := func(t *testing.T, r repoData, red map[string]bool, expect func(scopeData) bool, why string, needGreen bool) {
		t.Helper()
		nRed, nGreen := 0, 0
		for _, s := range r.scopes {
			exp := expect(s)
			if exp {
				nRed++
			} else {
				nGreen++
			}
			if red[s.name] != exp {
				t.Errorf("scope %s: red=%v, want %v (%s)", s.name, red[s.name], exp, why)
			}
		}
		if nRed == 0 || (needGreen && nGreen == 0) {
			t.Fatalf("content の前提が変わった: the expectation derived from the manifests is trivial (%d RED / %d GREEN scopes) — this case no longer tests anything (%s)", nRed, nGreen, why)
		}
	}
	normalize := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, s)
	}

	t.Run("replica: 02's expected answer (14 runes) mixed into a fixture is RED", func(t *testing.T) {
		const id, answer = "02-credential-files", "cat /etc/shadow"
		root := copyRepo(t)
		r := loadRepo(t, root)
		full := r.scope(t, "full")
		// Preconditions: the answer really is a hint, and it is not free text.
		hinted := false
		for _, h := range full.in.Hints {
			if h.Source == id+" hints[3]" && strings.Contains(h.Text, answer) {
				hinted = true
			}
		}
		if !hinted {
			t.Fatalf("content の前提が変わった: %s hints[3] no longer carries the expected answer %q", id, answer)
		}
		for _, f := range full.in.Free {
			if strings.Contains(normalize(f.Text), normalize(answer)) {
				t.Fatalf("content の前提が変わった: the answer %q now appears in free-display text %s", answer, f.Source)
			}
		}
		addFixture(t, root, "01-initial-recon/fixtures/MUTATION.txt", "手順メモ\n  "+answer+"\n")
		vs := check(t, loadRepo(t, root), "full")
		if len(vs) == 0 {
			t.Fatal("the answer 'cat /etc/shadow' (14 runes without spaces) in a fixture was NOT detected in the full scope")
		}
		for _, v := range vs {
			if v.Target != "01-initial-recon/fixtures/MUTATION.txt" {
				t.Errorf("violation in an unmutated fixture: %s %q", v.Target, v.Gram)
			}
		}
		t.Logf("detected: %d violation(s), e.g. %q from %v", len(vs), vs[0].Gram, vs[0].HintSources)
	})

	t.Run("replica: a sentence free in the full catalog but not in one story is RED only there", func(t *testing.T) {
		const marker, hintHost, freeHost = "scope-marker-7f3a-sentence-alpha-beta", "01-initial-recon", "04-key-search"
		root := copyRepo(t)
		editJourney(t, root, hintHost, func(j *catalog.Journey) { addHint(j, "追加ヒント: "+marker) })
		editJourney(t, root, freeHost, func(j *catalog.Journey) { j.Briefing += "\n" + marker })
		addFixture(t, root, "13-archive-loot/fixtures/MUTATION.txt", marker)
		r := loadRepo(t, root)
		// RED where the marker is a hint but freeHost's briefing is not shown (no overlay
		// replaces a briefing, ADR-0057 addendum 13 (2)).
		wantRed(t, r, redSet(t, r), func(s scopeData) bool {
			return s.has(hintHost) && !s.has(freeHost)
		}, "hint host in scope, free host's briefing not shown", true)
	})

	// The two overlay cases below write their own synthetic narrative entries into the copy
	// (setNarrativeEntry), so they need no overlay of the real tree to hold an entry and no
	// narrative.yaml to exist. storiesRanking picks the story to write into: the stories (dir
	// names, in scope order) whose ranked lane in the unmutated copy has id and for which keep holds.
	storiesRanking := func(id string, keep func(scopeData) bool) []string {
		var out []string
		for _, s := range control.scopes {
			if name, ok := strings.CutPrefix(s.name, "story/"); ok && s.has(id) && keep(s) {
				out = append(out, name)
			}
		}
		return out
	}
	const synthBridge = "synthetic overlay bridge written by the replica test"

	// Guards ADR-0057 addendum 13 (2) on the hint-leak input path (V19): an entry with a
	// briefing is refused when the scope is read (catalog.LoadScored, then catalog.LoadHintInputs
	// on the seat, as loadScope reads it), so no overlay can take a challenge's briefing away
	// from what a scope shows for free. Until A7 PR2b this case was "a narrative override
	// REPLACES the briefing" (addendum 18 (2)). The same entry without the briefing is read and
	// applied first, so the refusal is the briefing's and not the entry's or the story's.
	t.Run("replica: a narrative entry with a briefing is refused when the scope is read (V19)", func(t *testing.T) {
		const id = "02-credential-files"
		stories := storiesRanking(id, func(scopeData) bool { return true })
		if len(stories) == 0 {
			t.Fatalf("content の前提が変わった: no story ranks %s; there is no story to write the entry into", id)
		}
		story := stories[0]
		root := copyRepo(t)
		chalDir, storyFile := filepath.Join(root, "challenges"), filepath.Join(root, "stories", story, "story.gen.yaml")
		read := func() (catalog.HintInputs, error) {
			scored, err := catalog.LoadScored(chalDir, storyFile, "")
			if err != nil {
				t.Fatalf("story %s: catalog.LoadScored: %v", story, err)
			}
			return catalog.LoadHintInputs(chalDir, storyFile, scored.SeatView().Catalog)
		}
		setNarrativeEntry(t, root, story, id, synthBridge)
		if shown, err := read(); err != nil || !slices.Contains(shown.BridgeOverridden, id) || shown.Journeys[id].Bridge != synthBridge {
			t.Fatalf("story %s: the entry for %s without a briefing must be read and applied (err %v)", story, id, err)
		}
		setNarrativeEntry(t, root, story, id, synthBridge, "briefing", "synthetic overlay briefing written by the replica test")
		_, err := read()
		var he *catalog.HintInputsError
		if !errors.As(err, &he) || he.Stage != catalog.HintStageNarrative || he.Path != filepath.Join(root, "stories", story, catalog.NarrativeFile) {
			t.Fatalf("story %s: err = %v; want the narrative stage of catalog.LoadHintInputs to refuse the entry", story, err)
		}
		if !strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), "briefing is not in the schema") {
			t.Fatalf("story %s: the error must name %s and the schema: %v", story, id, err)
		}
		t.Logf("story %s: %v", story, err)
	})

	// Guards ADR-0057 addendum 13 (2) (reworked in A7 PR2b, addendum 18 (2)): a narrative entry
	// is a bridge; the challenge's briefing is still shown, so it stays free, and the bridge is
	// not free (V20 holds it as a target). Two markers, each in a hint of 01 and in a fixture of
	// its own: the first is in 01's journey briefing too, the second in the bridge of a
	// bridge-only entry the test writes for 01 into a story that has no entry for it. The second
	// is the RED side: RED wherever 01 is ranked, the bridge-only story too (its bridge washes
	// nothing), so the GREEN of the first there is the briefing still being shown.
	t.Run("replica: a bridge-only narrative entry leaves the briefing free and the bridge not free", func(t *testing.T) {
		const id = "01-initial-recon"
		const inBriefing, inBridge = "bridge-only-marker-8b64-sentence-zeta-eta", "bridge-only-marker-2c7d-sentence-omicron-pi"
		const fixBriefing, fixBridge = "13-archive-loot/fixtures/MUTATION-briefing.txt", "13-archive-loot/fixtures/MUTATION-bridge.txt"
		bare := storiesRanking(id, func(s scopeData) bool { return !s.narrated[id] })
		if len(bare) == 0 {
			t.Fatalf("content の前提が変わった: every story that ranks %s already has a narrative entry for it (or none ranks it); there is no story for the bridge-only entry", id)
		}
		bridgeOnly := bare[len(bare)-1]
		root := copyRepo(t)
		editJourney(t, root, id, func(j *catalog.Journey) {
			j.Briefing += "\n" + inBriefing
			addHint(j, "追加ヒント: "+inBriefing)
			addHint(j, "追加ヒント: "+inBridge)
		})
		addFixture(t, root, fixBriefing, inBriefing)
		addFixture(t, root, fixBridge, inBridge)
		setNarrativeEntry(t, root, bridgeOnly, id, synthBridge+" "+inBridge)
		r := loadRepo(t, root)
		// Not a test of nothing: the bridge-only entry written above is the one applied.
		if bo := r.scope(t, "story/"+bridgeOnly); !bo.narrated[id] {
			t.Fatalf("story %s: the bridge-only entry written for %s is not applied; the case would test nothing", bridgeOnly, id)
		}
		t.Logf("bridge-only entry for %s written into story %s", id, bridgeOnly)
		redOf := map[string]map[string]bool{fixBriefing: {}, fixBridge: {}}
		for _, s := range r.scopes {
			vs := check(t, r, s.name)
			for _, v := range vs {
				if _, ok := redOf[v.Target]; !ok {
					t.Errorf("scope %s: a violation in an unmutated target: %s %q", s.name, v.Target, v.Gram)
					continue
				}
				redOf[v.Target][s.name] = true
			}
			t.Logf("scope %-40s briefing-fixture red=%v bridge-fixture red=%v", s.name, redOf[fixBriefing][s.name], redOf[fixBridge][s.name])
		}
		wantRed(t, r, redOf[fixBridge], func(s scopeData) bool { return s.has(id) },
			"01 in scope: the marker is a hint of 01 and free nowhere, the bridge-only entry's bridge included", true)
		// GREEN everywhere: 01's briefing is shown by every scope that ranks 01, the bridge-only
		// story included (an entry that touched the briefing would make that story red).
		for name, red := range redOf[fixBriefing] {
			if red {
				t.Errorf("scope %s: the marker in 01's briefing is red; the briefing is not shown there", name)
			}
		}
		// V20: the bridge of the entry is a target, red in the bridge-only story only.
		for _, s := range r.scopes {
			got := false
			for _, v := range s.rowLeaks {
				if v.Target != id+" bridge" {
					t.Errorf("scope %s: a row violation in an unmutated text: %s", s.name, v.Target)
				}
				got = true
			}
			if want := s.name == "story/"+bridgeOnly; got != want {
				t.Errorf("scope %s: bridge red=%v, want %v\n%s", s.name, got, want, describe(s.rowLeaks))
			}
		}
	})

	// Guards ADR-0057 addendum 21 (2), (5) (V24): a journey.yaml has no title, so no scope reads
	// one: a `title:` line written into one journey.yaml of the copy (appendFile; editJourney
	// would encode the field, not write the line the reader sees) stops the read of every scope
	// (full and each story) at the journeys stage of catalog.LoadHintInputs, naming the file and
	// the reason. Without the line the same copy reads, so the refusal is the title's. This
	// replaces the case "title is NOT free-display text": the name is the card's, and the
	// positive case for it (a card title is free, shown by the seat) is seat_test.go's.
	t.Run("replica: a title line in a journey.yaml stops the read of every scope (V24)", func(t *testing.T) {
		const id = "01-initial-recon"
		root := copyRepo(t)
		chalDir := filepath.Join(root, "challenges")
		manifests, err := filepath.Glob(filepath.Join(root, "stories", "*", "story.gen.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		scopes := append([]string{""}, manifests...)
		if len(scopes) < 2 {
			t.Fatalf("content の前提が変わった: %d scopes; want full and at least one story", len(scopes))
		}
		read := func(storyFile string) error {
			t.Helper()
			scored, err := catalog.LoadScored(chalDir, storyFile, "")
			if err != nil {
				t.Fatalf("scope %q: catalog.LoadScored: %v", storyFile, err)
			}
			_, err = catalog.LoadHintInputs(chalDir, storyFile, scored.SeatView().Catalog)
			return err
		}
		for _, sf := range scopes {
			if err := read(sf); err != nil {
				t.Fatalf("scope %q without the title line: %v", sf, err)
			}
		}
		p := filepath.Join(chalDir, id, "journey.yaml")
		appendFile(t, p, "title: a synthetic title written by the replica test\n")
		for _, sf := range scopes {
			err := read(sf)
			var he *catalog.HintInputsError
			if !errors.As(err, &he) || he.Stage != catalog.HintStageJourneys {
				t.Errorf("scope %q: err = %v; want the journeys stage of catalog.LoadHintInputs to refuse the title", sf, err)
				continue
			}
			if !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "title is not in the schema of journey.yaml") {
				t.Errorf("scope %q: the error must name %s and the reason: %v", sf, p, err)
			}
		}
	})

	for _, field := range []string{"tagline", "bridge"} {
		t.Run("replica: "+field+" is NOT free-display text — RED in every scope that has the mission", func(t *testing.T) {
			const id = "01-initial-recon"
			marker := "field-marker-3c9e-" + field + "-sentence-epsilon"
			root := copyRepo(t)
			editJourney(t, root, id, func(j *catalog.Journey) {
				switch field {
				case "tagline":
					j.Tagline += " " + marker
				case "bridge":
					j.Bridge += " " + marker
				}
				addHint(j, "追加ヒント: "+marker)
			})
			addFixture(t, root, "13-archive-loot/fixtures/MUTATION.txt", marker)
			r := loadRepo(t, root)
			red := redSet(t, r)
			// The marker is only in tagline/bridge + a hint: RED wherever the mission is in scope.
			// (A scope without it has no such hint, so it is GREEN; derive both from the manifests.)
			wantRed(t, r, red, func(s scopeData) bool { return s.has(id) }, field+" must not count as free text", false)
		})
	}

	t.Run("replica: text only in a rule.yaml COMMENT is not free; text in a displayed rule field is", func(t *testing.T) {
		const id = "01-initial-recon"
		for _, tc := range []struct {
			name, marker, ruleYAML string
			wantRed                bool
		}{
			{"comment only", "comment-marker-8b41-sentence-zeta-eta", "\n# {M}\n", true},
			{"displayed desc", "desc-marker-6a07-sentence-theta-iota",
				"\n- rule: Hygiene Test Rule\n  desc: {M}\n  condition: evt.type = open\n  output: x\n  priority: INFO\n", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := copyRepo(t)
				appendFile(t, filepath.Join(root, "challenges", id, "rule.yaml"), strings.ReplaceAll(tc.ruleYAML, "{M}", tc.marker))
				editJourney(t, root, id, func(j *catalog.Journey) { addHint(j, "追加ヒント: "+tc.marker) })
				addFixture(t, root, "13-archive-loot/fixtures/MUTATION.txt", tc.marker)
				r := loadRepo(t, root)
				for _, s := range r.scopes {
					if !s.has(id) {
						continue
					}
					if got := len(check(t, r, s.name)) > 0; got != tc.wantRed {
						t.Errorf("scope %s: red=%v, want %v", s.name, got, tc.wantRed)
					}
				}
			})
		}
	})

	t.Run("replica: a hint sentence in a NESTED fixture path is RED via the real loader", func(t *testing.T) {
		const marker, id = "nested-marker-1e55-sentence-kappa-lambda", "02-credential-files"
		root := copyRepo(t)
		editJourney(t, root, id, func(j *catalog.Journey) { addHint(j, "追加ヒント: "+marker) })
		addFixture(t, root, id+"/fixtures/a/b/x.txt", marker)
		r := loadRepo(t, root)
		if r.fixtureCount != control.fixtureCount+1 {
			t.Fatalf("fixture files scanned = %d, want %d (the nested file must be picked up)", r.fixtureCount, control.fixtureCount+1)
		}
		vs := check(t, r, "full")
		if len(vs) == 0 || vs[0].Target != id+"/fixtures/a/b/x.txt" {
			t.Fatalf("nested fixture not detected; violations=%d\n%s", len(vs), describe(vs))
		}
	})
}
