package main

// ADR-0057 D4 (S7a): openUnranked opens the lane's Store file only for a story with an
// unranked lane, beside SCOREBOARD_DB, and writes one boot record either way.

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/catalogtest"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

// unrankedTree writes two trigger challenges and a story of the first, with the second as
// its unranked lane when withLane.
func unrankedTree(t *testing.T, withLane bool) (chal, storyFile string) {
	t.Helper()
	chal = filepath.Join(t.TempDir(), "challenges")
	for id, rule := range map[string]string{"01-a": "rule-a", "02-u": "rule-u"} {
		if err := os.MkdirAll(filepath.Join(chal, id), 0o755); err != nil {
			t.Fatal(err)
		}
		y := "type: trigger\nexpectedRules: [" + rule + "]\n"
		if err := os.WriteFile(filepath.Join(chal, id, "falco-rule.yaml"), []byte(y), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var unranked []string
	rules := []string{"rule-a"}
	if withLane {
		unranked = []string{"02-u"}
		rules = append(rules, "rule-u")
	}
	storyFile = catalogtest.WriteStoryLanesWith(t, t.TempDir(), "lanes", catalogtest.Requirements{Rules: rules}, []string{"01-a"}, unranked)
	return chal, storyFile
}

func bootUnranked(t *testing.T, withLane bool) (unrankedLane, string, map[string]any) {
	t.Helper()
	chal, storyFile := unrankedTree(t, withLane)
	scored, err := catalog.LoadScored(chal, storyFile, "")
	if err != nil {
		t.Fatalf("LoadScored: %v", err)
	}
	dbDir := t.TempDir()
	var buf bytes.Buffer
	lane, err := openUnranked(slog.New(slog.NewJSONHandler(&buf, nil)), scored, chal, filepath.Join(dbDir, "scoreboard.db"))
	if err != nil {
		t.Fatalf("openUnranked: %v", err)
	}
	t.Cleanup(lane.close)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly one boot record, got %d: %s", len(lines), buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["msg"] != "unranked lane" || rec["level"] != "INFO" {
		t.Fatalf("record %v", rec)
	}
	return lane, dbDir, rec
}

func TestOpenUnranked_NoLaneNoFile(t *testing.T) {
	lane, dbDir, rec := bootUnranked(t, false)
	if lane.lane != nil || lane.store != nil {
		t.Fatal("a lane was built for a story without one")
	}
	if _, err := os.Stat(filepath.Join(dbDir, scoring.UnrankedDBFile)); !os.IsNotExist(err) {
		t.Fatalf("%s exists for a story without a lane (%v)", scoring.UnrankedDBFile, err)
	}
	if rec["store_opened"] != false {
		t.Fatalf("record %v", rec)
	}
}

func TestOpenUnranked_TheLaneHasItsOwnFile(t *testing.T) {
	lane, dbDir, rec := bootUnranked(t, true)
	if lane.lane == nil || lane.store == nil {
		t.Fatal("no lane for a story with one")
	}
	if _, err := os.Stat(filepath.Join(dbDir, scoring.UnrankedDBFile)); err != nil {
		t.Fatalf("%s: %v", scoring.UnrankedDBFile, err)
	}
	if ids := lane.lane.IDs(); len(ids) != 1 || ids[0] != "02-u" {
		t.Fatalf("lane %v", ids)
	}
	if rec["store_opened"] != true || rec["solved_loaded"] != float64(0) {
		t.Fatalf("record %v", rec)
	}
	if _, ok := lane.journeys["02-u"]; ok {
		t.Fatal("a journey for a challenge without journey.yaml")
	}
}
