package edition_test

// ADR-0056 E2 (e8), the address column (amendment 34, A7-x PR 4f; the CoS's provisional decision of
// 2026-11-30, security-engineer's judgment pending at PR 4f's R1), through Spec.CheckBlocksAndClues
// on cluekind_test.go's edition: irregular addresses pass, evenly spaced ones are one violation of
// (e8) that names no word. This file goes with clueaddress.go if the decision is refused. Every
// address is a placeholder.

import (
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
)

func TestCheckBlocksAndClues_E8AddressColumn(t *testing.T) {
	irregular := []string{"10.4.17.203", "172.16.9.41", "10.0.0.17", "192.168.3.77", "10.0.0.203"}
	if err := ckE2(t, irregular); err != nil {
		t.Errorf("E2 = %v; want a column of irregular addresses accepted", err)
	}
	stepped := []string{"10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40", "10.0.0.50"}
	err := ckE2(t, stepped)
	vs := sbViolations(err)
	if len(vs) != 1 || vs[0].Rule != edition.RuleSpecQuestion || !strings.Contains(vs[0].Msg, "(e8)") || !strings.Contains(vs[0].Msg, "IPv4 addresses") || !strings.Contains(vs[0].Msg, "evenly spaced") {
		t.Fatalf("E2 = %v; want one violation of (e8)'s address column, evenly spaced", err)
	}
	ckNoWord(t, err, stepped)
}
