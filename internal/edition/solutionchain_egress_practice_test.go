package edition_test

// The solution chains of the two questions of 51-nimbus-desk-egress (see solutionchain_practice_test.go
// for the rules of this family and its helpers): the README's "想定解" walked over the practice
// edition's committed evidence, and the value it ends on judged by the scoreboard's judge (edition.Judge over answers.tsv).
//
//   - dest-host: the egress gateway's deny lines of the nimbus-desk Pod -> the address (the dst
//     before its port) -> dns-answers.tsv, the query ids that returned it -> cluster-dns.log, the
//     query of that id.
//   - lookup-name: the three alerts of falco-alerts.jsonl -> the one of the Discovery stage (the
//     connection to the API server) -> its destination address -> the same two stages.

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// The files of 51's bundle and the facts of the README's stages.
const (
	scGatewayFile    = "egress-gateway.log"
	scAnswersFile    = "dns-answers.tsv"
	scQueriesFile    = "cluster-dns.log"
	scAlertsFile     = "falco-alerts.jsonl"
	scRuleDiscovery  = "Contact K8S API Server From Container"
	scDenyVerdict    = "deny"
	scDeskPodPattern = "nimbus-desk"
)

// scAlertFields is the output_fields of an alert of 51's falco-alerts.jsonl: the destination of a
// connection is its fd.name.
type scAlertFields struct {
	FDName string `json:"fd.name"`
}

// scAlert is a line of 51's falco-alerts.jsonl (a full alert).
type scAlert struct {
	Rule   string        `json:"rule"`
	Fields scAlertFields `json:"output_fields"`
}

// scEgress is what the walk of the two questions of 51 gives: the count of every stage the README
// states, and the name each question ends on ("" unless its last stage is exactly one query line).
// The addresses and ids are what the mutations of the tests break.
//
// Every field has a comment line above it, so that no two fields share a column block.
type scEgress struct {
	// Q5: the deny lines of the nimbus-desk Pod, and the distinct addresses they were denied to.
	DeskDenies, DenyAddrs int

	// Q5: the rows of dns-answers.tsv that returned the denied address, and the cluster-dns.log
	// lines of those rows' query ids.
	DestAnswers, DestQueries int

	// Q5: the denied address, the one answer row's query id, and the name the chain ends on (each
	// set only when the stage before it is exactly one).
	DestAddr, DestID, DestHost string

	// Q6: the alerts, the ones of the Discovery stage, and the distinct destination addresses of those.
	Alerts, Discovery, AlertAddrs int

	// Q6: the rows of dns-answers.tsv that returned those addresses, and the cluster-dns.log lines
	// of those rows' query ids.
	LookupAnswers, LookupQueries int

	// Q6: the destination address, the one answer row's query id, and the name the chain ends on.
	LookupAddr, LookupID, LookupName string
}

// scAddrOfEndpoint is the address of an "address:port" endpoint.
func scAddrOfEndpoint(s string) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.Addr{}, err
	}
	return ap.Addr(), nil
}

// scSolveEgress walks 51's README steps over files. An error is a record that cannot be read.
func scSolveEgress(files map[string][]byte) (scEgress, error) {
	var c scEgress
	gw, err := scLog(files, scGatewayFile)
	if err != nil {
		return c, err
	}
	rows, err := scTable(files, scAnswersFile, 2)
	if err != nil {
		return c, err
	}
	for _, r := range rows {
		if _, err := netip.ParseAddr(r[1]); err != nil {
			return c, fmt.Errorf("%s: an address column that is not an address", scAnswersFile)
		}
	}
	queries, err := scLog(files, scQueriesFile)
	if err != nil {
		return c, err
	}
	for _, q := range queries {
		if q.KV["id"] == "" || q.KV["query"] == "" {
			return c, fmt.Errorf("%s: a line without id or query", scQueriesFile)
		}
	}
	alerts, err := scJSONL[scAlert](files, scAlertsFile)
	if err != nil {
		return c, err
	}

	// resolve is the last two stages, for a set of addresses: the answer rows that returned one of
	// them, then the query lines of those rows' ids (their names, in the file's order, and the ids).
	resolve := func(addrs map[string]bool) (answers int, names, ids []string) {
		want := map[string]bool{}
		for _, r := range rows {
			if addrs[r[1]] {
				answers++
				want[r[0]] = true
				ids = append(ids, r[0])
			}
		}
		for _, q := range queries {
			if want[q.KV["id"]] {
				names = append(names, q.KV["query"])
			}
		}
		return answers, names, ids
	}

	// Q5: the denied destinations of the nimbus-desk Pod (the gateway names the address only).
	denied := map[string]bool{}
	for _, l := range gw {
		if l.KV["verdict"] != scDenyVerdict || !strings.Contains(l.KV["src_pod"], scDeskPodPattern) {
			continue
		}
		c.DeskDenies++
		a, err := scAddrOfEndpoint(l.KV["dst"])
		if err != nil {
			return c, fmt.Errorf("%s: a deny line whose dst is not an address:port", scGatewayFile)
		}
		denied[a.String()] = true
	}
	c.DenyAddrs = len(denied)
	answers, names, ids := resolve(denied)
	c.DestAnswers, c.DestQueries = answers, len(names)
	if c.DenyAddrs == 1 {
		for a := range denied {
			c.DestAddr = a
		}
	}
	if len(ids) == 1 {
		c.DestID = ids[0]
	}
	if c.DenyAddrs == 1 && answers == 1 && len(names) == 1 {
		c.DestHost = names[0]
	}

	// Q6: the alert of the Discovery stage (the connection to the API server), its destination.
	reached := map[string]bool{}
	for _, a := range alerts {
		c.Alerts++
		if a.Rule != scRuleDiscovery {
			continue
		}
		c.Discovery++
		_, dst, ok := strings.Cut(a.Fields.FDName, "->")
		if !ok {
			return c, fmt.Errorf("%s: a %s alert whose fd.name is not src->dst", scAlertsFile, scRuleDiscovery)
		}
		addr, err := scAddrOfEndpoint(dst)
		if err != nil {
			return c, fmt.Errorf("%s: a %s alert whose destination is not an address:port", scAlertsFile, scRuleDiscovery)
		}
		reached[addr.String()] = true
	}
	c.AlertAddrs = len(reached)
	answers, names, ids = resolve(reached)
	c.LookupAnswers, c.LookupQueries = answers, len(names)
	if c.AlertAddrs == 1 {
		for a := range reached {
			c.LookupAddr = a
		}
	}
	if len(ids) == 1 {
		c.LookupID = ids[0]
	}
	if c.Discovery == 1 && c.AlertAddrs == 1 && answers == 1 && len(names) == 1 {
		c.LookupName = names[0]
	}
	return c, nil
}

func scEgressOf(t *testing.T) (scPractice, scEgress) {
	t.Helper()
	p := scLoad(t, crossIRB)
	c, err := scSolveEgress(p.files)
	if err != nil {
		t.Fatalf("%s: the practice evidence cannot be read: %v", crossIRB, err)
	}
	return p, c
}

func TestSolutionChain_Egress_DestHost(t *testing.T) {
	p, c := scEgressOf(t)
	scWant(t, "Q5 deny lines of the nimbus-desk Pod", c.DeskDenies, 3)
	scWant(t, "Q5 distinct denied addresses", c.DenyAddrs, 1)
	scWant(t, "Q5 answer rows that returned the denied address", c.DestAnswers, 1)
	scWant(t, "Q5 query lines of that answer's id", c.DestQueries, 1)
	scAnswerIs(t, p, "dest-host", c.DestHost)
}

func TestSolutionChain_Egress_LookupName(t *testing.T) {
	p, c := scEgressOf(t)
	scWant(t, "Q6 alerts", c.Alerts, 3)
	scWant(t, "Q6 alerts of the Discovery stage", c.Discovery, 1)
	scWant(t, "Q6 distinct destination addresses of those", c.AlertAddrs, 1)
	scWant(t, "Q6 answer rows that returned the address", c.LookupAnswers, 1)
	scWant(t, "Q6 query lines of that answer's id", c.LookupQueries, 1)
	scAnswerIs(t, p, "lookup-name", c.LookupName)
}

// ---- the mutations ----

// scBreakEgress is the walk over a copy of the practice evidence after mutate broke it.
func scBreakEgress(t *testing.T, p scPractice, mutate func(files map[string][]byte)) scEgress {
	t.Helper()
	files := scClone(p.files)
	scFresh(t, files, scFreshAlert, scFreshExec, scFreshFid)
	mutate(files)
	got, err := scSolveEgress(files)
	if err != nil {
		t.Fatalf("the broken evidence cannot be read (a mutation changes the chain, not a record's form): %v", err)
	}
	return got
}

// scOtherQueryID is the id of a query line of the copy that is not id: the id of a query that is
// not the one the chain ends on.
func scOtherQueryID(t *testing.T, files map[string][]byte, id string) string {
	t.Helper()
	queries, err := scLog(files, scQueriesFile)
	if err != nil {
		t.Fatalf("%v", err)
	}
	for _, q := range queries {
		if q.KV["id"] != id {
			return q.KV["id"]
		}
	}
	t.Fatalf("%s: no query line with another id", scQueriesFile)
	return ""
}

func TestSolutionChain_Egress_DestHostBroken(t *testing.T) {
	p, c := scEgressOf(t)
	scNeed(t, "denied address", c.DestAddr)
	scNeed(t, "answer row", c.DestID)

	t.Run("a second query id returned the denied address", func(t *testing.T) {
		got := scBreakEgress(t, p, func(f map[string][]byte) {
			scAppend(t, f, scAnswersFile, scOtherQueryID(t, f, c.DestID), c.DestAddr)
		})
		scWant(t, "Q5 answer rows that returned the denied address", got.DestAnswers, 2)
		scWant(t, "Q5 query lines of those answers' ids", got.DestQueries, 2)
		if got.DestHost != "" {
			t.Fatalf("Q5: two queries that returned the address still end on a name")
		}
	})
	t.Run("the answer row of the denied address is gone", func(t *testing.T) {
		got := scBreakEgress(t, p, func(f map[string][]byte) {
			scEditRow(t, f, scAnswersFile, c.DestID, func([]string) []string { return nil })
		})
		scWant(t, "Q5 answer rows that returned the denied address", got.DestAnswers, 0)
		scWant(t, "Q5 query lines of those answers' ids", got.DestQueries, 0)
		if got.DestHost != "" {
			t.Fatalf("Q5: a chain without the answer row still ends on a name")
		}
	})
}

func TestSolutionChain_Egress_LookupNameBroken(t *testing.T) {
	p, c := scEgressOf(t)
	scNeed(t, "destination address", c.LookupAddr)
	scNeed(t, "answer row", c.LookupID)
	scNeed(t, "denied address", c.DestAddr)

	t.Run("a second alert of the Discovery stage to another destination", func(t *testing.T) {
		got := scBreakEgress(t, p, func(f map[string][]byte) {
			fields := map[string]any{"fd.name": "198.51.100.1:1->" + c.DestAddr + ":443"}
			scAppendJSON(t, f, scAlertsFile, map[string]any{"time": scFreshTime, "rule": scRuleDiscovery, "output_fields": fields})
		})
		scWant(t, "Q6 alerts of the Discovery stage", got.Discovery, 2)
		scWant(t, "Q6 distinct destination addresses of those", got.AlertAddrs, 2)
		scWant(t, "Q6 answer rows that returned the addresses", got.LookupAnswers, 2)
		if got.LookupName != "" {
			t.Fatalf("Q6: two Discovery alerts still end on a name")
		}
	})
	t.Run("a second query id returned the destination address", func(t *testing.T) {
		got := scBreakEgress(t, p, func(f map[string][]byte) {
			scAppend(t, f, scAnswersFile, scOtherQueryID(t, f, c.LookupID), c.LookupAddr)
		})
		scWant(t, "Q6 answer rows that returned the address", got.LookupAnswers, 2)
		scWant(t, "Q6 query lines of those answers' ids", got.LookupQueries, 2)
		if got.LookupName != "" {
			t.Fatalf("Q6: two queries that returned the address still end on a name")
		}
	})
}
