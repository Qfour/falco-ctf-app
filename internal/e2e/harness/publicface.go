package harness

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface/ingresspaths"
)

// PublicFaceEnv is the whole environment of the public face child, in the
// order the chart's Deployment scoreboard-public sets it (ADR-0059 D7, D11):
// LISTEN_ADDR and D3's schedule, empty as the chart's default (I7). Nothing
// else, and never the parent's env.
var PublicFaceEnv = []string{"LISTEN_ADDR", "PUBLIC_EVENT_STARTS_AT", "PUBLIC_EVENT_ENDS_AT"}

// CheckPublicFaceEnv is the assertion StartPublicFace runs on the env it is
// about to give the child: exactly the names of PublicFaceEnv, each once, and a
// loopback listen address.
func CheckPublicFaceEnv(env []string) error {
	seen := map[string]string{}
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if _, dup := seen[k]; !ok || dup {
			return fmt.Errorf("harness: public face env entry %q is malformed or repeated", kv)
		}
		seen[k] = v
	}
	if len(seen) != len(PublicFaceEnv) {
		return fmt.Errorf("harness: public face env has %d names, want exactly %v", len(seen), PublicFaceEnv)
	}
	for _, k := range PublicFaceEnv {
		if _, ok := seen[k]; !ok {
			return fmt.Errorf("harness: public face env lacks %s (want exactly %v)", k, PublicFaceEnv)
		}
	}
	host, _, err := net.SplitHostPort(seen["LISTEN_ADDR"])
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("harness: public face LISTEN_ADDR %q must be a loopback IP literal and port", seen["LISTEN_ADDR"])
	}
	return nil
}

// PublicFace is a running `scoreboard serve-public` child: the process behind
// the public Ingress (ADR-0059 D7). The Proxy sends it the paths of
// ingresspaths.Paths and nothing else.
type PublicFace struct{ *process }

func (p *PublicFace) upstreamAddr() string { return p.addr }

// StartPublicFace runs bin (the cmd/scoreboard binary) as `serve-public` with
// PublicFaceEnv alone and returns once it accepts connections and answers
// /healthz 404: the scoring process answers 200 there, so a binary that ran the
// server instead of the public mode is refused.
func StartPublicFace(ctx context.Context, bin string) (*PublicFace, error) {
	return StartPublicFaceScheduled(ctx, bin, "", "")
}

// The longest schedule line the public page draws (ADR-0059 追補 5 (8)): two
// different offsets, so the end carries its date and offset too (schedule.go),
// and two-digit months and days (drawFull does not pad them, so a one-digit date
// is shorter). Pass them to StartPublicFaceScheduled.
const (
	LongestScheduleStart = "2027-12-28T10:00:00+09:00"
	LongestScheduleEnd   = "2027-12-28T03:00:00Z"
)

// StartPublicFaceScheduled is StartPublicFace with D3's schedule: the two values
// the chart's Deployment sets as PUBLIC_EVENT_STARTS_AT and PUBLIC_EVENT_ENDS_AT
// (both empty = no schedule line). They are the child's only other input; a value
// the child finds invalid is not an error here (it logs and shows no line, D3's
// fail-soft), so a case that expects the line checks the page.
func StartPublicFaceScheduled(ctx context.Context, bin, startsAt, endsAt string) (*PublicFace, error) {
	addr, err := freeLoopbackAddr()
	if err != nil {
		return nil, err
	}
	env := []string{"LISTEN_ADDR=" + addr, "PUBLIC_EVENT_STARTS_AT=" + startsAt, "PUBLIC_EVENT_ENDS_AT=" + endsAt}
	if err := CheckPublicFaceEnv(env); err != nil {
		return nil, err
	}
	p, err := startProcess(ctx, "public face", bin, []string{"serve-public"}, env, "", addr, `"msg":"public face listening"`)
	if err != nil {
		return nil, err
	}
	if err := p.expectStatus(ctx, "/healthz", http.StatusNotFound); err != nil {
		return nil, p.fail("public face", "/healthz", err)
	}
	if err := p.stillUp("public face", `"msg":"public face stopped"`); err != nil {
		return nil, err
	}
	return &PublicFace{p}, nil
}

// checkTable refuses a table ingresspaths.RoutesToPublic would read wrongly (it
// matches nothing for these): a path that is not absolute, a pathType other
// than Exact and Prefix, or the catch-all Prefix /. newProxy runs it.
func checkTable(table []ingresspaths.IngressPath) error {
	for _, e := range table {
		if !strings.HasPrefix(e.Path, "/") || (e.PathType != "Exact" && e.PathType != "Prefix") || (e.PathType == "Prefix" && e.Path == "/") {
			return fmt.Errorf("harness: public Ingress path %+v is not an Exact or a non-catch-all Prefix path", e)
		}
	}
	return nil
}
