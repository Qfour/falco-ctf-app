package harness

import (
	"context"
	"html"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface/ingresspaths"
)

// appFixture is the table S6b will have ({/ Exact, /static/ Prefix}), so both
// kinds of row are seen working through the Proxy.
var appFixture = []ingresspaths.IngressPath{{Path: "/", PathType: "Exact"}, {Path: "/static/", PathType: "Prefix"}}

// identityHeaders lists the X-Auth-Request-* headers in h.
func identityHeaders(h http.Header) []string {
	var out []string
	for k := range h {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), identityHeaderPrefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// The Proxy splits by ingresspaths.RoutesToPublic: the public paths reach the
// public upstream with no X-Auth-Request-* header at all, the others the main
// one with the injected identity; and the refusal comes first, for both.
func TestAppProxy_ForwardsByTheTable(t *testing.T) {
	var hits atomic.Int32
	site := func(name string) *Site {
		s, err := NewSite(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, name+" ["+strings.Join(identityHeaders(r.Header), ",")+"] "+r.Header.Get(IdentityHeader))
		}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newProxy(ln, site("main"), nil, appFixture, "user1@e2e.test"); err == nil {
		t.Error("a table with no public upstream was accepted")
	}
	p, err := newProxy(ln, site("main"), site("public"), appFixture, "user1@e2e.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	// The main child sees the injected e-mail (and, as before this change, the
	// client's other X-Auth-Request-* headers); the public one sees none.
	const toMain = "main [X-Auth-Request-Email,X-Auth-Request-Groups,X-Auth-Request-User] user1@e2e.test"
	client := map[string]string{IdentityHeader: "user9@e2e.test", "X-Auth-Request-User": "user9", "X-Auth-Request-Groups": "admins"}
	for _, c := range [][2]string{
		{"/", "public [] "},
		{"/static/a.css", "public [] "},
		{"/static", "public [] "},
		{"/static/../static/a.css", "public [] "},
		{"/portal", toMain},
		{"/staticx", toMain},
		{"/api/state", toMain},
	} {
		body, _ := io.ReadAll(do(t, "GET", p.Origin()+c[0], client).Body)
		if string(body) != c[1] {
			t.Errorf("GET %s reached %q, want %q", c[0], body, c[1])
		}
	}
	// The refusal comes before the split: a foreign Origin on a public path, and
	// an internal path, reach neither child.
	before := hits.Load()
	for _, c := range []struct {
		path string
		hdr  map[string]string
	}{
		{"/static/a.css", map[string]string{"Origin": "https://evil.test"}},
		{"/", map[string]string{"Sec-Fetch-Site": "cross-site"}},
		{"/internal/exfil", nil},
	} {
		if code := do(t, "GET", p.Origin()+c.path, c.hdr).StatusCode; code != http.StatusForbidden {
			t.Errorf("GET %s %v: %d, want 403", c.path, c.hdr, code)
		}
	}
	if after := hits.Load(); after != before {
		t.Errorf("a refused request reached a child (%d -> %d)", before, after)
	}
}

// What the public face is sent has no identity header: stripIdentity removes them
// all, and an implementation that injects the identity (or removes only the
// e-mail) would be seen.
func TestStripIdentity_LeavesNoIdentityHeader(t *testing.T) {
	client := http.Header{}
	client.Set(IdentityHeader, "user9@e2e.test")
	client.Set("X-Auth-Request-User", "user9")
	client.Set("x-auth-request-preferred-username", "user9")
	client.Set("Accept", "text/html")
	h := client.Clone()
	stripIdentity(h)
	if got := identityHeaders(h); len(got) > 0 || h.Get("Accept") != "text/html" {
		t.Errorf("after stripIdentity: identity %v, Accept %q", got, h.Get("Accept"))
	}
	for name, impl := range map[string]func(http.Header){
		"injects the identity":   func(h http.Header) { stripIdentity(h); h.Set(IdentityHeader, "user1@e2e.test") },
		"removes only the email": func(h http.Header) { h.Del(IdentityHeader) },
		"removes nothing":        func(http.Header) {},
	} {
		h := client.Clone()
		impl(h)
		if len(identityHeaders(h)) == 0 {
			t.Errorf("planted %q: no identity header seen", name)
		}
	}
}

func TestCheckPublicFaceEnv_RejectsPlantedViolations(t *testing.T) {
	good := []string{"LISTEN_ADDR=127.0.0.1:9", "PUBLIC_EVENT_STARTS_AT=", "PUBLIC_EVENT_ENDS_AT="}
	if err := CheckPublicFaceEnv(good); err != nil {
		t.Fatal(err)
	}
	plus := func(kv string) []string { return append(append([]string(nil), good...), kv) }
	for _, c := range []struct {
		name string
		env  []string
	}{
		{"a flag file", plus("FLAGS_FILE=/f")},
		{"a DB", plus("SCOREBOARD_DB=/d")},
		{"a repeated name", plus("PUBLIC_EVENT_ENDS_AT=")},
		{"no LISTEN_ADDR", good[1:]},
		{"no schedule end", good[:2]},
		{"a name in the place of one", []string{good[0], good[1], "ADMIN_EMAILS=a@b"}},
		{"a malformed entry", []string{good[0], good[1], "PUBLIC_EVENT_ENDS_AT"}},
		{"a wildcard listen", []string{"LISTEN_ADDR=:8000", good[1], good[2]}},
		{"a non-loopback listen", []string{"LISTEN_ADDR=10.0.0.1:8000", good[1], good[2]}},
	} {
		if CheckPublicFaceEnv(c.env) == nil {
			t.Errorf("%s: accepted %v", c.name, c.env)
		}
	}
	for _, bad := range [][]ingresspaths.IngressPath{
		{{Path: "/", PathType: "Prefix"}},
		{{Path: "/x", PathType: "ImplementationSpecific"}},
		{{Path: "x", PathType: "Exact"}},
	} {
		if checkTable(bad) == nil {
			t.Errorf("checkTable accepted %+v", bad)
		}
	}
	if err := checkTable(ingresspaths.Paths); err != nil {
		t.Error(err)
	}
}

// The real binary in its public mode, as the harness starts it: it listens,
// serves its page at / (ADR-0059 S6b-3), answers 404 to every path outside its
// routes (all of the others below), and exits 0 on SIGTERM.
func TestRealBinary_PublicFace(t *testing.T) {
	root, err := RepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pub, err := StartPublicFace(ctx, buildScoreboard(t, root))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pub.Close)
	if err := pub.expectStatus(ctx, "/", http.StatusOK); err != nil {
		t.Errorf("public face GET /: %v", err)
	}
	for _, path := range []string{"/static/x", "/portal", "/api/state", "/healthz", "/metrics"} {
		if err := pub.expectStatus(ctx, path, http.StatusNotFound); err != nil {
			t.Errorf("public face GET %s: %v", path, err)
		}
	}
	pub.Close() // SIGTERM (exec reports the cancel as Wait's error; the exit code is the child's)
	if st := pub.cmd.ProcessState; st == nil || st.ExitCode() != 0 || !strings.Contains(pub.Logs(), `"msg":"public face listening"`) {
		t.Errorf("public face exit = %v (want 0 on SIGTERM), log:\n%s", st, pub.Logs())
	}
}

// The schedule is the child's other input (ADR-0059 D3): with the longest pair
// the page draws both ends with a date and an offset, and with none it draws no
// schedule line. The real binary draws the line, so a harness that dropped the
// values (or passed them to the wrong name) is seen here.
func TestRealBinary_PublicFaceSchedule(t *testing.T) {
	root, err := RepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	bin := buildScoreboard(t, root)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	page := func(starts, ends string) string {
		t.Helper()
		pub, err := StartPublicFaceScheduled(ctx, bin, starts, ends)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pub.Close)
		resp, err := http.Get(pub.URL() + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return html.UnescapeString(string(body)) // the template writes "+" as &#43;
	}
	const line = "開催日時: 2027年12月28日 10:00 (UTC+09:00) 〜 2027年12月28日 03:00 (UTC+00:00)"
	if got := page(LongestScheduleStart, LongestScheduleEnd); !strings.Contains(got, line) {
		t.Errorf("the longest schedule is not drawn as %q:\n%s", line, got)
	}
	if got := page("", ""); strings.Contains(got, "開催日時") {
		t.Errorf("no schedule, but the page draws a schedule line:\n%s", got)
	}
}
