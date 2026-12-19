package harness

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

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
}

// The real binary in its public mode, as the harness starts it: it listens,
// answers 404 to every path (no route until S5), and exits 0 on SIGTERM.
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
	for _, path := range []string{"/", "/static/x", "/portal", "/api/state", "/healthz", "/metrics"} {
		if err := pub.expectStatus(ctx, path, http.StatusNotFound); err != nil {
			t.Errorf("public face GET %s: %v", path, err)
		}
	}
	pub.Close() // SIGTERM (exec reports the cancel as Wait's error; the exit code is the child's)
	if st := pub.cmd.ProcessState; st == nil || st.ExitCode() != 0 || !strings.Contains(pub.Logs(), `"msg":"public face listening"`) {
		t.Errorf("public face exit = %v (want 0 on SIGTERM), log:\n%s", st, pub.Logs())
	}
}
