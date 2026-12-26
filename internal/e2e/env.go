//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

// caseLimit bounds one whole E2E case. It is the time a hung run takes to
// fail, not a duration any step waits for.
const caseLimit = 4 * time.Minute

// Env is one case's world: a fresh scoreboard child (own binary instance,
// own SQLite file), the recording proxy in front of it, the ttyd stub, the
// seeded state, and a browser (ADR-0031 D3: nothing is shared between
// cases, and they run one after another).
type Env struct {
	T      *testing.T
	Ctx    context.Context
	Root   string
	User   string
	Child  *harness.Scoreboard
	Public *harness.PublicFace
	Proxy  *harness.Proxy
	Stub   *harness.TLSStub
	Seeder *harness.Seeder
	// Plan is the catalog the child serves: content-derived expectations (a
	// hint's text, a forbidden rule's name) are read from it at run time.
	Plan *harness.Plan
	B    *Browser
}

// NewEnv starts the world and applies the named seed for user1. The binary comes
// from E2E_SCOREBOARD_BIN (built by Dockerfile.e2e like scoreboard/Dockerfile);
// without it the run fails — it never builds a substitute or skips.
func NewEnv(t *testing.T, seed string) *Env {
	t.Helper()
	return NewEnvScheduled(t, seed, "", "")
}

// NewEnvScheduled is NewEnv whose public face is given D3's event schedule (the
// two values the chart sets as PUBLIC_EVENT_STARTS_AT / _ENDS_AT; both empty =
// none). harness.LongestScheduleStart / End draw the longest schedule line.
func NewEnvScheduled(t *testing.T, seed, startsAt, endsAt string) *Env {
	t.Helper()
	bin := os.Getenv("E2E_SCOREBOARD_BIN")
	if bin == "" {
		t.Fatal(errNoBinary)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := harness.RepoRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), caseLimit)
	t.Cleanup(cancel)

	const user = "user1"
	email, err := harness.EmailFor(user)
	if err != nil {
		t.Fatal(err)
	}
	challenges := filepath.Join(root, "challenges")
	story := filepath.Join(root, "stories", "nimbusbreach-full", "story.gen.yaml")
	plan, err := harness.LoadPlan(challenges, story)
	if err != nil {
		t.Fatal(err)
	}

	// The proxy's address must be known before the child starts: it is the one
	// origin the child's origin guard accepts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://" + ln.Addr().String()

	stub, err := harness.NewTLSStub(user + "." + harness.TtydSuffix)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	t.Cleanup(stub.Close)

	child, err := harness.StartScoreboard(ctx, harness.ScoreboardConfig{
		Binary: bin, WorkDir: t.TempDir(),
		ChallengesDir: challenges, StoryFile: story,
		AllowedOrigin: origin, TtydSuffix: harness.TtydSuffix,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("scoreboard child log:\n%s", child.Logs())
		}
		child.Close()
	})

	// The public face (`scoreboard serve-public`, ADR-0059 D11): the proxy sends
	// it the public Ingress's paths, as the app host does.
	pub, err := harness.StartPublicFaceScheduled(ctx, bin, startsAt, endsAt)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("public face log:\n%s", pub.Logs())
		}
		pub.Close()
	})
	t.Logf("public face (serve-public) listening at %s", pub.URL())
	proxy, err := harness.NewAppProxy(ln, child, pub, email)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)

	seeder := harness.NewSeeder(child, email, plan)
	if err := seeder.Seed(ctx, seed, user); err != nil {
		t.Fatalf("seed %s: %v", seed, err)
	}

	b := NewBrowser(t, BrowserConfig{
		Proxy:        proxy,
		ExtraOrigins: []string{stub.Origin()},
		HostRules:    harness.HostResolverRules(map[string]string{stub.Host(): stub.Addr()}),
		SPKIHash:     stub.SPKIHash(),
	})
	return &Env{T: t, Ctx: ctx, Root: root, User: user, Child: child, Public: pub, Proxy: proxy, Stub: stub, Seeder: seeder, Plan: plan, B: b}
}

// Detail reads the user's journey over HTTP (not through the proxy, so it is
// not in the request log) and returns its "detail" object.
func (e *Env) Detail(mission string) map[string]any {
	e.T.Helper()
	j, err := e.Seeder.Journey(e.Ctx, e.User, mission)
	if err != nil {
		e.T.Fatalf("journey: %v", err)
	}
	d, _ := j["detail"].(map[string]any)
	if d == nil {
		e.T.Fatalf("journey has no detail: %v", j)
	}
	return d
}

// detailText is the visible text of the mission detail (#pane-journey-detail),
// the one region a case reads copy from (ADR-0031 D3).
const detailText = `(document.getElementById('pane-journey-detail') || {}).textContent || ''`

// storyScreen / detailScreen are the DOM predicates "the Story pane shows its
// Story screen (#story: the Chapters and their cards)" and "... its detail
// screen (#s/<id>: one mission, beside the terminal dock)". The portal rebuild
// (S8b) split the old one-page Story pane into these two views; a card on the
// Story screen (#pj-map li[data-mission]) opens the detail screen.
const (
	storyScreen  = `document.getElementById('pane-journey-page').dataset.mode === 'overview'`
	detailScreen = `document.getElementById('pane-journey-page').dataset.mode === 'work'`
)

// missionIs is the DOM predicate "the detail shows mission id".
func missionIs(id string) string {
	return `document.getElementById('pane-journey-detail').dataset.mission === ` + jsString(id)
}

// jsString renders s as a JavaScript string literal (JSON is a subset).
func jsString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err) // a Go string always marshals
	}
	return string(b)
}
