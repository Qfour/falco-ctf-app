// Command serve is `make e2e-serve` (ADR-0031 D1 (a)): the real scoreboard
// binary seeded to a named state, behind the identity-injecting proxy, so a
// person (or Claude in Chrome) can open the portal in an ordinary browser.
//
// It runs inside the e2e-serve image. The Makefile publishes its one port as
// 127.0.0.1:<port> only (on the host, nothing but the host itself reaches it);
// the scoreboard child listens on loopback inside the container, and the
// proxy's upstream is that child alone (harness.NewProxy takes no URL). See run
// for what the proxy does and does not refuse on the container's network. Configuration is SEED, AS, E2E_PORT and STORY, each validated; there
// is no other knob, and no secret or real flag is involved (FLAGS_FILE and
// ADMIN_EMAILS are never in the child's env: harness.CheckChildEnv).
//
// STORY names the story under /app/stories/ the child scores (catalog.ValidStoryName;
// default nimbusbreach-full, the 9/3 story). The seed fresh works with any story; clean-05
// and dirty-05 need the story to have 05-silent-search, and say so when it does not.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/e2e/harness"
)

var seedPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// defaultStory is the story the child scores when STORY is not set: the 9/3 story.
const defaultStory = "nimbusbreach-full"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e-serve:", err)
		os.Exit(1)
	}
}

func run() error {
	seed := os.Getenv("SEED")
	if !seedPattern.MatchString(seed) {
		return fmt.Errorf("SEED=%q is not one of: %s", seed, strings.Join(harness.SeedNames(), ", "))
	}
	user := os.Getenv("AS")
	if user == "" {
		user = "user1"
	}
	email, err := harness.EmailFor(user) // refuses anything but a valid username
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(os.Getenv("E2E_PORT"))
	if err != nil || port < 1024 || port > 65535 {
		return fmt.Errorf("E2E_PORT=%q must be a port between 1024 and 65535", os.Getenv("E2E_PORT"))
	}
	root := os.Getenv("E2E_ROOT")
	if root == "" {
		root = "/app"
	}
	bin := os.Getenv("E2E_SCOREBOARD_BIN")
	challenges := filepath.Join(root, "challenges")
	storyName := os.Getenv("STORY")
	if storyName == "" {
		storyName = defaultStory
	}
	if !catalog.ValidStoryName(storyName) {
		return fmt.Errorf("STORY=%q is not a story name (a directory under %s)", storyName, filepath.Join(root, "stories"))
	}
	story := filepath.Join(root, "stories", storyName, catalog.StoryFile)
	plan, err := harness.LoadPlan(challenges, story)
	if err != nil {
		return err
	}

	// The proxy listens on every interface of the container: docker's publish
	// (-p 127.0.0.1:P:P) is what restricts it to the host's loopback, and it
	// reaches the container through its bridge address, so a loopback-only bind
	// inside the container would be unreachable (and --network host, which
	// would allow one, is refused by V8).
	//
	// What the proxy's own checks add (harness.Proxy.refusal) is narrower than a
	// loopback bind: it serves only Host 127.0.0.1:<port> and refuses a foreign
	// Origin or Sec-Fetch-Site, so requests a BROWSER makes for another page or
	// for a DNS-rebound name get a 403. It does not refuse a non-browser client:
	// a process that can reach the container's bridge address (another container
	// on the same docker network) and sends Host 127.0.0.1:<port> with no Origin
	// is forwarded with the synthetic identity. That is the residual risk, and
	// it is bounded by what the identity is: a seeded, non-admin user of a
	// throw-away scoreboard with placeholder flags (FLAGS_FILE and ADMIN_EMAILS
	// never reach the child). The browser's origin is the published one, which
	// is the origin the child's guard must accept.
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	origin := fmt.Sprintf("http://127.0.0.1:%d", port)

	work, err := os.MkdirTemp("", "e2e-serve-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	startCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	child, err := harness.StartScoreboard(startCtx, harness.ScoreboardConfig{
		Binary: bin, WorkDir: work, ChallengesDir: challenges, StoryFile: story,
		AllowedOrigin: origin, TtydSuffix: harness.TtydSuffix,
	})
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer child.Close()
	if err := harness.NewSeeder(child, email, plan).Seed(startCtx, seed, user); err != nil {
		_ = ln.Close()
		return fmt.Errorf("seed %s: %w", seed, err)
	}
	// The same binary's public mode, behind the same proxy: the public Ingress's
	// paths go to it (ADR-0059 D11).
	pub, err := harness.StartPublicFace(startCtx, bin)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer pub.Close()
	proxy, err := harness.NewAppProxy(ln, child, pub, email)
	if err != nil {
		return err
	}
	defer proxy.Close()

	// The one URL to open (the site permission of a browser extension should
	// name this origin only).
	fmt.Printf("e2e-serve: story %s, seed %s as %s -> open %s/portal\n", storyName, seed, email, origin)
	select {
	case <-ctx.Done():
	case <-child.Done():
		return fmt.Errorf("the scoreboard child exited:\n%s", child.Logs())
	case <-pub.Done():
		return fmt.Errorf("the public face child exited:\n%s", pub.Logs())
	}
	return nil
}
