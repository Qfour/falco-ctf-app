// Command scoreboard ingests falcosidekick webhooks, attributes events to
// CTF users via the `ctf-<username>` namespace convention, and serves a
// live dashboard. See internal/scoreboard for the HTTP surface and
// internal/store for persistence guarantees.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/Qfour/falco-ctf-app/internal/board"
	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/api"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/detect"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ingest"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/publicface"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/serverutil"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

func main() {
	// The arguments choose the mode in modeOf and nowhere else (ADR-0059 D1, V3 (d)). It is the
	// first thing main does, and every mode but the server's ends the process in its case, so
	// nothing of the server (env, catalog, flags, store, listener) runs for `edition ...`
	// (ADR-0056 D20), for the public mode, or for arguments that name no mode (exit 2).
	// mode_test.go and editioncmd_source_test.go fix this shape by reading the source.
	switch modeOf(os.Args[1:], os.Stderr) {
	case modeServer:
	case modeEdition:
		os.Exit(runEdition(os.Args[2:], os.Stdout, os.Stderr))
	case modePublic:
		os.Exit(publicface.Run(os.Stdout))
	default:
		os.Exit(exitBadArgs)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	// ADR-0057 D1: an environment variable under the name the rename retired refuses to start
	// (an empty value too), before anything else of the environment is read (retired.go).
	if err := retiredEnvError(os.LookupEnv); err != nil {
		logger.Error("refusing to start", "err", err)
		os.Exit(1)
	}

	dbPath := serverutil.Env("SCOREBOARD_DB", "/var/lib/scoreboard/scoreboard.db")
	addr := serverutil.Env("LISTEN_ADDR", ":8000")
	// ADMIN_EMAILS is the operator allowlist verified against the
	// auth-policy-propagated X-Auth-Request-Email. It gates the admin writes
	// (POST /api/admin/*), the full-event views (GET /api/state and the operator
	// index GET /), and is the self-or-admin exception on the participant
	// self-scope read gate (P18: GET /api/users/{user}/{me,journey} — an admin
	// may read any user, a participant only their own). Empty = nobody
	// (fail-closed everywhere).
	//
	// EXPECTED_EMAIL_DOMAIN (ADR-0034 D5) is the domain of the canonical
	// `<seat>@<domain>` identity auth-policy stamps on every participant
	// request; "self" is exact equality with that form. Both values are
	// validated at boot (identityFromEnv): a domain or an admin email whose last
	// label is not a reserved name refuses to start.
	expectedEmailDomain, adminEmails, err := identityFromEnv(serverutil.Env)
	if err != nil {
		logger.Error("refusing to start", "err", err)
		os.Exit(1)
	}
	// HIDDEN_USERS (CEO/ops request) is a comma-separated allowlist of
	// scoreboard USERNAMES (not emails, unlike ADMIN_EMAILS) excluded from
	// the ranked leaderboard computeLeaderboard builds — both the operator
	// venue-projection dashboard (GET /api/state) and the rank/score fed into
	// each participant's own GET /api/users/{user}/me lookup. Intended for a
	// venue-demo account (e.g. "test1") an operator drives live during the
	// event: solving challenges / tripping Falco rules is fine, but its
	// progress must not appear on the leaderboard participants see. This is
	// a DISPLAY-ONLY suppression — scoring (webhook ingest, MarkSolved) is
	// completely unaffected, and a hidden user reading their own /me still
	// sees their real score. Empty (default) = nobody hidden.
	hiddenUsers := serverutil.SplitCSV(serverutil.Env("HIDDEN_USERS", ""))
	// ALLOWED_ORIGINS (P23-2) is the CSRF-mitigation allowlist the api
	// handler's origin guard checks every browser-facing state-changing
	// request against (POST /api/admin/*, /api/challenges/{cid}/submit[-detect],
	// /api/users/{user}/... writes — see internal/scoreboard/originguard).
	// Server-to-server routes (POST /internal/exfil/{cid}) are never gated by
	// this, so scoring/ingest is unaffected.
	//
	// Each entry is an exact scheme://host[:port] (no path, no trailing
	// slash). Pre-P19-2b (host-split topology) this held two entries, e.g.
	// "https://scoreboard.example.com,https://journey.example.com". P19-2b
	// (single origin): the admin and journey Ingress objects now share ONE
	// host, so this becomes a SINGLE value, e.g. "https://app.ctf-event.dev"
	// (REFACTORING.md P19-1's confirmed design). NEVER include a
	// `userN.<suffix>` ttyd origin here (security HIGH — see that doc).
	// Empty = every guarded request is DENIED (fail-closed, same posture as
	// ADMIN_EMAILS above): this is a brand-new control, so an operator who has
	// not yet configured it sees loud 403s on every submit/admin POST rather
	// than silently accepting an unvalidated Origin. The platform helmfile MUST
	// set this at deploy time to the real origin (I7: no real domain is
	// hardcoded in this repo). Local dev (docker-compose) sets it to
	// http://localhost:8000 so the bundled dashboard's own admin buttons keep
	// working.
	allowedOrigins := serverutil.SplitCSV(serverutil.Env("ALLOWED_ORIGINS", ""))
	// DOCS_BASE_URL is the origin of the participant docs site (a separate host,
	// e.g. https://docs.<suffix>). When set, the /journey API rewrites each
	// mission's relative docsUrl (/missions/<NN>-<slug>/) into an absolute URL so
	// the link resolves off-origin. Empty = keep the relative path (local dev,
	// where docs are served under the same host or not at all).
	//
	// P23-5: the participant docs Ingress this absolutised URL used to point
	// at has been removed (charts/docs/templates/ingress.yaml) — that
	// content is now in the portal's Home tab (internal/scoreboard/view/
	// home.go). The portal UI no longer renders docsUrl's VALUE into a
	// clickable href (it renders a fixed in-page Home-tab link instead — see
	// templates/portal.html's `docs` var), so DOCS_BASE_URL's absolutisation
	// is currently dead for UI purposes; it is left wired (env,
	// JourneyConfig.DocsBaseURL, api.Handler.docsURL) since docsUrl is still
	// a documented field in the /journey API response
	// (docs/openapi-scoreboard.yaml) and removing it is an API-contract
	// change outside this task's scope. docs-admin (P19-2b: now
	// charts/docs/templates/ingress-admin.yaml at path `/docs-admin` on the
	// single-origin host, not its own subdomain) is UNAFFECTED — this env
	// only ever fed the participant link, never the admin one.
	docsBaseURL := serverutil.Env("DOCS_BASE_URL", "")
	// PORTAL_TTYD_SUFFIX (P23-4) is the DNS suffix the portal's Terminal pane
	// uses to build each caller's OWN ttyd iframe src:
	// `https://<derived-username>.<PORTAL_TTYD_SUFFIX>` (see
	// view.renderPortal / portal.ttydURLFor, and api.NewUsernameDeriver for the
	// username derivation). This MUST equal charts/ctf-user's `dnsSuffix`
	// value (the per-user ttyd Ingress host is `<username>.<dnsSuffix>`
	// there too) or the iframe will 404 / point at the wrong host. Empty
	// (default, and every env before P19 lands) = the Terminal pane renders
	// its fail-safe "not configured" placeholder instead of an iframe —
	// there is no environment-agnostic default to guess (I7), same posture
	// as ALLOWED_ORIGINS/DOCS_BASE_URL above.
	//
	// P19-2b (single origin, confirmed value — REFACTORING.md P19-1): this
	// stays equal to dnsSuffix UNCHANGED (e.g. "ctf-event.dev") — ttyd keeps
	// its OWN per-user subdomain topology (`userN.ctf-event.dev`) even after
	// the portal/dashboard/docs-admin collapse onto a single origin
	// (`app.ctf-event.dev`). Only the FIXED-service host changed; this env's
	// meaning and value are untouched by P19-2b.
	//   - local/PoC (colima): the same "<ip>.nip.io"-style suffix passed to
	//     `deploy-user.sh --dns-suffix` (see charts/ctf-user/deploy-user.sh).
	//   - prod: dnsSuffix (e.g. "ctf-event.dev"). Operators wire this by hand
	//     alongside `deploy-user.sh --dns-suffix` / `--frame-ancestors` (that
	//     script's flag doc covers the companion ttyd-proxy CSP knob P23-3
	//     added, which the single-origin portal host must also be passed to
	//     — see charts/ctf-user/values.yaml ttyd.frameAncestors).
	//
	// Checked here, at boot, against the closed DNS name grammar
	// (internal/dnsname via view.ValidateTtydSuffix, ADR-0047 D6, app#532): the
	// value is concatenated into the portal's CSP frame-src and the iframe src,
	// so a value outside the grammar refuses to start instead of being served.
	// Empty stays valid ("not configured").
	portalTtydSuffix, err := ttydSuffixFromEnv(serverutil.Env)
	if err != nil {
		logger.Error("refusing to start", "err", err)
		os.Exit(1)
	}
	// FALCO_WEBHOOK_SHARED_SECRET / WEBHOOK_SECRET_MODE (ADR-WS-0006 Layer
	// 2, "実装引き渡し (software-engineer)" section): a static shared-secret
	// header falcosidekick's customHeaders config attaches to every
	// POST /falco/events, checked in constant time by
	// internal/scoreboard/ingest before RecordRuleFire/OnRuleFire ever run.
	// off (the default) reproduces today's behaviour exactly, so this ships
	// harmlessly independent of the paired platform PR (workspace#26) that
	// starts sending the header — sequencing between the two app/platform
	// PRs is NOT required (ADR-WS-0006 rollout step 4). warn/enforce are an
	// operator opt-in performed AFTER the platform side is live, and only
	// after warn has shown zero mismatches on genuine traffic for a full CTF
	// session. An unrecognised WEBHOOK_SECRET_MODE is a misconfiguration,
	// not something to silently coerce to "off" (an operator who thinks
	// enforce is protecting them must not discover otherwise from a typo) —
	// fail loud here, at boot, same posture as DETECT_RUNNER=k8s's required
	// envs above.
	webhookSharedSecret := serverutil.Env("FALCO_WEBHOOK_SHARED_SECRET", "")
	webhookSecretMode, err := ingest.ParseSecretMode(serverutil.Env("WEBHOOK_SECRET_MODE", string(ingest.SecretModeOff)))
	if err != nil {
		logger.Error("invalid WEBHOOK_SECRET_MODE", "err", err)
		os.Exit(1)
	}
	// Points policy (#40 self-service hints with a score penalty). PLACEHOLDER
	// defaults — the real per-solve award and per-hint-index penalty schedule are
	// CEO-confirmed event-tuning values (see scoring.DefaultHintPenalties:
	// HINT1=10/HINT2=30/HINT3=50). SCORE_POINTS_PER_SOLVE / SCORE_HINT_PENALTIES
	// override at deploy time; a negative entry is floored to 0 inside the
	// scoring layer (fail-closed: a hint reveal can never raise a score).
	// Empty/unset = the placeholder DefaultPointsPolicy.
	points := scoring.PointsPolicy{
		PerSolve:      serverutil.EnvInt("SCORE_POINTS_PER_SOLVE", scoring.DefaultPointsPerSolve),
		HintPenalties: hintPenaltySchedule(logger),
	}

	// The scored catalog comes from scoredFromEnv (catalog.go) and nowhere
	// else: it reads CHALLENGES_DIR / STORY_FILE / FLAGS_FILE and loads,
	// restricts and applies the per-event flags in one step. With FLAGS_FILE
	// set, a missing, un-rotated or malformed flag refuses startup instead of
	// leaving a challenge scored against the repository default.
	catCfg, scored, err := scoredFromEnv(serverutil.Env)
	challengesDir, storyFile, flagsFile := catCfg.challengesDir, catCfg.storyFile, catCfg.flagsFile
	if err != nil {
		// The next branch's record is read by platform scripts/verify.sh (msg only): contract-table row
		// "scoreboard の起動ログ". bootlog_contract_test.go pins the line order below.
		if errors.Is(err, catalog.ErrFlagOverrides) {
			logger.Error("flag overrides failed", "file", flagsFile, "err", err)
		} else {
			logger.Error("catalog load failed", "dir", challengesDir, "story_file", storyFile, "err", err)
		}
		os.Exit(1)
	}
	// ADR-0055 C7 / V7: a story whose scope holds a detect challenge does not start with the
	// detect runner off (detectreq.go). Before anything is opened (hint inputs, story view,
	// edition, store), so it refuses with nothing to close.
	if err := detectRunnerRequirementError(scored, serverutil.Env); err != nil {
		logger.Error("refusing to start", "err", err)
		os.Exit(1)
	}
	// order is the mission sequence the Journey UI walks: the story's
	// explicit challenge order when one is pinned, otherwise the catalog's
	// sorted ids (NN- prefixes sort into 01..10 sequence).
	cat, storyID, order := scored.Catalog, scored.StoryID, scored.Order
	// What the participant is shown of the journeys and the rules, read by
	// catalog.LoadHintInputs (ADR-0056 A4e-2c, V89): the one reader, which the
	// event validator's B5 also uses, so B5 checks what this server shows.
	//   - Journey UI content (title/tagline/briefing/steps/hints/docsUrl).
	//     Optional per challenge; a missing journey.yaml just yields no briefing
	//     for that mission and the UI degrades gracefully (the portal's
	//     "briefing in preparation" placeholder).
	//   - ADR-0014: a story may additively override briefing/bridge per
	//     challengeId via stories/<name>/narrative.yaml, sitting alongside
	//     story.gen.yaml. Optional; absent file (the common case) is a no-op, and
	//     no story (STORY_FILE empty) reads no narrative.
	//   - Falco rule excerpts (display-only, Story tab's "Falco Rule" panel, P23
	//     Story-as-docs). Same source challenges/<NN>-<slug>/rule.yaml the old
	//     docs-site has always rendered; fail-soft per challenge (missing file =
	//     no panel), loud error on malformed YAML (content mistake, see
	//     catalog.LoadRuleExcerpts doc).
	// A failure is logged with the record of its step (logHintInputsFailure).
	shown, err := catalog.LoadHintInputs(challengesDir, storyFile, cat)
	if err != nil {
		logHintInputsFailure(logger, err)
		os.Exit(1)
	}
	journeys, falcoRules := shown.Journeys, shown.Excerpts
	// Unified hints Phase 1: advisory validation of JourneyHint.RuleRefs
	// against this mission's rule.yaml / falco-rule.yaml rule names. Warn-only
	// (fail-soft) — a bad ref is a content typo in display copy, not a
	// scoring/security defect, so it must not block boot (catalog.
	// ValidateHintRuleRefs doc).
	for _, w := range catalog.ValidateHintRuleRefs(journeys, cat, falcoRules) {
		logger.Warn("journey hint ruleRef validation", "detail", w)
	}
	logger.Info("catalog loaded", "dir", challengesDir, "challenges", cat.IDs(), "journeys", len(journeys), "falco_rule_excerpts", len(falcoRules), "docs_base_url", docsBaseURL, "portal_ttyd_suffix", portalTtydSuffix, "flag_overrides", flagsFile != "", "story", storyID, "webhook_secret_mode", string(webhookSecretMode), "webhook_secret_set", webhookSharedSecret != "")

	// ADR-0057 D7 (S7b): GET /api/story's body and the journey rows' card, act and
	// chapter, built once from the story and every challenge's card (story.go). A card
	// or the ATT&CK table that cannot be read refuses the start. The record is
	// app-internal (platform does not read it).
	storyView, err := loadStoryView(scored)
	if err != nil {
		logger.Error("story view failed", "err", err)
		os.Exit(1)
	}
	logger.Info("story view loaded", "story", storyID)

	// ADR-0056 (D8, D9, D16): the event edition's answers table of the investigate
	// challenges. startEdition (edition.go) logs the refusal, which platform
	// scripts/verify.sh reads (contract-table row "scoreboard の起動ログ"), and this
	// exits right after it; nothing is logged when there is no table and none is
	// needed. The Judge goes to the handler, which hands it to the Grader (A3a); the
	// run id (the variable of the `edition loaded` record) goes with it, for the gauge
	// scoreboard_edition_loaded_info (A4f).
	editionJudge, editionRunID, err := startEdition(logger, catCfg, scored)
	if err != nil {
		os.Exit(1)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		logger.Error("store open failed", "path", dbPath, "err", err)
		os.Exit(1)
	}
	defer st.Close()
	logger.Info("store opened", "path", dbPath, "solved_loaded", st.SolvedCount(), "solved_at_unparsed", st.UnparsedSolveTimes(),
		"hint_after_solve_unordered", st.HintAfterSolveUnordered())
	// app#403: the display-name rule is enforced on write only; surface rows
	// saved before it tightened (count + seats, never the value).
	warnStoredDisplayNames(logger, st)
	// app#439: the user slug is enforced on write only (app#433); count solves
	// and receipts keyed by anything else (counts only).
	warnStoredUsers(logger, st)

	// ADR-0057 D4 (S7a): the story's unranked lane, with its own Store file beside
	// SCOREBOARD_DB (none for a story without one). openUnranked writes the boot
	// record `unranked lane`.
	unranked, err := openUnranked(logger, scored, challengesDir, dbPath)
	if err != nil {
		logger.Error("unranked lane failed", "err", err)
		os.Exit(1)
	}
	defer unranked.close()

	// QA Board (app#292 — destination model, replaces P25's per-user QA
	// ticket chat wholesale as of Phase 2): a second SQLite file in the SAME
	// PVC directory as SCOREBOARD_DB, physically separate from the
	// scoring/solve store above (internal/board never imports internal/store
	// or internal/scoreboard/scoring — internal/apispec's
	// board_boundary_test.go machine-checks that). P25's internal/qa package
	// and its qa.db file are gone (Phase 2 cutover); board.db is a
	// brand-new file, not a migration of the old ticket data (internal/board's
	// package doc).
	boardSt, err := board.Open(filepath.Join(filepath.Dir(dbPath), "board.db"))
	if err != nil {
		logger.Error("board store open failed", "path", dbPath, "err", err)
		os.Exit(1)
	}
	defer boardSt.Close()
	logger.Info("board store opened")

	// Detect-challenge grading (type: detect). The scoreboard image is distroless
	// and falco-free (conventions), so grading is delegated to a DetectRunner that
	// runs Falco elsewhere:
	//   - DETECT_RUNNER=k8s    → K8sJob: a per-submission Kubernetes Job in a
	//     dedicated grader namespace (prod). Uses the in-cluster ServiceAccount to
	//     create/watch/delete Jobs; the result is accepted ONLY on a strict
	//     namespace+name(nonce)+labels+succeeded match (never a pod-produced count).
	//     Requires DETECT_GRADER_NAMESPACE + DETECT_GRADER_IMAGE (digest-pinned,
	//     platform-supplied) and the grader RBAC/NetworkPolicy platform provisions
	//     (design §3.1/§3.3/§3.4). Fails closed at boot if in-cluster config or
	//     the required env is missing.
	//   - DETECT_RUNNER=local  → LocalExec: `docker run <DETECT_FALCO_IMAGE>` against
	//     captures on the CHALLENGES_DIR filesystem. For dev / colima / CI only
	//     (needs a docker socket + the challenges dir mounted). NEVER prod.
	//   - DETECT_RUNNER unset/off → feature off (POST /api/challenges/{cid}/submit
	//     -detect returns 503). This is the default so the prod distroless image
	//     does not attempt to grade unless explicitly enabled.
	detectCfg := api.DetectConfig{}
	switch serverutil.Env("DETECT_RUNNER", "off") {
	case "k8s":
		ns := serverutil.Env("DETECT_GRADER_NAMESPACE", "")
		image := serverutil.Env("DETECT_GRADER_IMAGE", "")
		if ns == "" || image == "" {
			logger.Error("detect runner k8s requires DETECT_GRADER_NAMESPACE and DETECT_GRADER_IMAGE", "namespace", ns, "image_set", image != "")
			os.Exit(1)
		}
		jc, err := detect.NewInClusterJobClient()
		if err != nil {
			logger.Error("detect k8s job client init failed (in-cluster config required)", "err", err)
			os.Exit(1)
		}
		detectCfg.Runner = detect.NewK8sJob(cat, ns, image, jc)
		logger.Info("detect runner enabled", "runner", "k8s", "grader_namespace", ns, "grader_image", image)
	case "local":
		falcoImage := serverutil.Env("DETECT_FALCO_IMAGE", "falcosecurity/falco:0.43.1")
		detectCfg.Runner = detect.NewLocalExec(cat, challengesDir, falcoImage)
		logger.Info("detect runner enabled", "runner", "local", "falco_image", falcoImage)
	default:
		logger.Info("detect runner disabled", "hint", "set DETECT_RUNNER=k8s (prod) or =local (dev/colima)")
	}

	handler := scoreboard.NewHandler(cat, st, logger,
		scoreboard.WithDBPath(dbPath),
		scoreboard.WithAdminEmails(adminEmails),
		scoreboard.WithExpectedEmailDomain(expectedEmailDomain),
		scoreboard.WithHiddenUsers(hiddenUsers),
		scoreboard.WithAllowedOrigins(allowedOrigins),
		scoreboard.WithJourneys(journeys),
		scoreboard.WithFalcoRules(falcoRules),
		scoreboard.WithOrder(order),
		scoreboard.WithDocsBaseURL(docsBaseURL),
		scoreboard.WithDetect(detectCfg),
		scoreboard.WithPoints(points),
		scoreboard.WithTtydSuffix(portalTtydSuffix),
		scoreboard.WithBoard(boardSt),
		scoreboard.WithWebhookSecret(webhookSharedSecret, webhookSecretMode),
		scoreboard.WithEditionJudge(editionJudge),
		scoreboard.WithEditionRunID(editionRunID),
		scoreboard.WithUnranked(unranked.lane, unranked.journeys, unranked.rules),
		scoreboard.WithStoryView(storyView),
	)

	// Auto-solve sweeper (P16): re-derives exfil-delivered-but-unsolved evade
	// pairs from the store every tick and auto-solves any whose clean window is
	// met, so participants need not manually submit. Runs in its own goroutine
	// bound to sweepCtx; cancelled after Serve returns (SIGINT/SIGTERM) so the
	// ticker stops and the goroutine exits before we close the store.
	sweepCtx, cancelSweep := context.WithCancel(context.Background())
	var sweepWG sync.WaitGroup
	sweepWG.Add(1)
	go func() {
		defer sweepWG.Done()
		handler.Sweeper().Run(sweepCtx)
	}()
	// The unranked lane's sweeper (ADR-0057 D4), on its own Store, with the same
	// lifecycle.
	if us := handler.UnrankedSweeper(); us != nil {
		sweepWG.Add(1)
		go func() {
			defer sweepWG.Done()
			us.Run(sweepCtx)
		}()
	}

	err = serverutil.Serve(addr, handler, logger, func() {
		logger.Info("listening", "addr", addr)
	})
	// Serve has returned (shutdown or listen error): stop the sweeper and wait
	// for its goroutine before the deferred st.Close() runs, so no sweep is
	// mid-MarkSolved against a closing DB.
	cancelSweep()
	sweepWG.Wait()
	if err != nil {
		logger.Error("listen failed", "err", err)
		os.Exit(1)
	}
}

// mode is what the arguments make the process (ADR-0059 D1). The zero value is the refusal, so
// a mode modeOf does not name is never a mode that starts something.
type mode int

const (
	modeRefused mode = iota
	modeServer
	modeEdition
	modePublic
)

// exitBadArgs is the exit status of arguments that name no mode: a usage error (ADR-0059 D1).
const exitBadArgs = 2

// modeOf is the one place the arguments (os.Args[1:]) choose the mode (ADR-0059 D1, V3 (d)):
// none is the server, which takes no argument; `edition` is the subcommand, whose own arguments
// are its own (ADR-0056 D20); `serve-public` alone is the public mode. Anything else (an
// unknown first word, or a word after `serve-public`) is refused: the reason goes to stderr, and
// main ends with exitBadArgs before anything of any mode runs (it used to start the server).
func modeOf(args []string, stderr io.Writer) mode {
	if len(args) == 0 {
		return modeServer
	}
	switch args[0] {
	case "edition":
		return modeEdition
	case "serve-public":
		if len(args) == 1 {
			return modePublic
		}
		fmt.Fprintln(stderr, "scoreboard: serve-public takes no argument (ADR-0059 D1)")
		return modeRefused
	}
	word := args[0]
	if len(word) > 32 {
		word = word[:32] + "..."
	}
	fmt.Fprintf(stderr, "scoreboard: unknown argument %q: want none (the server), `edition ...` or `serve-public` (ADR-0059 D1)\n", word)
	return modeRefused
}

// logHintInputsFailure writes the boot record of a catalog.LoadHintInputs failure: the
// record of its step, with the path that step read and the loader's own error, as each
// step was logged when main read the three inputs itself (ADR-0056 A4e-2c moved the reads
// into catalog.LoadHintInputs and kept the records). An error that is not a
// *catalog.HintInputsError (LoadHintInputs returns none) still gets a record.
func logHintInputsFailure(logger *slog.Logger, err error) {
	var he *catalog.HintInputsError
	if !errors.As(err, &he) {
		logger.Error("hint inputs load failed", "err", err)
		return
	}
	switch he.Stage {
	case catalog.HintStageJourneys:
		logger.Error("journey load failed", "dir", he.Path, "err", he.Err)
	case catalog.HintStageNarrative:
		logger.Error("narrative load failed", "file", he.Path, "err", he.Err)
	case catalog.HintStageNarrativeOverrides:
		logger.Error("narrative override failed", "file", he.Path, "err", he.Err)
	case catalog.HintStageRuleExcerpts:
		logger.Error("falco rule excerpt load failed", "dir", he.Path, "err", he.Err)
	default:
		logger.Error("hint inputs load failed", "err", err)
	}
}

// hintPenaltySchedule resolves the #40 per-hint-index penalty schedule from
// env, fail-soft to scoring.DefaultHintPenalties ([10, 30, 50] — CEO-confirmed
// HINT1/HINT2/HINT3 values) on any empty/unset/unparsable input:
//
//   - SCORE_HINT_PENALTIES (preferred): a comma-separated schedule, e.g.
//     "10,30,50" -> HintPenalties[0]=10 (HINT1), [1]=30 (HINT2), [2]=50
//     (HINT3). Every entry must parse as a base-10 integer; if ANY entry is
//     malformed the whole value is rejected (fail-soft to the default schedule
//     rather than partially applying a mistyped list — a half-parsed schedule
//     is a worse failure mode than the safe default).
//   - SCORE_HINT_PENALTY (legacy, back-compat with the pre-#40-schedule flat
//     env): a single integer applied to EVERY hint index. Only consulted when
//     SCORE_HINT_PENALTIES is unset/empty, so an operator who sets the new
//     plural var always wins. A challenge with more hints than this
//     single-value "schedule" still costs the same flat amount at every index
//     (penaltyFor's "reuse last entry" rule makes a length-1 schedule behave
//     exactly like the old flat penalty).
//   - Neither set, or the resolved value fails to parse: scoring.
//     DefaultHintPenalties.
func hintPenaltySchedule(logger *slog.Logger) []int {
	if raw := serverutil.Env("SCORE_HINT_PENALTIES", ""); raw != "" {
		parts := serverutil.SplitCSV(raw)
		sched := make([]int, 0, len(parts))
		for _, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				logger.Warn("SCORE_HINT_PENALTIES malformed, falling back to default schedule",
					"value", raw, "err", err)
				return scoring.DefaultHintPenalties
			}
			sched = append(sched, n)
		}
		if len(sched) > 0 {
			return sched
		}
	}
	if raw := serverutil.Env("SCORE_HINT_PENALTY", ""); raw != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			logger.Warn("SCORE_HINT_PENALTY (legacy) malformed, falling back to default schedule",
				"value", raw, "err", err)
			return scoring.DefaultHintPenalties
		}
		return []int{n}
	}
	return scoring.DefaultHintPenalties
}
