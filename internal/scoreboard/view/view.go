// Package view serves the embedded HTML dashboards at GET /admin and GET
// /portal, PLUS the CSP violation-report intake (POST /csp-report, Issue
// #95 / P23-6 follow-up) those two pages' own Content-Security-Policy
// headers point browsers at — see csp.go's portalCSP doc for why the
// report sink lives in the SAME package as the pages whose CSP names it
// (P12 egress-zero rules out an external collector, so this binary is
// its own collector) and csp_report.go for the intake handler itself.
//
// GET /admin (the operator dashboard) is static — it fetches live state via
// /api/state. The HTML / CSS / JS is shipped via go:embed so the binary needs
// no filesystem assets at runtime.
//
// GET /portal (P23-1) is the unified admin/participant shell: one page, a
// client-side hash-tab router, and a small amount of SERVER-INJECTED
// DISPLAY STATE (role + derived username — see portal.go). It is still not
// server-rendering any admin/participant DATA: every pane fetches its own
// data from the same already-gated APIs GET /admin uses. See portal.go for the
// security rationale in full.
//
// P19-2b cutover: the legacy GET /me and GET /journey routes (and their
// templates/{me,journey}.html) have been REMOVED. The portal's Journey (#journey)
// and Me (#me) tabs already fetched the exact same /api/users/{user}/{journey,me}
// endpoints these pages used, so no participant-facing capability is lost —
// see the portal.html pane-journey / pane-me sections for the equivalent
// client-side logic. The admin-gated operator dashboard is DELIBERATELY KEPT
// on a path of its own (P19-1 design, at /admin since ADR-0059 D5, to avoid
// colliding authorization profiles with /portal, which is open to any
// authenticated login). Do not resurrect /me or /journey as aliases for
// /portal#me / /portal#journey — redirect via a link (see index.html's
// journey-link), not a server route, to keep the route surface matching the
// two Ingress objects' path allow-lists exactly (charts/scoreboard/templates/
// ingress*.yaml).
package view

import (
	"embed"
	"html/template"
	"log/slog"
	"net/http"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/httpx"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/identityobs"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ratelimit"
)

// staticAssets is the shared static-asset registry (ADR-0059 D1).
var staticAssets = assets.Static()

//go:embed templates/index.html
var indexHTML string

// indexTmpl is parsed once at init from the embedded source (Issue #114 /
// P23-6 parity fixup). Previously GET / wrote indexHTML verbatim via
// w.Write and carried NO nonce for its single inline <script> (line ~284),
// which meant writeSecurityHeaders (below) had nothing to thread through —
// the admin dashboard's CSP either had to omit script-src's nonce-source
// entirely (falling back to 'unsafe-inline', defeating the point) or the
// inline script would silently stop executing. Parsing as html/template and
// injecting {{.Nonce}} (indexData below) mirrors portalTmpl exactly, so the
// admin dashboard — the single highest-privilege page in this service — now
// gets the SAME strict script-src 'nonce-<per-response>' contract the
// participant portal already had, instead of a weaker one just because it
// predates P23-6.
var indexTmpl = template.Must(template.New("index").Parse(indexHTML))

// indexData is GET /admin's template payload — deliberately just the nonce.
// Unlike portalData, the admin dashboard embeds no per-viewer display hints
// (role/user/ttyd) at all; it is a static shell that fetches everything via
// /api/state client-side (see the package doc above), so there is nothing
// else to thread through.
type indexData struct {
	// Assets resolves logical static-asset names to their content-hash URLs
	// ({{.Assets.URL "tokens.css"}}, ADR-0028 D2). Templates never spell a
	// literal /static/... path.
	Assets *assets.Registry
	// Nonce (Issue #114) is the CSP script-src nonce generated fresh for
	// THIS response by writeSecurityHeaders and simultaneously stamped onto
	// the Content-Security-Policy response header — see portalData.Nonce's
	// doc (portal.go) for the full rationale, which applies identically
	// here. templates/index.html's <script> tag MUST carry
	// nonce="{{.Nonce}}".
	Nonce string
}

// portalFS holds the participant portal's template SOURCE, split into
// partials (P28-0a, REFACTORING.md P28 "architect 契約設計 §9"). Only the
// source is split: GET /portal still serves ONE HTML document — same route,
// CSP, ingress and cache behaviour as the former single-file
// templates/portal.html. Comments elsewhere in this repo that still say
// "templates/portal.html" / "portal.html" mean that assembled document.
//
// Layout (templates/portal/):
//   - portal.tmpl       root shell: <head> links, nav, the server-injected
//     identity <script>, then one {{template}} call per partial below, in
//     document order
//   - css.tmpl          the single <style> block
//   - pane-<id>.tmpl    one per tab pane, each with its own markup and
//     (where it has one) its own <script nonce> block
//   - core-router.tmpl  the hash-tab router + role gate <script>
//
// Rules for editing. portal_partials_test.go enforces all of them except
// the trim marker (checkPortalAssembly / checkPortalScriptAndStyle say
// exactly what is checked):
//   - Each partial is named by its file basename (ParseFS) and holds no
//     {{define}}/{{block}}. ParseFS reads files in name order and the last
//     definition of a name wins, so a define in one file could replace
//     another partial's body without that partial's file changing.
//   - The root calls each partial as `{{template "x.tmpl" . -}}` on its own
//     line: `.` hands portalData through (a partial that needs {{.Nonce}}
//     gets nothing without it). The trim marker removes ALL whitespace
//     that follows the action, not just one newline — here that is only
//     the call line's own newline, because the next line starts at column
//     0 with non-space text, so the assembled bytes equal plain
//     concatenation. Blank lines between elements therefore live inside
//     the partials, never between two calls in the root.
//   - Call ORDER is fixed by rule, not by a pinned list. Today's one rule:
//     core-router.tmpl is the root's last call (its script runs showTab()
//     as soon as it is parsed and skips a pane not yet in the DOM). A PR
//     that adds a partial whose position matters adds its own rule to
//     checkPortalAssembly in that same PR.
//   - Cut only at element boundaries (a whole <style>, a whole
//     <script nonce="{{.Nonce}}">, a whole pane <div>). html/template's
//     contextual escaping tracks context per template, so a cut inside a
//     <script> or an attribute would change how actions are escaped.
//   - Every partial must be called from the root exactly once. An uncalled
//     partial is scanned by the source gates but never served; a partial
//     called twice duplicates element ids.
//   - A new top-level file here is embedded automatically by the glob
//     below, but nested directories are not (and are not scanned by the Go
//     source gates) — keep the directory flat.
//
//go:embed templates/portal/*.tmpl
var portalFS embed.FS

const (
	// portalTmplGlob is the ParseFS pattern matching the go:embed above.
	portalTmplGlob = "templates/portal/*.tmpl"
	// portalRootTmpl is the root shell's template name (its basename).
	// portalTmpl is created under this name so ParseFS binds the root
	// file's body to portalTmpl itself and portalTmpl.Execute renders the
	// whole document.
	portalRootTmpl = "portal.tmpl"
)

// portalTmpl is parsed once at init from the embedded partials. html/template
// (not text/template) is load-bearing here: it auto-escapes {{.RoleJSON}} /
// {{.UserJSON}} / {{.TtydURLJSON}} for their JS-string context, so even
// though portal.go feeds them pre-marshalled template.JS (already-safe
// JSON), a future edit that forgets to use template.JS still can't reopen an
// XSS hole — html/template would HTML/JS-escape a plain string instead of
// trusting it verbatim.
//
// template.Must catches a syntax error in any partial at process start. A
// {{template}} call naming a partial that does not exist is NOT a parse
// error (it surfaces on first Execute), so that case is pinned by
// checkPortalAssembly (portal_partials_test.go) instead.
var portalTmpl = template.Must(template.New(portalRootTmpl).ParseFS(portalFS, portalTmplGlob))

type Handler struct {
	// isAdmin gates the operator dashboard (GET /admin) and
	// picks GET /login's Location. It mirrors the api handler's identity check
	// (X-Auth-Request-Email ∈ ADMIN_EMAILS). Nil = nobody is an admin: the
	// dashboard 403s and /login sends everyone to /portal (fail-closed,
	// ADR-0059 D5); the production wiring always supplies it.
	isAdmin func(*http.Request) bool
	// deriveUser derives the DISPLAY-ONLY username the portal shell pre-fills
	// into the Journey/Me panes (api.NewUsernameDeriver — see that function's doc
	// for why this is never an authorization decision). Nil = "" always (the
	// portal falls back to its "could not determine" empty state — the same
	// empty state the removed legacy /journey and /me pages used to show for
	// a blank ?user=).
	deriveUser func(*http.Request) string
	// ttydSuffix (P23-4) is the PORTAL_TTYD_SUFFIX deploy-time value used to
	// build the Terminal pane's own-ttyd iframe src
	// (`https://<deriveUser(r)>.<ttydSuffix>`, see portal.go's ttydURLFor).
	// "" (default) = the Terminal pane renders its fail-safe "not
	// configured" placeholder instead of an iframe. The real value is
	// P19-dependent (single participant-facing origin) — see
	// cmd/scoreboard/main.go's PORTAL_TTYD_SUFFIX doc.
	ttydSuffix string
	logger     *slog.Logger
	// denials records a portal shell served to a caller with no usable
	// identity (gate=portal, app#404 / ADR-0038): the shell is public by design
	// and stays a 200, but a fresh page load without the header leaves every
	// identity pane empty and sends no further request, so this is the only
	// signal of it.
	denials *identityobs.Observer
	// cspReportLimiter (Issue #95) is the per-source-IP token bucket POST
	// /csp-report is wrapped in — see csp_report.go's newCSPReportLimiter
	// doc for why this route's rate limit is distinct from every other
	// route this package serves.
	cspReportLimiter *ratelimit.Limiter
}

// New builds the view handler. isAdmin gates GET /admin (the
// full-event operator dashboard) to admins only — defense-in-depth (P18-1)
// behind the already-admin-gated ingress host — and also drives the GET
// /portal role injection (P23-1: which tab/pane the shell shows by default)
// and GET /login's Location. Nil = nobody is an admin. deriveUser supplies the /portal
// username hint (api.NewUsernameDeriver); nil = no hint. ttydSuffix (P23-4)
// supplies the Terminal pane's iframe host suffix; "" = no iframe (fail-safe
// placeholder). logger may be nil (tests); production wiring always
// supplies one so a template-render failure on GET /portal is observable.
func New(isAdmin func(*http.Request) bool, deriveUser func(*http.Request) string, ttydSuffix string, logger *slog.Logger) *Handler {
	return &Handler{
		isAdmin:          isAdmin,
		deriveUser:       deriveUser,
		ttydSuffix:       ttydSuffix,
		logger:           logger,
		denials:          identityobs.New(logger, nil),
		cspReportLimiter: newCSPReportLimiter(),
	}
}

// Routes returns the view package's declarative route table (ADR-0005 V2).
// GET /admin (admin dashboard), GET /login (ADR-0059 D4), GET /enter (ADR-0060
// D4), GET /home (ADR-0060 D1, the P23-1 unified shell), GET /portal (ADR-0060
// D2, a 302 to /home) and POST /csp-report (Issue #95) make up the route table left after
// the P19-2b cutover removed GET /me and GET /journey (see the package doc
// above). The static-asset route GET /static/{asset} (ADR-0028) and GET /
// (the public page) are the public mode's since ADR-0059 S5 and S6b
// (internal/scoreboard/publicface): this mux has no GET /, so a path no route
// matches is the mux's own 404 (D5). The templates here still take the asset
// URLs and SRI values from the same registry (staticAssets).
func (h *Handler) Routes() []apispec.Route {
	return []apispec.Route{
		{
			// ADR-0059 D5: the dashboard's own path (operator Ingress, Exact).
			Method:           "GET",
			Pattern:          "/admin",
			Audience:         apispec.AudienceOperator,
			Authz:            apispec.AuthzAdmin,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "none",
			Handler:          http.HandlerFunc(h.dashboard),
		},
		{
			// ADR-0059 D4: behind the participant Ingress (/check-participant).
			Method:           "GET",
			Pattern:          "/login",
			Audience:         apispec.AudienceParticipant,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "none",
			Handler:          http.HandlerFunc(h.login),
		},
		{
			// ADR-0060 D4: the role dispatch, participant Ingress, Exact.
			Method:           "GET",
			Pattern:          "/enter",
			Audience:         apispec.AudienceParticipant,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "none",
			Handler:          http.HandlerFunc(h.enter),
		},
		{
			// ADR-0060 D1: the participant screen, the portal shell (and the
			// only route that records gate portal). Participant Ingress, Exact.
			Method:           "GET",
			Pattern:          homePath,
			Audience:         apispec.AudienceParticipant,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "none",
			Handler:          http.HandlerFunc(h.portal),
		},
		{
			// ADR-0060 D2: the old address, a 302 to /home. Participant
			// Ingress, Exact (kept until Signpost 1).
			Method:           "GET",
			Pattern:          "/portal",
			Audience:         apispec.AudienceParticipant,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "none",
			Handler:          http.HandlerFunc(portalRedirect),
		},
		{
			// POST /csp-report (Issue #95 / P23-6 follow-up) — the sink
			// csp.go's report-uri/report-to CSP directives point browsers
			// at. OriginGuarded is deliberately false: origin-guard is a
			// CSRF mitigation for STATE-CHANGING requests tied to a
			// caller's own identity/resources (ADR-0005 Decision 4); this
			// route changes no state a caller could CSRF another user
			// into altering (it only logs + counts, keyed by nothing but
			// source IP), and real CSP violation reports are sent by the
			// browser itself as an automatic beacon following ANY page
			// that carries this CSP — gating on Origin would risk
			// dropping legitimate reports over browser-specific
			// Origin/Referer quirks on this report-beacon request type,
			// for no security benefit (see csp_report.go's threat-model
			// doc: the defense here is size cap + Content-Type validation
			// + rate limit + never-persisted, not origin checking).
			// CollectorForward is false because the browser POSTs here
			// directly (same-origin, same appHost the portal itself is
			// served from) — there is no participant-workspace-to-scoreboard
			// hop for the collector to sit on, unlike submit/exfil.
			Method:           "POST",
			Pattern:          cspReportPath,
			Audience:         apispec.AudienceParticipant,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "per-IP 5 req/s burst 50 (browser-emitted, no app-layer identity check — see csp_report.go)",
			// "csp_report" (ADR-0023 V5 caller label, review R5-F1): this
			// route IS Cloudflare-fronted (same appHost as the portal), so
			// unlike ingest's "falco_events" label it should track
			// clientIPSource's cf_connecting_ip source under normal
			// operation.
			Handler: h.cspReportLimiter.Middleware(ratelimit.ClientIPKeyed("csp_report"))(http.HandlerFunc(h.cspReport)),
		},
	}
}

// This package deliberately has no Register(mux)/NewMux method of its own
// (LOW, 5x review: one used to exist here, calling apispec.Register(mux,
// h.Routes()) directly, but nothing — production or test — ever called it;
// scoreboard.Handler's NewHandler always collects every sub-package's
// Routes() into one table and calls apispec.NewMux exactly once). Keeping
// an unused second registration entry point around contradicted I14's
// "single registration path" claim on its face; removed rather than
// documented as test-only, since it had no test either.

// login is ADR-0059 D4: a 302 to one of two constant relative paths by role.
// It reads no query, Host or forwarded header, so it cannot be an open
// redirect; the role is the same isAdmin gate the dashboard uses (nil = not
// an admin, so /portal).
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	to := "/portal"
	if h.isAdmin != nil && h.isAdmin(r) {
		to = "/admin"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusFound)
}

// homePath is the participant screen (ADR-0060 D1): GET /home, the Location of
// /enter and of /portal.
const homePath = "/home"

// portalRedirect is ADR-0060 D2: GET /portal answers 302 Location: /home, a
// relative constant, for every caller. It reads nothing from the request (no
// identity, query, Host or forwarded header), so it cannot be an open redirect
// and records no identity denial: the shell it leads to does that. 302, not
// 301 or 308, so no browser keeps it and a rollback can bring /portal back.
// No body.
func portalRedirect(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", homePath)
	w.WriteHeader(http.StatusFound)
}

// enter is ADR-0060 D4: login's dispatch with /home in place of /portal (S4b
// removes login). The Location is /admin or /home, both constants.
func (h *Handler) enter(w http.ResponseWriter, r *http.Request) {
	to := homePath
	if h.isAdmin != nil && h.isAdmin(r) {
		to = "/admin"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusFound)
}

// dashboard serves the operator dashboard: GET /admin (ADR-0059 D5).
func (h *Handler) dashboard(w http.ResponseWriter, r *http.Request) {
	// writeSecurityHeaders (Issue #114 — previously wired only into
	// GET /portal, see csp.go's doc) MUST run before any Content-Type /
	// WriteHeader / Write below — headers cannot be added after the first
	// Write. "" for ttydSuffix: the admin dashboard embeds no iframe (unlike
	// the portal's Terminal pane), so frame-src stays 'none' — the
	// strictest value portalCSP can produce — rather than opening up
	// frame-src for a page that has no legitimate use for it.
	nonce, err := writeSecurityHeaders(w, "")
	if err != nil {
		if h.logger != nil {
			h.logger.Error("index security headers failed", "err", err)
		}
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal error"})
		return
	}
	// Defense-in-depth (P18-1): the operator dashboard is admin-only. The
	// ingress admin host already gates this via auth-policy /check-admin, but we
	// re-check at the app layer so a misrouted request from the participant
	// journey host can't render the full-field leaderboard shell. The page's
	// data source (/api/state) is independently admin-gated too; this gate stops
	// the HTML from being served at all to a non-admin. Fail-closed: a missing
	// or non-admin identity gets 403 (the isAdmin predicate returns false for a
	// blank header and for an empty allowlist), and so does every caller when
	// no predicate is wired (ADR-0059 D5).
	if h.isAdmin == nil || !h.isAdmin(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<!doctype html><meta charset=utf-8><title>403</title><p>forbidden"))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := indexTmpl.Execute(w, indexData{Nonce: nonce, Assets: staticAssets}); err != nil {
		if h.logger != nil {
			h.logger.Error("index render failed", "err", err)
		}
		// Best-effort like portal()'s error path below: indexTmpl.Execute
		// streams as it renders, so a failure here likely happened after
		// some bytes already flushed — this WriteJSON is a no-op in that
		// case (net/http silently drops writes after the first one wins
		// the status code) and a genuine 500 body only in the rare case
		// the failure happened before any byte was written.
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal error"})
	}
}

// portal serves the unified admin/participant shell (P23-1) at GET /home
// (ADR-0060 D1). See portal.go for renderPortal / the security rationale of the
// role+user injection.
func (h *Handler) portal(w http.ResponseWriter, r *http.Request) {
	// Still a 200 either way (the shell is public by design; see renderPortal's
	// point 3). A caller who is neither an admin nor a canonical seat gets an
	// empty shell, and on a fresh page load that is the only trace of it:
	// Observer.Portal judges absent / blank (no_identity) versus anything else
	// (non_canonical) from the header.
	if role, user := portalViewer(r, h.isAdmin, h.deriveUser); role != "admin" && user == "" {
		h.denials.Portal(r)
	}
	if err := renderPortal(w, r, h.isAdmin, h.deriveUser, h.ttydSuffix); err != nil {
		if h.logger != nil {
			h.logger.Error("portal render failed", "err", err)
		}
		// Issue #159 / ADR-0005 follow-up F1: JSON-encoded via httpx.WriteJSON,
		// not http.Error's text/plain — this was the second of the two
		// documented non-2xx deviations (the other was ratelimit.Middleware's
		// 429, now also unified). renderPortal has already written a partial
		// text/html body up to the point of failure in the common case
		// (html/template streams as it executes), so this WriteHeader is best-
		// effort like the http.Error it replaces — it is not reachable once
		// bytes have actually flushed, same as before.
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal error"})
		return
	}
}
