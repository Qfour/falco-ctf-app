// Package publicface is the scoreboard binary's public mode (ADR-0059 D1): the
// process behind the app host's public Ingress, which serves the routes of
// x-ctf-audience public and nothing else. It holds no DB, no flags, no answers,
// no identity and no internal route. Its import closure is limited to the D1
// allowlist and checked, with the files and env keys it may touch, by
// internal/apispec/publicface_boundary_test.go (V3 (a)(b)).
//
// It serves GET /static/{asset} from S5 (the public Ingress's /static/ Prefix)
// and GET /, the page drawn at start-up (page.go), from S6b-3 (the public
// Ingress's / Exact; D12). `scoreboard serve-public` reaches Run, from
// cmd/scoreboard's mode switch and from nowhere else (S4b-1c, V3 (d)).
package publicface

import (
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/Qfour/falco-ctf-app/internal/apispec"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/assets"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/ratelimit"
	"github.com/Qfour/falco-ctf-app/internal/serverutil"
)

// Server is the public mode's handler. Its mux is built only by apispec.NewMux
// from the route table, so the parity tests read exactly what it serves.
type Server struct {
	mux    *http.ServeMux
	routes []apispec.Route
	// page is GET /'s handler (page.go) behind D9's limiter, drawn once at
	// start-up with D3's schedule. The route reaches it through rootOnly.
	page http.Handler
	// login is the login page's handler (page.go, ADR-0060 D3), drawn at
	// start-up with the page and behind the same limiter instance. No route
	// reaches it before ADR-0060 S4b.
	login http.Handler
}

// New builds the public mode's mux from its route table, with no schedule. The
// page is a function of embedded inputs only, so a failure to draw it is a
// build bug: it panics, as the asset registry does.
func New() *Server {
	p, err := newServer(Schedule{})
	if err != nil {
		panic("publicface: " + err.Error())
	}
	return p
}

func newServer(schedule Schedule) (*Server, error) {
	return newServerWith(schedule, ratelimit.New(pageRate, pageBurst))
}

// newServerWith draws both pages (a failure to draw either is the caller's
// error: Run does not listen) and puts both behind the one limiter l, as
// ADR-0060 D3 shares D9's instance between GET / and GET /login.
func newServerWith(schedule Schedule, l *ratelimit.Limiter) (*Server, error) {
	pg, err := renderPage(assets.Static(), schedule)
	if err != nil {
		return nil, err
	}
	lp, err := renderLogin(assets.Static())
	if err != nil {
		return nil, err
	}
	p := &Server{page: limitedPage(pg, l), login: limitedPage(lp, l)}
	p.mux, p.routes = apispec.NewMux(routeTable(rootOnly(p.page)))
	return p, nil
}

// rootOnly is D5's "the public mode's GET / is a 404 but at the root": GET / in
// Go 1.22+ matches every path no other route matches (the /static/ shapes
// {asset} does not match too). ServeHTTP's wrapper adds no-store (D9).
func rootOnly(page http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		page.ServeHTTP(w, r)
	})
}

// routeTable is the public mode's routes: every one is x-ctf-audience public
// (ADR-0059 D8), authz none, not origin-guarded, not forwarded.
func routeTable(page http.Handler) []apispec.Route {
	return []apispec.Route{
		{
			// ADR-0059 D2/D9: the public page, behind the public Ingress's /
			// Exact. Its bytes are drawn before Run listens (newServer).
			Method:           "GET",
			Pattern:          "/",
			Audience:         apispec.AudiencePublic,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "per-IP " + strconv.Itoa(pageRate) + " req/s burst " + strconv.Itoa(pageBurst) + " (" + pageRateLabel + ")",
			Handler:          page,
		},
		{
			// ADR-0028 D1's one static-asset route, moved here from the main mux
			// in ADR-0059 S5. The registry is built from the embedded bytes at
			// start-up (it panics there on a bad asset), before Run listens.
			Method:           "GET",
			Pattern:          assets.RoutePattern,
			Audience:         apispec.AudiencePublic,
			Authz:            apispec.AuthzNone,
			OriginGuarded:    false,
			CollectorForward: false,
			RateLimit:        "none",
			Handler:          assets.Static().Handler(),
		},
	}
}

// Routes returns a copy of the routes the mux serves.
func (p *Server) Routes() []apispec.Route { return append([]apispec.Route(nil), p.routes...) }

// ServeHTTP is the mux behind D9's wrapper: a response that is neither a 200 nor
// a 304 (the mux's 404, 405 and redirects, a route's own 404, a 429) carries
// `Cache-Control: no-store`, so a shared cache in front of the anonymous public
// Ingress keeps no refusal. The main mode's limiter is not changed (D9).
func (p *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mux.ServeHTTP(noStoreUnlessServed{w}, r)
}

type noStoreUnlessServed struct{ http.ResponseWriter }

func (w noStoreUnlessServed) WriteHeader(code int) {
	if code != http.StatusOK && code != http.StatusNotModified {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.ResponseWriter.WriteHeader(code)
}

// Run is the whole public mode: it serves on LISTEN_ADDR until SIGINT/SIGTERM
// and returns the process exit status. It reads three env keys and no other
// (V3 (b)): LISTEN_ADDR and D3's two. A schedule that is not valid does not stop
// it (D3's fail-soft, loadSchedule).
func Run(logOut io.Writer) int {
	logger := slog.New(slog.NewJSONHandler(logOut, nil))
	addr := serverutil.Env("LISTEN_ADDR", ":8000")
	schedule := loadSchedule(logger, serverutil.Env("PUBLIC_EVENT_STARTS_AT", ""), serverutil.Env("PUBLIC_EVENT_ENDS_AT", ""))
	srv, err := newServer(schedule)
	if err != nil {
		logger.Error("public page not drawn", "err", err)
		return 1
	}
	err = serverutil.Serve(addr, srv, logger, func() { logger.Info("public face listening", "addr", addr) })
	if err != nil {
		logger.Error("public face stopped", "err", err)
		return 1
	}
	return 0
}
