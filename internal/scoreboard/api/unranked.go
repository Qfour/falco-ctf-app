package api

// unranked.go routes the write routes to the story's unranked lane (ADR-0057 D4, S7a).
//
// The rule is one: a challenge of the unranked lane is found only while the lane is open
// for the participant (scoring.Unranked.IsOpen: every ranked challenge solved). While it
// is closed, the route answers exactly as for a cid outside the ranked scope (the same
// status, the same body, the same metric series and audit line), and the lane is not
// called, so nothing is written to its Store.
//
//   - Routes with a proven identity (hints, reset-dirty, the answer) resolve the cid with
//     resolve: the ranked catalog first, then the lane, for {user}.
//   - The two routes with a claimed identity (submit, the collector's exfil) take the user
//     from the body, so the lane is asked only after the body is read: submitUnranked and
//     exfilUnranked take a request only for an evade challenge of the lane, a seat user,
//     the challenge's own flag and an open lane. In every other case they have written
//     nothing and the caller answers the 404 of a cid outside the scope. Requiring the
//     flag first means that, without the flag, the answer for another participant's
//     open lane is the same 404 as for a closed one: the lane's state is not readable by
//     naming someone else (the same residual as the ranked submit: whoever has the flag
//     learns what the Grader says about the named participant).
//
// An unranked solve is counted in scoreboard_unranked_solves_total only; no ranked metric
// family moves for the lane.
//
// The journey (S7b, ADR-0057 D7): laneRows are the lane's rows of `missions`, after the
// ranked ones. While the lane is closed for the participant, a row is closedRow: the card
// and the lane, nothing of the challenge's journey and no state (D4 boundary 6). Open, it is
// a ranked row's shape (missionView) with the lane's own status (Unranked.Progress).
//
// The detail and the step check (S7c): while the lane is open, `?mission=<a challenge of
// the lane>` makes laneRows return that challenge's detail, built by the one detail
// projection (missionDetail) from the lane's catalog, journey, rule excerpt, hint cost (0)
// and Store (scoring.Unranked's reads). Closed, laneRows returns no detail, so the journey
// is what it is for an id outside the scope (`?mission=` falls back to the ranked current).
// The step check resolves the cid like the hint route and records the tick in the lane's
// Store (setStepCheckOf). submit-detect does not take the lane: no challenge of a lane is a
// detect challenge (ADR-0057 追補 9).

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/catalog/challengeid"
	"github.com/Qfour/falco-ctf-app/internal/identity"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/httpx"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/oapi"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
)

// WithUnranked hands the handler the story's unranked lane, its challenges' journeys (the
// challenge's own journey.yaml: a story's narrative overlay names ranked challenges only)
// and their rule excerpts, both as catalog.LoadHintInputs read them for the lane. nil = no
// lane: every route is as it was.
func (h *Handler) WithUnranked(u *scoring.Unranked, journeys catalog.Journeys, rules catalog.FalcoRuleExcerpts) *Handler {
	if journeys == nil {
		journeys = catalog.Journeys{}
	}
	if rules == nil {
		rules = catalog.FalcoRuleExcerpts{}
	}
	h.unranked, h.unrankedJourneys, h.unrankedRules = u, journeys, rules
	return h
}

// resolve resolves {cid} for {user}: a challenge of the ranked catalog (unranked false),
// or one of the unranked lane while the lane is open for user (unranked true; its label
// is the cid, a key of the lane's catalog). Anything else is not found, with the label
// of a cid outside the scope.
func (h *Handler) resolve(user, cid string) (ch catalog.Challenge, label string, unranked, ok bool) {
	if c, l, found := h.challenge(cid); found {
		return c, l, false, true
	}
	if h.unranked == nil || !challengeid.Valid(cid) || !h.unranked.IsOpen(user) {
		return catalog.Challenge{}, unknownCIDLabel, false, false
	}
	c, found := h.unranked.Challenge(cid)
	if !found {
		return catalog.Challenge{}, unknownCIDLabel, false, false
	}
	return c, cid, true, true
}

// closedRow is the journey row of a challenge of the unranked lane while the lane is closed
// for the caller (ADR-0057 D4 boundary 6, V-C9-4): its card and where it is, nothing else.
type closedRow struct {
	ID     string     `json:"id"`
	Card   *oapi.Card `json:"card"`
	Lane   string     `json:"lane"`
	Ranked bool       `json:"ranked"`
	Locked bool       `json:"locked"`
}

// laneRows are user's journey rows of the unranked lane, in the lane's order (nil without a
// lane). Closed for user: a closedRow each (Locked true). Open: a missionView each, with the
// challenge's own journey (the lane's journeys: a story's narrative overlay names ranked
// challenges only) and the lane's status from its Store (solved; current = the first
// unsolved of the lane's order; locked = after it, a guidance label as on a ranked row).
// It is the one function of the journey that names the lane (journey calls it after the
// ranked projection, rankedJourney, which does not).
//
// detail (S7c) is the detail of selected when the lane is open for user and selected is a
// challenge of the lane, else nil (closed, or an id of no row of the lane: the journey then
// answers as for an id outside the scope). It is missionDetail over the lane's detailSource:
// the lane's catalog, journey and rule excerpt, the lane's hint cost (0) and the lane's Store
// for every per-participant value (ticks, opened hints, receipt, proof, live cue, taint,
// attempt budget). A row's bridge and the detail's leadIn are always empty, whatever the
// lane's journeys hold: no story overlay names a challenge of the lane, and a text no n-gram
// check holds must not reach a participant through a path that is empty today
// (ADR-0057 addendum 19 (2), V23; the keys stay, as on a ranked row). A row's title and the
// detail's are rowName's (the card's title, ADR-0057 V24-b). On an error (a challenge of the
// lane has no card in the story view: failed is that challenge; an investigate challenge's
// attempt budget could not be read: failed is selected) the journey answers 500.
func (h *Handler) laneRows(user, selected string) (rows []any, detail map[string]any, failed string, err error) {
	if h.unranked == nil {
		return nil, nil, "", nil
	}
	ids := h.unranked.IDs()
	rows = make([]any, 0, len(ids))
	if !h.unranked.IsOpen(user) {
		for _, id := range ids {
			rows = append(rows, closedRow{ID: id, Card: h.story.rowOf(id).card, Lane: laneUnranked, Locked: true})
		}
		return rows, nil, "", nil
	}
	p := h.unranked.Progress(user)
	statusOf := make(map[string]string, len(ids))
	for _, id := range ids {
		ch, _ := h.unranked.Challenge(id)
		j, hasJourney := h.unrankedJourneys[id]
		title, err := h.rowName(id)
		if err != nil {
			return nil, nil, id, err
		}
		status := "locked"
		if _, solved := p.Solved[id]; solved {
			status = "solved"
		} else if id == p.Current {
			status = "current"
		}
		statusOf[id] = status
		rows = append(rows, missionView{
			ID:         id,
			Title:      title,
			Tagline:    j.Tagline,
			Type:       ch.Type,
			Status:     status,
			HasJourney: hasJourney,
			Bridge:     "", // never the journey's (ADR-0057 addendum 19 (2), V23)
			DocsURL:    h.docsURL(j.DocsURL),
			Card:       h.story.rowOf(id).card,
			Lane:       laneUnranked,
		})
	}
	status, inLane := statusOf[selected]
	if !inLane {
		return rows, nil, "", nil
	}
	const leadIn = "" // a row of the lane carries no bridge (ADR-0057 addendum 19 (2), V23)
	ch, _ := h.unranked.Challenge(selected)
	j, hasJourney := h.unrankedJourneys[selected]
	rule, hasRule := h.unrankedRules[selected]
	src := detailSource{
		ch:         ch,
		journey:    j,
		hasJourney: hasJourney,
		rule:       rule,
		hasRule:    hasRule,
		penaltyFor: h.unranked.HintPenaltyFor,
		reads:      h.unranked,
	}
	detail, err = h.missionDetail(src, user, selected, status, leadIn, h.unranked.StepChecks(user)[selected], p.Hints[selected])
	if err != nil {
		return nil, nil, selected, err
	}
	return rows, detail, "", nil
}

// setStepCheckOf records the step tick in the lane's Store (S7c: the unranked lane's ticks
// are in its Store, never in the ranked one).
func (h *Handler) setStepCheckOf(unranked bool, user, cid string, idx int, checked bool, at string) error {
	if unranked {
		return h.unranked.SetStepCheck(user, cid, idx, checked)
	}
	return h.store.SetStepCheck(user, cid, idx, checked, at)
}

// journeyOf is the journey of cid in its lane.
func (h *Handler) journeyOf(unranked bool, cid string) (catalog.Journey, bool) {
	if unranked {
		j, ok := h.unrankedJourneys[cid]
		return j, ok
	}
	j, ok := h.journeys[cid]
	return j, ok
}

// hintViewsOf is user's opened hints in the lane.
func (h *Handler) hintViewsOf(unranked bool, user string) map[string][]int {
	if unranked {
		return h.unranked.HintViews(user)
	}
	return h.store.HintViews(user)
}

// recordHintView records the reveal in the lane's Store (the unranked lane's costs 0).
func (h *Handler) recordHintView(unranked bool, user, cid string, idx int, at string) (bool, error) {
	if unranked {
		return h.unranked.RevealHint(user, cid, idx)
	}
	return h.store.RecordHintView(user, cid, idx, at)
}

// resetDirtyOf resets the pair's taint and receipt in the lane's Store.
func (h *Handler) resetDirtyOf(unranked bool, user, cid string) error {
	if unranked {
		return h.unranked.ResetDirty(user, cid)
	}
	return h.store.ResetDirty(user, cid)
}

// resetUnranked is the admin reset of the lane's Store (0, nil without a lane).
func (h *Handler) resetUnranked() (int, error) {
	if h.unranked == nil {
		return 0, nil
	}
	return h.unranked.Reset()
}

// unrankedEvade is cid as an evade challenge of the lane that has a flag.
func (h *Handler) unrankedEvade(cid string) (catalog.Challenge, bool) {
	if h.unranked == nil || !challengeid.Valid(cid) {
		return catalog.Challenge{}, false
	}
	ch, ok := h.unranked.Challenge(cid)
	if !ok || ch.Type != catalog.TypeEvade || ch.ExpectedFlag == "" {
		return catalog.Challenge{}, false
	}
	return ch, true
}

// claimedUnranked reads the claimed {user, flag} body (at most 1 KiB) and reports the
// user and flag when the user is a seat, the flag is ch's and the lane is open for the
// user. ok false = the request is not the lane's (nothing was written).
func (h *Handler) claimedUnranked(w http.ResponseWriter, r *http.Request, ch catalog.Challenge) (user, flag string, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
	var req oapi.SubmitFlagJSONRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return "", "", false
	}
	user, flag = strings.TrimSpace(req.User), strings.TrimSpace(req.Flag)
	if !identity.ValidSeat(user) || flag == "" || flag != ch.ExpectedFlag || !h.unranked.IsOpen(user) {
		return "", "", false
	}
	return user, flag, true
}

// submitUnranked is POST /api/challenges/{cid}/submit for a cid of the unranked lane. It
// reports whether it answered; false means it wrote nothing and the caller answers as for
// a cid outside the scope.
func (h *Handler) submitUnranked(w http.ResponseWriter, r *http.Request, cid string) bool {
	ch, ok := h.unrankedEvade(cid)
	if !ok {
		return false
	}
	user, flag, ok := h.claimedUnranked(w, r, ch)
	if !ok {
		return false
	}
	auditLog := func(outcome string, extra ...any) {
		fields := []any{"cid", cid, "remote_addr", r.RemoteAddr, "outcome", outcome, "lane", "unranked"}
		fields = append(fields, extra...)
		h.logger.Info("submit", fields...)
	}
	outcome, err := h.unranked.SubmitEvade(user, cid, flag)
	switch {
	case errors.Is(err, scoring.ErrUnrankedClosed):
		return false // closed since the check (an admin reset): the request is not the lane's
	case errors.Is(err, scoring.ErrInvalidUser):
		h.refuseGraderUser(w, r, scoring.EntrySubmitEvade, func() { auditLog("bad_request") })
		return true
	case err != nil:
		h.logger.Error("mark solved", "err", err, "lane", "unranked")
		auditLog("error", "user", user)
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record solve"})
		return true
	}
	h.writeEvadeOutcome(w, cid, cid, user, outcome, auditLog, false)
	return true
}

// exfilUnranked is POST /internal/exfil/{cid} for a cid of the unranked lane (after the
// route's browser-path and content-type checks). It takes only an evade challenge of the
// lane that requires exfil, and only its own flag (a receipt of another value is not
// stored: the ranked route stores it and lets the submit fail). It reports whether it
// answered, like submitUnranked.
func (h *Handler) exfilUnranked(w http.ResponseWriter, r *http.Request, cid string) bool {
	ch, ok := h.unrankedEvade(cid)
	if !ok || !ch.RequireExfil {
		return false
	}
	user, flag, ok := h.claimedUnranked(w, r, ch)
	if !ok {
		return false
	}
	_, err := h.unranked.ReceiveExfil(user, cid, flag)
	switch {
	case errors.Is(err, scoring.ErrUnrankedClosed):
		return false
	case errors.Is(err, scoring.ErrInvalidUser):
		h.refuseGraderUser(w, r, scoring.EntryRecordExfil, func() {})
		return true
	case err != nil:
		h.logger.Error("record exfil", "err", err, "user", user, "cid", cid, "lane", "unranked")
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record exfil"})
		return true
	}
	h.logger.Info("exfil_internal", "cid", cid, "remote_addr", r.RemoteAddr, "outcome", "received", "lane", "unranked", "user", user)
	httpx.WriteJSON(w, http.StatusOK, exfilReceivedBody(user))
	return true
}
