package api

// app#341: one detect grade in flight per proven identity. The grader is held open
// through the gradeDetect seam so a test can send a second request while the first
// is still running (no sleeps: started / release channels).

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Qfour/falco-ctf-app/internal/catalog"
	"github.com/Qfour/falco-ctf-app/internal/scoreboard/scoring"
	"github.com/Qfour/falco-ctf-app/internal/store"
)

const globalCapMsg = "too many in-flight grader jobs; retry shortly"

type inflightFixture struct {
	h       *Handler
	started chan string   // the body user of each grade that has begun
	gate    chan struct{} // closed => every held grade may finish
}

// newInflightFixture: a Handler whose grader blocks on gate; cap is the global cap.
func newInflightFixture(t *testing.T, cap int) *inflightFixture {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	cat := catalog.Catalog{"03-detect": {ID: "03-detect", Type: "detect"}}
	now := func() time.Time { return time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC) }
	h := New(cat, scoring.New(cat, s, now), s, slog.New(slog.NewJSONHandler(io.Discard, nil)), now,
		[]string{"admin@ctf.local"}, nil, nil, JourneyConfig{},
		DetectConfig{Runner: &neverRunner{}, InflightCap: cap}, BoardConfig{},
		IdentityConfig{ExpectedEmailDomain: "ctf.local"})
	f := &inflightFixture{h: h, started: make(chan string, 16), gate: make(chan struct{})}
	h.gradeDetect = func(_ context.Context, _ scoring.DetectRunner, user, _, _ string) (scoring.DetectOutcome, error) {
		f.started <- user
		select { // a bounded wait: a broken limiter must fail the test, not hang it
		case <-f.gate:
		case <-time.After(3 * time.Second):
		}
		return scoring.DetectOutcome{Status: scoring.DetectInvalidCondition}, nil
	}
	return f
}

func (f *inflightFixture) request(header, bodyUser string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/api/challenges/03-detect/submit-detect",
		strings.NewReader(`{"user":"`+bodyUser+`","condition":"evt.type=execve"}`))
	r.Pattern = "POST /api/challenges/{cid}/submit-detect"
	r.SetPathValue("cid", "03-detect")
	r.Header.Set("X-Auth-Request-Email", header)
	r.RemoteAddr = "192.0.2.5:999"
	w := httptest.NewRecorder()
	f.h.submitDetect(w, r)
	return w
}

// begin starts a grade that blocks; it returns once the grader is running, and a
// func that waits for that request to finish and returns its response.
func (f *inflightFixture) begin(t *testing.T, header, bodyUser string) (wait func() *httptest.ResponseRecorder) {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.request(header, bodyUser) }()
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatalf("grade for %s never started", header)
	}
	return func() *httptest.ResponseRecorder {
		select {
		case w := <-done:
			return w
		case <-time.After(5 * time.Second):
			t.Fatal("grade never finished")
			return nil
		}
	}
}

func errBody(t *testing.T, w *httptest.ResponseRecorder, wantCode int) string {
	t.Helper()
	if w.Code != wantCode {
		t.Fatalf("status %d body %s, want %d", w.Code, w.Body, wantCode)
	}
	var m map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || len(m) != 1 || m["error"] == "" {
		t.Fatalf("body %q is not the one {\"error\": ...} shape (%v)", w.Body, err)
	}
	return m["error"]
}

func TestSubmitDetect_IdentityInflight_SecondFromSameIdentityIs429(t *testing.T) {
	f := newInflightFixture(t, 5)
	wait := f.begin(t, "alice@ctf.local", "alice")
	// Same identity again, even spelled differently (the key is trimmed + lower-cased).
	w := f.request("Alice@CTF.local", "alice")
	if msg := errBody(t, w, http.StatusTooManyRequests); msg != errMsgDetectIdentityInflight {
		t.Fatalf("error %q, want the identity-inflight text %q", msg, errMsgDetectIdentityInflight)
	}
	if !strings.Contains(errMsgDetectIdentityInflight, "wait") {
		t.Fatalf("the 429 text must tell the participant to wait: %q", errMsgDetectIdentityInflight)
	}
	close(f.gate)
	if got := wait(); got.Code != http.StatusOK {
		t.Fatalf("first grade: %d %s", got.Code, got.Body)
	}
}

func TestSubmitDetect_IdentityInflight_OtherIdentityIsNotBlocked(t *testing.T) {
	f := newInflightFixture(t, 5)
	waitAlice := f.begin(t, "alice@ctf.local", "alice")
	waitBob := f.begin(t, "bob@ctf.local", "bob") // reaches the grader while alice's is running
	close(f.gate)
	for _, w := range []*httptest.ResponseRecorder{waitAlice(), waitBob()} {
		if w.Code != http.StatusOK {
			t.Fatalf("status %d body %s", w.Code, w.Body)
		}
	}
}

func TestSubmitDetect_IdentityInflight_FreedWhenTheFirstEnds(t *testing.T) {
	f := newInflightFixture(t, 5)
	wait := f.begin(t, "alice@ctf.local", "alice")
	close(f.gate)
	wait()
	if w := f.request("alice@ctf.local", "alice"); w.Code != http.StatusOK {
		t.Fatalf("after the first ended: %d %s, want 200", w.Code, w.Body)
	}
	if n := f.h.detectIdentity.size(); n != 0 {
		t.Fatalf("%d identity slots still held", n)
	}
}

// The identity slot is looked at BEFORE the global one: with the global cap full of
// one identity's grade, that identity's second request is answered by the identity
// check (not "too many in-flight grader jobs"), and a held identity takes no global slot.
func TestSubmitDetect_IdentityInflight_IsCheckedBeforeTheGlobalCap(t *testing.T) {
	f := newInflightFixture(t, 1)
	wait := f.begin(t, "alice@ctf.local", "alice") // global cap (1) now full
	if msg := errBody(t, f.request("alice@ctf.local", "alice"), http.StatusTooManyRequests); msg != errMsgDetectIdentityInflight {
		t.Fatalf("held identity with a full global cap got %q, want the identity text (identity is checked first)", msg)
	}
	if got := len(f.h.detectInflight); got != 1 {
		t.Fatalf("global slots held = %d, want 1 (the identity-rejected request must not take one)", got)
	}
	// The global cap itself is unchanged: another identity is refused by it, and
	// that refusal gives its identity slot back.
	if msg := errBody(t, f.request("bob@ctf.local", "bob"), http.StatusTooManyRequests); msg != globalCapMsg {
		t.Fatalf("other identity with a full global cap got %q, want %q", msg, globalCapMsg)
	}
	if n := f.h.detectIdentity.size(); n != 1 {
		t.Fatalf("identity slots held = %d, want 1 (bob's global-cap refusal must release his)", n)
	}
	close(f.gate)
	wait()
	if w := f.request("bob@ctf.local", "bob"); w.Code != http.StatusOK {
		t.Fatalf("bob after the global cap freed: %d %s", w.Code, w.Body)
	}
}

// An admin grading another seat holds the ADMIN's slot (the proven identity), not
// the body user's: a second admin request for a different seat is 429, while the
// seat's owner is not blocked by the admin's grade.
func TestSubmitDetect_IdentityInflight_KeyIsTheActorNotTheBodyUser(t *testing.T) {
	f := newInflightFixture(t, 5)
	waitAdmin := f.begin(t, "admin@ctf.local", "alice")
	if msg := errBody(t, f.request("admin@ctf.local", "bob"), http.StatusTooManyRequests); msg != errMsgDetectIdentityInflight {
		t.Fatalf("admin's second request (other seat) got %q, want the identity text", msg)
	}
	waitAlice := f.begin(t, "alice@ctf.local", "alice") // alice herself is a different key
	close(f.gate)
	for _, w := range []*httptest.ResponseRecorder{waitAdmin(), waitAlice()} {
		if w.Code != http.StatusOK {
			t.Fatalf("status %d body %s", w.Code, w.Body)
		}
	}
}

// release is a defer: a panic in the grader (net/http would recover it per request)
// still frees both the identity slot and the global one.
func TestSubmitDetect_IdentityInflight_PanicReleasesTheSlots(t *testing.T) {
	f := newInflightFixture(t, 5)
	f.h.gradeDetect = func(context.Context, scoring.DetectRunner, string, string, string) (scoring.DetectOutcome, error) {
		panic("grader blew up")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the fake grader's panic did not propagate")
			}
		}()
		f.request("alice@ctf.local", "alice")
	}()
	if n, g := f.h.detectIdentity.size(), len(f.h.detectInflight); n != 0 || g != 0 {
		t.Fatalf("after a panic: %d identity slots, %d global slots still held, want 0, 0", n, g)
	}
	f.h.gradeDetect = func(context.Context, scoring.DetectRunner, string, string, string) (scoring.DetectOutcome, error) {
		return scoring.DetectOutcome{Status: scoring.DetectInvalidCondition}, nil
	}
	if w := f.request("alice@ctf.local", "alice"); w.Code != http.StatusOK {
		t.Fatalf("after the panic: %d %s, want 200", w.Code, w.Body)
	}
}

// A grader that fails (infra error -> 500) releases too: the error path is not a leak.
func TestSubmitDetect_IdentityInflight_ErrorPathReleases(t *testing.T) {
	f := newInflightFixture(t, 5)
	f.h.gradeDetect = func(context.Context, scoring.DetectRunner, string, string, string) (scoring.DetectOutcome, error) {
		return scoring.DetectOutcome{}, context.DeadlineExceeded
	}
	if w := f.request("alice@ctf.local", "alice"); w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d body %s, want 500", w.Code, w.Body)
	}
	if n, g := f.h.detectIdentity.size(), len(f.h.detectInflight); n != 0 || g != 0 {
		t.Fatalf("after a 500: %d identity slots, %d global slots still held, want 0, 0", n, g)
	}
}
