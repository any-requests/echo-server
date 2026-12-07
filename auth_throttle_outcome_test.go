package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// loginThroughMiddleware drives a login through the stack main registers: the
// always-on credential throttle wraps loginHandler.
func loginThroughMiddleware(t *testing.T, peer, user, pass string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = peer
	rec := httptest.NewRecorder()
	authThrottleMiddleware(loginHandler)(rec, req)
	return rec.Code
}

func seedAdminForThrottleTest(t *testing.T) {
	t.Helper()
	initDB()
	_, _ = db.Exec(`DELETE FROM users`)
	usersOnce = sync.Once{}
	t.Setenv("ECHO_SERVER_ADMIN_USERNAME", "root")
	t.Setenv("ECHO_SERVER_ADMIN_PASSWORD", "rootpass123")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM users`); usersOnce = sync.Once{} })
	initUsers()
	resetCredentialBudgets()
}

// The middleware metered attempts but never learned their outcome:
// authThrottleRecord was defined and never called, so the "10 failures" half
// of the always-on credential budget was dead code and only the 30-attempt
// ceiling was live. Wrapping the handler now records the status it wrote, and
// only a 401 (the "invalid username or password" answer) spends the failure
// budget.
func TestCredentialThrottleFailuresSpendTheFailureBudget(t *testing.T) {
	resetCredentialBudgets()
	const peer = "198.51.100.82:1234"
	fail := authThrottleMiddleware(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
	})
	for i := 0; i < authFailLimit; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		fail(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d answered %d, want 401", i, rec.Code)
		}
	}
	// The failure budget (10) is spent; the next attempt meets the refusal
	// without reaching the handler, long before the 30-attempt ceiling.
	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	req.RemoteAddr = peer
	rec := httptest.NewRecorder()
	fail(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures the middleware answered %d, want 429", authFailLimit, rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 must carry Retry-After")
	}
}

// Successes must never spend the failure budget: a busy console behind one
// address is not an attack.
func TestCredentialThrottleSuccessesDoNotSpendTheFailureBudget(t *testing.T) {
	resetCredentialBudgets()
	const peer = "198.51.100.83:1234"
	ok := authThrottleMiddleware(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"x"}`))
	})
	for i := 0; i < authAttemptLimit; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		ok(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("successful attempt %d answered %d", i, rec.Code)
		}
	}
}

// The documented per-address attempt ceiling (30 in 15 minutes) is unchanged
// and observable to a caller as 429 + Retry-After.
func TestCredentialThrottleEnforcesAttemptCeiling(t *testing.T) {
	seedAdminForThrottleTest(t)
	const peer = "198.51.100.84:1234"
	for i := 0; i < authAttemptLimit; i++ {
		if code := loginThroughMiddleware(t, peer, "root", "rootpass123"); code != http.StatusOK {
			t.Fatalf("attempt %d answered %d, want 200", i, code)
		}
	}
	code := loginThroughMiddleware(t, peer, "root", "rootpass123")
	if code != http.StatusTooManyRequests {
		t.Fatalf("attempt %d answered %d, want 429", authAttemptLimit, code)
	}
}

// A credential request that fails for a non-credential reason (registration
// closed, setup already done, malformed body) is a configuration answer, not a
// guess, and must not spend the failure budget. Only the 401 an explicit
// "invalid username or password" produces counts.
func TestCredentialThrottleIgnoresNonCredentialRefusals(t *testing.T) {
	resetCredentialBudgets()
	const peer = "198.51.100.85:1234"
	closedRegistration := authThrottleMiddleware(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "self-registration is disabled", http.StatusForbidden)
	})
	// Above the failure budget (10) but below the attempt ceiling (30), so
	// hitting 30 attempts here would not mask which budget was spent.
	for i := 0; i < authFailLimit+2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/register", nil)
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		closedRegistration(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d answered %d", i, rec.Code)
		}
	}
	ok := authThrottleMiddleware(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodPost, "/api/register", nil)
	req.RemoteAddr = peer
	rec := httptest.NewRecorder()
	ok(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("403 answers spent the failure budget: a later valid request got %d", rec.Code)
	}
}
