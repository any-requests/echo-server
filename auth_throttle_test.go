package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// loginAs runs the login handler for one attempt and returns the status.
func loginAs(t *testing.T, peer, user, pass string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = peer
	rec := httptest.NewRecorder()
	loginHandler(rec, req)
	return rec.Code
}

// The failure budget must be keyed per (client, account): a spray at made-up
// usernames from one address used to lock every account behind that address
// out, including the administrator's.
func TestUnknownUsernamesDoNotLockOutARealAccount(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM users`)
	usersOnce = sync.Once{}
	t.Setenv("ECHO_SERVER_ADMIN_USERNAME", "root")
	t.Setenv("ECHO_SERVER_ADMIN_PASSWORD", "rootpass123")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM users`); usersOnce = sync.Once{} })
	initUsers()
	resetCredentialBudgets()

	const peer = "198.51.100.44:1234"
	for i := 0; i < authFailLimit; i++ {
		if code := loginAs(t, peer, "made-up-name", "x"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code := loginAs(t, peer, "root", "rootpass123"); code != http.StatusOK {
		t.Fatalf("the real account was locked out by attempts on a made-up name: %d", code)
	}
}

// The protection that motivated the budget must still work: guessing one
// account from one address stops after the per-account limit.
func TestGuessingOneAccountIsThrottled(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM users`)
	usersOnce = sync.Once{}
	t.Setenv("ECHO_SERVER_ADMIN_USERNAME", "root")
	t.Setenv("ECHO_SERVER_ADMIN_PASSWORD", "rootpass123")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM users`); usersOnce = sync.Once{} })
	initUsers()
	resetCredentialBudgets()

	const peer = "198.51.100.45:1234"
	sawLimit := false
	for i := 0; i < authFailLimit+3; i++ {
		if code := loginAs(t, peer, "root", "wrong"); code == http.StatusTooManyRequests {
			sawLimit = true
			break
		}
	}
	if !sawLimit {
		t.Fatalf("guessing one account was never throttled in %d attempts", authFailLimit+3)
	}
	// Even the correct password is refused once the account's budget is spent.
	if code := loginAs(t, peer, "root", "rootpass123"); code != http.StatusTooManyRequests {
		t.Fatalf("after the budget was spent, a login answered %d", code)
	}
}

// A client spraying many accounts still hits the address-wide ceiling.
func TestSprayAcrossAccountsHitsTheClientCeiling(t *testing.T) {
	initDB()
	resetCredentialBudgets()
	const peer = "198.51.100.46:1234"
	sawLimit := false
	for i := 0; i < authClientFailLimit+2; i++ {
		if code := loginAs(t, peer, "user-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "x"); code == http.StatusTooManyRequests {
			sawLimit = true
			break
		}
	}
	if !sawLimit {
		t.Fatalf("a spray across accounts never hit the client ceiling")
	}
}

// A legitimate user who logs in repeatedly spends nothing: only failures are
// charged, so a busy console behind one address never throttles itself.
func TestSuccessfulLoginsAreNeverCharged(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM users`)
	usersOnce = sync.Once{}
	t.Setenv("ECHO_SERVER_ADMIN_USERNAME", "root")
	t.Setenv("ECHO_SERVER_ADMIN_PASSWORD", "rootpass123")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM users`); usersOnce = sync.Once{} })
	initUsers()
	resetCredentialBudgets()

	const peer = "198.51.100.47:1234"
	for i := 0; i < authAttemptLimit+10; i++ {
		if code := loginAs(t, peer, "root", "rootpass123"); code != http.StatusOK {
			t.Fatalf("successful login %d answered %d", i, code)
		}
	}
}

// resetCredentialBudgets clears both budget maps so tests do not share state.
func resetCredentialBudgets() {
	authThrottle.Lock()
	authThrottle.peers = map[string]*authPeerState{}
	authThrottle.Unlock()
	authAccountThrottle.Lock()
	authAccountThrottle.accounts = map[string]*authPeerState{}
	authAccountThrottle.Unlock()
}
