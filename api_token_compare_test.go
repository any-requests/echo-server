package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every other secret in the codebase is compared with subtle.ConstantTimeCompare
// (passwords, API-key hashes, reset-token hashes); the static API token was
// compared with !=, which leaks the shared secret one byte at a time through
// response timing. This pins both the accept path and the reject path.
func TestStaticAPITokenAcceptsAndRejects(t *testing.T) {
	setConfigForTest(t, "api_token", "shared-secret-value")

	ok := func(r *http.Request) bool {
		rec := httptest.NewRecorder()
		apiTokenMiddleware(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})(rec, r)
		return rec.Code == http.StatusOK
	}

	good := httptest.NewRequest("GET", "/echo", nil)
	good.Header.Set("X-API-Token", "shared-secret-value")
	if !ok(good) {
		t.Fatal("the configured token was refused")
	}

	// A value that shares a prefix must be refused exactly like a wholly
	// different one; the comparison itself is what this guards.
	for _, v := range []string{"", "wrong", "shared-secret-valug", "shared-secret-value-extra"} {
		bad := httptest.NewRequest("GET", "/echo", nil)
		bad.Header.Set("X-API-Token", v)
		if ok(bad) {
			t.Fatalf("token %q was accepted", v)
		}
	}

	// The query-parameter form goes through isAuthorized, which must also
	// compare in constant time and accept the same value.
	q := httptest.NewRequest("GET", "/echo?token=shared-secret-value", nil)
	if !isAuthorized(q) {
		t.Fatal("isAuthorized refused the configured token from the query parameter")
	}
	q = httptest.NewRequest("GET", "/echo?token=shared-secret-valug", nil)
	if isAuthorized(q) {
		t.Fatal("isAuthorized accepted a near-miss token")
	}
}

// With no token configured the middleware is open (that is the documented
// "require_token off" behaviour) and an empty header never matches a configured
// secret.
func TestStaticAPITokenEmptyHeaderNeverMatches(t *testing.T) {
	setConfigForTest(t, "api_token", "configured-value")
	r := httptest.NewRequest("GET", "/echo", nil)
	r.Header.Set("X-API-Token", "")
	if isAuthorized(r) {
		t.Fatal("an empty token authorised a configured secret")
	}
}
