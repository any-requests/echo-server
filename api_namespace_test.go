package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The edge middleware exempts /api/* from the IP allow/deny lists, the rate
// limiter and the maintenance window so the console can never lock its operator
// out. That exemption made the echo catch-all a bypass: any path prefixed with
// /api/ reached the echo handler without any of the three. Verified against a
// live instance: with 127.0.0.1 denied, /echo answered 403 while /api/anything
// answered 200; with a limit of one request per minute, /echo answered 429 from
// the second call while /api/echo stayed at 200.
func TestAPIKeyspaceIsNotAnEchoEndpoint(t *testing.T) {
	setConfigForTest(t, "require_token", "")
	for _, path := range []string{"/api", "/api/echo", "/api/anything", "/api//echo"} {
		rec := httptest.NewRecorder()
		rootHandler(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s answered %d, want 404 (the API namespace must not echo)", path, rec.Code)
		}
	}
	// The echo surface itself is unchanged.
	rec := httptest.NewRecorder()
	rootHandler(rec, httptest.NewRequest(http.MethodGet, "/echo", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/echo answered %d", rec.Code)
	}
}
