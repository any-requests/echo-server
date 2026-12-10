package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A read-only export answered whatever method arrived. TRACE and DELETE
// reached the handler and streamed the export, so a cache or proxy that
// replays non-GET methods could make the console serve data it should refuse.
func TestExportHandlersRejectNonGET(t *testing.T) {
	initDB()
	for _, tc := range []struct {
		name string
		path string
		h    http.HandlerFunc
	}{
		{"config", "/api/export/config.json", configExportHandler},
		{"users", "/api/export/users.csv", usersExportHandler},
		{"openapi", "/api/openapi.json", openAPIHandler},
		{"environment", "/api/system/environment", environmentHandler},
	} {
		for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPatch, "TRACE"} {
			rec := httptest.NewRecorder()
			tc.h(rec, httptest.NewRequest(method, tc.path, nil))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s export answered %s with %d, want 405", tc.name, method, rec.Code)
			}
		}
		rec := httptest.NewRecorder()
		tc.h(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s export GET = %d, want 200", tc.name, rec.Code)
		}
	}
}

// A malformed mark-read body must be rejected: answering "ok" told the
// console a notification had been marked read when nothing changed.
func TestNotificationPostRequiresAValidBody(t *testing.T) {
	initExtraDB()
	cases := []struct {
		body string
		want int
	}{
		{`{"x":`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
		// A non-existent id is a 404, not a silent "ok": the delete routes
		// answer the same way, so "marked read" always means a row changed.
		{`{"id":99999}`, http.StatusNotFound},
		{`{"all":true}`, http.StatusOK},
	}
	// Marking notifications read is an admin action (a viewer gets 403, tested
	// separately); this test is about the body, so it runs as an admin.
	admin := &User{Username: "admin", Role: RoleAdmin}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		req := withUser(httptest.NewRequest(http.MethodPost, "/api/notifications", strings.NewReader(c.body)), admin)
		notificationHandler(rec, req)
		if rec.Code != c.want {
			t.Errorf("body %q answered %d, want %d", c.body, rec.Code, c.want)
		}
	}
}
