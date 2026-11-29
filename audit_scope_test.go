package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// auditAs calls the handler as a given account and returns the usernames it
// could see.
func auditAs(t *testing.T, u *User, query string) (int, []string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/audit"+query, nil)
	if u != nil {
		req = req.WithContext(context.WithValue(req.Context(), userCtxKey{}, u))
	}
	rec := httptest.NewRecorder()
	auditHandler(rec, req)
	var rows []struct {
		Username string `json:"username"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rows)
	seen := make([]string, 0, len(rows))
	for _, r := range rows {
		seen = append(seen, r.Username)
	}
	return rec.Code, seen
}

// The audit trail names who did what from which address. A viewer may read
// their own entries, never everyone else's, and cannot widen the query with a
// username filter to see another account's activity.
func TestViewerSeesOnlyTheirOwnAuditEntries(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM audit_log`)
	for _, row := range []struct{ user, action, target string }{
		{"admin", "config.update", "site_name"},
		{"viewer", "viewer.read", ""},
		{"admin", "user.create", "viewer"},
	} {
		if _, err := db.Exec(`INSERT INTO audit_log(ts, username, action, target, detail, ip) VALUES(?,?,?,?,?,?)`,
			"2026-01-01T00:00:00Z", row.user, row.action, row.target, "", "203.0.113.9"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM audit_log`) })

	_, adminSeen := auditAs(t, &User{Username: "admin", Role: RoleAdmin}, "?limit=10")
	if len(adminSeen) != 3 {
		t.Fatalf("admin saw %d entries (%v), want 3", len(adminSeen), adminSeen)
	}

	code, viewerSeen := auditAs(t, &User{Username: "viewer", Role: RoleViewer}, "?limit=10")
	if code != http.StatusOK {
		t.Fatalf("viewer audit answered %d", code)
	}
	for _, u := range viewerSeen {
		if u != "viewer" {
			t.Fatalf("viewer saw another account's entry (%q); seen=%v", u, viewerSeen)
		}
	}

	// A username filter must not widen what the viewer may see.
	_, filtered := auditAs(t, &User{Username: "viewer", Role: RoleViewer}, "?username=admin")
	for _, u := range filtered {
		if u == "admin" {
			t.Fatalf("viewer read the admin's entries through ?username=admin")
		}
	}
	// The filter is ignored, not honoured: the viewer still sees their own
	// entry (the account filter is forced to their name), which is the right
	// shape - it proves the query parameter cannot redirect the scope.
	if len(filtered) == 0 {
		t.Fatal("the filter suppressed the viewer's own entry; the scope should be forced, not the query dropped")
	}

	// An unauthenticated call is refused rather than returning the trail.
	if code, _ := auditAs(t, nil, "?limit=10"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous audit answered %d", code)
	}
}
