package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func withUser(r *http.Request, u *User) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), userCtxKey{}, u))
}

func postView(t *testing.T, u *User, body string) int {
	t.Helper()
	req := withUser(httptest.NewRequest(http.MethodPost, "/api/views", strings.NewReader(body)), u)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	savedViewHandler(rec, req)
	return rec.Code
}

func listViews(t *testing.T, u *User) []map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	savedViewHandler(rec, withUser(httptest.NewRequest(http.MethodGet, "/api/views", nil), u))
	var out []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// Saved views are per-account. Two viewers used to see each other's views, one
// could delete the other's by guessing its id, and because the table was
// UNIQUE(page, name) a same-name save replaced the other account's row.
func TestSavedViewsAreScopedToTheirOwner(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM saved_views`)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM saved_views`) })

	alice := &User{Username: "alice", Role: RoleViewer}
	bob := &User{Username: "bob", Role: RoleViewer}

	if code := postView(t, alice, `{"name":"errors","page":"logs","filters":"{\"q\":\"A\"}"}`); code != http.StatusOK {
		t.Fatalf("alice save answered %d", code)
	}
	if got := listViews(t, bob); len(got) != 0 {
		t.Fatalf("bob sees %d of alice's views: %v", len(got), got)
	}

	// The same name may exist for a second account without replacing the first.
	if code := postView(t, bob, `{"name":"errors","page":"logs","filters":"{\"q\":\"B\"}"}`); code != http.StatusOK {
		t.Fatalf("bob save with the same name answered %d (the unique key must include the owner)", code)
	}
	aliceViews := listViews(t, alice)
	if len(aliceViews) != 1 || aliceViews[0]["filters"] != `{"q":"A"}` {
		t.Fatalf("alice's view was replaced: %v", aliceViews)
	}
	bobViews := listViews(t, bob)
	if len(bobViews) != 1 || bobViews[0]["filters"] != `{"q":"B"}` {
		t.Fatalf("bob's view: %v", bobViews)
	}

	// Deleting by id must be scoped: bob cannot remove alice's row, and the
	// answer does not confirm that the id exists.
	id := int64(aliceViews[0]["id"].(float64))
	rec := httptest.NewRecorder()
	savedViewHandler(rec, withUser(httptest.NewRequest(http.MethodDelete, "/api/views?id="+strconv.FormatInt(id, 10), nil), bob))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bob's delete of alice's view answered %d", rec.Code)
	}
	if got := listViews(t, alice); len(got) != 1 {
		t.Fatalf("alice's view was deleted by bob: %v", got)
	}

	// Alice can still remove her own.
	rec = httptest.NewRecorder()
	savedViewHandler(rec, withUser(httptest.NewRequest(http.MethodDelete, "/api/views?id="+strconv.FormatInt(id, 10), nil), alice))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("owner delete answered %d", rec.Code)
	}
}
