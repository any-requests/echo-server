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

// A saved view is a filter preset; the list and the stored blob are bounded so
// one account cannot make every page load stream an unbounded table.
func TestSavedViewsAreBounded(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM saved_views`)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM saved_views`) })
	u := &User{Username: "bounded", Role: RoleViewer}

	if code := postView(t, u, `{"name":"bad","page":"logs","filters":"not json"}`); code != http.StatusBadRequest {
		t.Fatalf("non-JSON filters answered %d, want 400", code)
	}
	big := `{"name":"big","page":"logs","filters":"{\"q\":\"` + strings.Repeat("x", maxSavedViewFilters+1) + `\"}"}`
	if code := postView(t, u, big); code != http.StatusBadRequest {
		t.Fatalf("oversized filters answered %d, want 400", code)
	}
	for i := 0; i < maxSavedViewsPerPage; i++ {
		body := `{"name":"v` + strconv.Itoa(i) + `","page":"logs","filters":"{}"}`
		if code := postView(t, u, body); code != http.StatusOK {
			t.Fatalf("view %d answered %d", i, code)
		}
	}
	if code := postView(t, u, `{"name":"one-too-many","page":"logs","filters":"{}"}`); code != http.StatusConflict {
		t.Fatalf("a view past the per-page cap answered %d, want 409", code)
	}
}

// At the per-page cap an overwrite of an existing view must still succeed:
// saving a view again does not grow the table, and "delete one first" left no
// way to update a view once the page had reached its limit.
func TestSavedViewOverwriteAllowedAtCap(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM saved_views`)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM saved_views`) })
	u := &User{Username: "capper", Role: RoleViewer}
	for i := 0; i < maxSavedViewsPerPage; i++ {
		if code := postView(t, u, `{"name":"v`+strconv.Itoa(i)+`","page":"logs","filters":"{}"}`); code != http.StatusOK {
			t.Fatalf("fill %d answered %d", i, code)
		}
	}
	if code := postView(t, u, `{"name":"v0","page":"logs","filters":"{\"q\":\"changed\"}"}`); code != http.StatusOK {
		t.Fatalf("overwrite at the cap answered %d, want 200", code)
	}
	views := listViews(t, u)
	if len(views) != maxSavedViewsPerPage {
		t.Fatalf("overwrite changed the row count to %d", len(views))
	}
}
