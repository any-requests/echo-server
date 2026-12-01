package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func notifyAs(u *User, method, target, body string) int {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if u != nil {
		req = withUser(req, u)
	}
	rec := httptest.NewRecorder()
	notificationHandler(rec, req)
	return rec.Code
}

// Notifications are a shared operator queue: everyone may read them, but
// marking them read or clearing them hides events from the admin who acts on
// them. A viewer used to be able to do both (all=1 marked everything read,
// DELETE ...?all=1 emptied the queue).
func TestOnlyAdminsClearOrMarkNotifications(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM notifications`)
	Notify("info", "config updated", "site_name", "audit")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM notifications`) })

	viewer := &User{Username: "viewer", Role: RoleViewer}
	admin := &User{Username: "admin", Role: RoleAdmin}

	if code := notifyAs(viewer, http.MethodGet, "/api/notifications", ""); code != http.StatusOK {
		t.Fatalf("viewer GET answered %d, want 200", code)
	}
	// Snapshot the seeded row's id: async webhook-delivery goroutines from
	// other tests can call Notify() concurrently, so the absolute table count
	// is not stable — the guarantee is that the viewer's denied calls do not
	// delete or mark THIS row.
	var seededID int64
	if err := db.QueryRow(`SELECT id FROM notifications WHERE title = 'config updated' ORDER BY id DESC LIMIT 1`).Scan(&seededID); err != nil {
		t.Fatalf("seeded notification missing: %v", err)
	}
	if code := notifyAs(viewer, http.MethodPost, "/api/notifications", `{"all":true}`); code != http.StatusForbidden {
		t.Fatalf("viewer mark-all answered %d, want 403", code)
	}
	if code := notifyAs(viewer, http.MethodDelete, "/api/notifications?all=1", ""); code != http.StatusForbidden {
		t.Fatalf("viewer clear answered %d, want 403", code)
	}
	var stillThere, read int
	_ = db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(read),0) FROM notifications WHERE id = ?`, seededID).Scan(&stillThere, &read)
	if stillThere != 1 || read != 0 {
		t.Fatalf("viewer changed the seeded notification: present=%d read=%d", stillThere, read)
	}

	if code := notifyAs(admin, http.MethodPost, "/api/notifications", `{"all":true}`); code != http.StatusOK {
		t.Fatalf("admin mark-all answered %d", code)
	}
	if code := notifyAs(admin, http.MethodDelete, "/api/notifications", ""); code != http.StatusNoContent {
		t.Fatalf("admin clear answered %d", code)
	}
}
