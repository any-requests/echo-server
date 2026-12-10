package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A dead receiver subscribed to a busy event must not flood the bell with
// identical rows; the row's last_status still records every attempt.
func TestWebhookFailureNotifiesOncePerWindow(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM webhooks`)
	_, _ = db.Exec(`DELETE FROM notifications`)
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM webhooks`)
		_, _ = db.Exec(`DELETE FROM notifications`)
	})
	res, err := db.Exec(`INSERT INTO webhooks(name, url, secret, events, enabled, created_at) VALUES(?,?,?,?,1,?)`,
		"dead", "http://127.0.0.1:9/x", "", "*", time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	// AUTOINCREMENT never reuses ids, so a sibling test's webhook may own 1.
	id, _ := res.LastInsertId()
	// A previous test on this id cannot exist (ids are unique), but the
	// package-wide dedupe map must not carry a stale entry for it either.
	webhookNotifySeen.Lock()
	delete(webhookNotifySeen.last, id)
	webhookNotifySeen.Unlock()
	for i := 0; i < 20; i++ {
		recordWebhookOutcome(id, "dead", 0, errors.New("dial refused"))
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE title = 'Webhook 投递失败'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("twenty failures produced %d notifications, want 1", n)
	}
	var status string
	_ = db.QueryRow(`SELECT last_status FROM webhooks WHERE id = ?`, id).Scan(&status)
	if status == "" {
		t.Fatal("the row's last_status no longer records the failure")
	}
}

// The audit dictionary documents webhook.update / webhook.delete; both paths
// changed state without an entry, and the manual test was audited only on
// success. These are security-relevant integration changes, so each must leave
// a trail.
func TestWebhookMutationsAreAudited(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM webhooks`)
	_, _ = db.Exec(`DELETE FROM audit_log WHERE action LIKE 'webhook.%'`)
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM webhooks`)
		_, _ = db.Exec(`DELETE FROM audit_log WHERE action LIKE 'webhook.%'`)
	})
	res, err := db.Exec(`INSERT INTO webhooks(name, url, secret, events, enabled, created_at) VALUES(?,?,?,?,1,?)`,
		"audit-me", "http://127.0.0.1:9/x", "", "*", time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	admin := &User{Username: "wheel", Role: RoleAdmin}

	// Enable toggle.
	req := withUser(httptest.NewRequest(http.MethodPatch, "/api/webhooks", strings.NewReader(`{"id":`+strconv.FormatInt(id, 10)+`,"enabled":false}`)), admin)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	webhookHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch = %d", rec.Code)
	}
	// Delete.
	req = withUser(httptest.NewRequest(http.MethodDelete, "/api/webhooks?id="+strconv.FormatInt(id, 10), nil), admin)
	rec = httptest.NewRecorder()
	webhookHandler(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}
	for _, action := range []string{"webhook.update", "webhook.delete"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("%s left no audit entry", action)
		}
	}
}

// Toggling or deleting an id that does not exist used to answer 200/204 and
// write an audit row with an empty name, as if the action had happened.
func TestUnknownAPIKeyAndWebhookIDsAreRejected(t *testing.T) {
	initExtraDB()
	admin := &User{Username: "wheel", Role: RoleAdmin}
	cases := []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
		req     *http.Request
		want    int
	}{
		{"apikey patch", apiKeysHandler,
			httptest.NewRequest(http.MethodPatch, "/api/apikeys", strings.NewReader(`{"id":990001,"enabled":true}`)), http.StatusNotFound},
		{"apikey delete", apiKeysHandler,
			httptest.NewRequest(http.MethodDelete, "/api/apikeys?id=990001", nil), http.StatusNotFound},
		{"webhook patch", webhookHandler,
			httptest.NewRequest(http.MethodPatch, "/api/webhooks", strings.NewReader(`{"id":990001,"enabled":true}`)), http.StatusNotFound},
		{"webhook delete", webhookHandler,
			httptest.NewRequest(http.MethodDelete, "/api/webhooks?id=990001", nil), http.StatusNotFound},
	}
	for _, c := range cases {
		c.req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		c.handler(rec, withUser(c.req, admin))
		if rec.Code != c.want {
			t.Errorf("%s = %d, want %d", c.name, rec.Code, c.want)
		}
	}
}
