package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

// The bell body is stored verbatim and served as JSON. Truncating a
// multi-byte body at a byte offset (4000) split a character, leaving invalid
// UTF-8 in SQLite and a broken glyph in the console.
func TestNotifyTruncationKeepsUTF8(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM notifications`)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM notifications`) })
	Notify("warning", "x", strings.Repeat("中", 2000), "test") // 6000 bytes > 4000
	var stored string
	if err := db.QueryRow(`SELECT body FROM notifications ORDER BY id DESC LIMIT 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(stored) || len(stored) > 4000 {
		t.Fatalf("stored body invalid UTF-8 or oversized (len=%d valid=%v)", len(stored), utf8.ValidString(stored))
	}
	rec := httptest.NewRecorder()
	notificationHandler(rec, withUser(httptest.NewRequest(http.MethodGet, "/api/notifications?limit=1", nil),
		&User{Username: "admin", Role: RoleAdmin}))
	var out struct{ Items []map[string]any }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
}
