package main

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// time.AddDate overflows for a huge day count, and "ts < tomorrow" deletes the
// whole table: a purge request carrying MaxInt64 emptied the query log.
func TestPurgeLogsRefusesAnOverflowingWindow(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM query_log`)
	_, _ = db.Exec(`INSERT INTO query_log(ts, method, path, ip) VALUES(?,?,?,?)`,
		"2026-12-01T00:00:00Z", "GET", "/echo", "1.2.3.4")

	body := `{"days":` + strconv.FormatInt(math.MaxInt64, 10) + `}`
	req := httptest.NewRequest(http.MethodPost, "/api/system/purge-logs", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	purgeLogsHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an overflowing window answered %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM query_log`).Scan(&n)
	if n != 1 {
		t.Fatalf("rows were deleted by an invalid window: %d left", n)
	}
	_, _ = db.Exec(`DELETE FROM query_log`)
}

func TestRetentionCutoffBounds(t *testing.T) {
	for _, days := range []int{0, -1, math.MaxInt32, maxRetentionDays + 1} {
		if _, ok := retentionCutoff(days); ok {
			t.Fatalf("retentionCutoff(%d) accepted an unusable window", days)
		}
	}
	if _, ok := retentionCutoff(7); !ok {
		t.Fatal("retentionCutoff(7) rejected a normal window")
	}
}
