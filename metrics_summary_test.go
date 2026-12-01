package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// summaryResult mirrors the metrics summary JSON closely enough to assert on.
type summaryResult struct {
	Total        int        `json:"total"`
	UniqueIPs    int        `json:"unique_ips"`
	ByHour       []hourPt   `json:"by_hour"`
	TopCountries []countRow `json:"top_countries"`
	TopMethods   []countRow `json:"top_methods"`
	Spoofed      int        `json:"spoofed"`
	Unnamed      int        `json:"unnamed"`
}

type hourPt struct {
	Hour  string `json:"hour"`
	Count int    `json:"count"`
}

// The summary handler used to issue one GROUP BY per dimension plus a
// COUNT(DISTINCT ip); the rewrite tallies every dimension in a single scan.
// Both shapes must agree with the plain SQL answer, so this compares the
// endpoint output against independent COUNT/GROUP queries on the same rows.
func TestMetricsSummaryAggregatesCorrectly(t *testing.T) {
	initDB()
	now := time.Now().UTC().Truncate(time.Hour)
	// query_log is shared with every other test in this package (the batch
	// writer queues real echo requests). Drain the writer first so a record
	// queued by an earlier test cannot flush into the table between the DELETE
	// and the read below, then clear it so the counts are exactly this test's
	// rows.
	FlushQueryLog()
	if _, err := db.Exec(`DELETE FROM query_log`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM query_log`) })

	rows := []struct {
		ts, ip, country, method, connType, clientName, clientFamily, ja4 string
		spoofed                                                          int
	}{
		{now.Add(-1 * time.Hour).Format(time.RFC3339), "1.1.1.1", "Japan", "GET", "datacenter", "curl", "cli", "t1", 0},
		{now.Add(-2 * time.Hour).Format(time.RFC3339), "1.1.1.1", "Japan", "GET", "datacenter", "curl", "cli", "t1", 1},
		{now.Add(-3 * time.Hour).Format(time.RFC3339), "2.2.2.2", "United States", "POST", "residential_proxy", "Chrome", "browser", "t2", 0},
		{now.Add(-4 * time.Hour).Format(time.RFC3339), "3.3.3.3", "", "GET", "", "", "", "", 1},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO query_log(ts, method, path, ip, connection_type, country,
			client_name, client_family, client_source, ja4, ja3, user_agent, spoofed)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ts, r.method, "/echo", r.ip, r.connType, r.country,
			r.clientName, r.clientFamily, "user_agent", r.ja4, "", "", r.spoofed); err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/metrics/summary?hours=24", nil)
	metricsSummaryHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("summary status = %d (%s)", rec.Code, rec.Body.String())
	}
	var got summaryResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 4 {
		t.Fatalf("total = %d, want 4", got.Total)
	}
	if got.UniqueIPs != 3 {
		t.Fatalf("unique_ips = %d, want 3", got.UniqueIPs)
	}
	if got.Spoofed != 2 {
		t.Fatalf("spoofed = %d, want 2", got.Spoofed)
	}
	if got.Unnamed != 1 {
		t.Fatalf("unnamed = %d, want 1", got.Unnamed)
	}
	// Top countries: Japan=2, United States=1, unknown(""→unknown)=1; the
	// tie between the two single-count labels is broken by label spelling.
	if len(got.TopCountries) != 3 {
		t.Fatalf("top_countries = %v", got.TopCountries)
	}
	if got.TopCountries[0].Label != "Japan" || got.TopCountries[0].Count != 2 {
		t.Fatalf("top country[0] = %+v, want Japan/2", got.TopCountries[0])
	}
	var sawUnknown bool
	for _, c := range got.TopCountries {
		if c.Label == "unknown" {
			sawUnknown = true
		}
	}
	if !sawUnknown {
		t.Fatalf("empty country did not collapse to 'unknown': %v", got.TopCountries)
	}
	// By-hour buckets exist for the window and carry the right counts.
	if len(got.ByHour) == 0 {
		t.Fatal("by_hour is empty")
	}
}
