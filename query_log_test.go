package main

import (
	"testing"
)

// Client identification is persisted with each request so history — not just
// the live response — can answer "which clients hit us".
func TestQueryLogPersistsClientIdentification(t *testing.T) {
	initDB()
	rec := queryRecord{
		Method: "GET", Path: "/echo", IP: "198.51.100.9",
		ConnectionType: "datacenter", Country: "Testland",
		ClientName: "curl", ClientFamily: "cli", ClientSource: "ja4_measured",
		JA4: "t13i3111h2_e8f1e7e78f70_b26ce05bbdd6", JA3: "hash",
		UserAgent: "curl/8.5.0", Spoofed: true,
	}
	LogQueryDetailed(rec)
	FlushQueryLog()

	rows := fetchLogs(logFilter{IP: rec.IP, Limit: 5})
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	got := rows[0]
	for k, want := range map[string]string{
		"client_name": "curl", "client_family": "cli", "client_source": "ja4_measured",
		"ja4": rec.JA4, "spoofed": "true", "user_agent": "curl/8.5.0",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}

	// The new filters must narrow on those columns.
	if rows := fetchLogs(logFilter{IP: rec.IP, Family: "cli", Limit: 5}); len(rows) != 1 {
		t.Errorf("family filter dropped the row")
	}
	if rows := fetchLogs(logFilter{IP: rec.IP, Family: "browser", Limit: 5}); len(rows) != 0 {
		t.Errorf("family filter matched the wrong row")
	}
	spoofed := true
	if rows := fetchLogs(logFilter{IP: rec.IP, Spoofed: &spoofed, Limit: 5}); len(rows) != 1 {
		t.Errorf("spoofed filter dropped the row")
	}
	notSpoofed := false
	if rows := fetchLogs(logFilter{IP: rec.IP, Spoofed: &notSpoofed, Limit: 5}); len(rows) != 0 {
		t.Errorf("spoofed=false matched a spoofed row")
	}
	if rows := fetchLogs(logFilter{IP: rec.IP, Fingerprint: rec.JA4, Limit: 5}); len(rows) != 1 {
		t.Errorf("fingerprint filter dropped the row")
	}
}

// A long UA is truncated: the log is for triage, not archival.
func TestQueryLogTruncatesUserAgent(t *testing.T) {
	initDB()
	ua := ""
	for i := 0; i < 400; i++ {
		ua += "x"
	}
	LogQueryDetailed(queryRecord{Method: "GET", Path: "/echo", IP: "203.0.113.9", UserAgent: ua})
	FlushQueryLog()
	rows := fetchLogs(logFilter{IP: "203.0.113.9", Limit: 5})
	if len(rows) != 1 {
		t.Fatalf("rows = %d", len(rows))
	}
	if len(rows[0]["user_agent"]) > 200 {
		t.Fatalf("UA was not truncated: %d bytes", len(rows[0]["user_agent"]))
	}
}

// Every row in a flushed batch used to carry the flush time (time.Now at
// commit), not the request time: a batch delayed behind a slow disk looked
// like a traffic burst when it landed. The request path must stamp the row.
func TestQueryLogTimestampIsRequestTime(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM query_log`)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM query_log`) })
	rec := queryRecord{TS: "2026-01-02T03:04:05Z", Method: "GET", Path: "/echo", IP: "198.51.100.8"}
	LogQueryDetailed(rec)
	FlushQueryLog()
	var ts string
	if err := db.QueryRow(`SELECT ts FROM query_log WHERE ip = ? ORDER BY id DESC LIMIT 1`, rec.IP).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	if ts != rec.TS {
		t.Fatalf("stored ts = %q, want the request stamp %q", ts, rec.TS)
	}
	// A caller that leaves TS empty (the simple LogQuery path) still gets a
	// stamp rather than an empty column.
	LogQuery("GET", "/echo", "198.51.100.9", "unknown", "United States")
	FlushQueryLog()
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM query_log WHERE ip = ? AND ts <> ''`, "198.51.100.9").Scan(&n)
	if n != 1 {
		t.Fatalf("a queue-only record got no timestamp (%d rows stamped)", n)
	}
}

// A caller that flushes a record directly (writeQueryLogSync, or any future
// internal caller) must not write an empty ts: filtering, retention and the
// chart buckets all compare ts strings.
func TestDirectFlushStampsEmptyTimestamp(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM query_log`)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM query_log`) })
	flushQueryLog([]queryRecord{{Method: "GET", Path: "/echo", IP: "198.51.100.23"}})
	var ts string
	if err := db.QueryRow(`SELECT ts FROM query_log WHERE ip = ?`, "198.51.100.23").Scan(&ts); err != nil {
		t.Fatal(err)
	}
	if ts == "" {
		t.Fatal("a directly flushed record has an empty ts")
	}
}
