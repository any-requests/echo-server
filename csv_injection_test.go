package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSVSafeNeutralisesFormulaLeads(t *testing.T) {
	cases := map[string]string{
		"=1+1":     "'=1+1",
		"+SUM(A1)": "'+SUM(A1)",
		"-2+3":     "'-2+3",
		"@cmd":     "'@cmd",
		"\t=cmd":   "'\t=cmd",
		"\r=cmd":   "'\r=cmd",
		"normal":   "normal",
		"":         "",
		"a=b":      "a=b",
		" /echo":   " /echo",
		"'already": "'already",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

// The query-log export is the path an attacker fully controls: a request to
// /=cmd|'/C calc'!A0 lands in query_log.path, and the export must not hand it
// to a spreadsheet as a live formula.
func TestLogsCSVNeutralisesAttackerPath(t *testing.T) {
	initDB()
	// Own address and cleanup: another test filters by 203.0.113.9 and expects
	// only its own row, so shared rows would make it fail.
	const testIP = "192.0.2.202"
	_, _ = db.Exec(`DELETE FROM query_log WHERE ip = ?`, testIP)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM query_log WHERE ip = ?`, testIP) })
	// A URL path always starts with "/", so the formula lead is not the first
	// character — but a client can request a dotted path such as
	// "=1+1" via percent-encoding and the server stores it verbatim, and an
	// operator can also paste a formula into a filter. Store both shapes.
	for _, path := range []string{"/=cmd|'/C calc'!A0", "=1+1", "@SUM(1)"} {
		if _, err := db.Exec(`INSERT INTO query_log(ts, method, path, ip) VALUES(?,?,?,?)`,
			"2026-01-01T00:00:00Z", "GET", path, testIP); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	logsExportHandler(rec, httptest.NewRequest(http.MethodGet, "/api/export/logs.csv", nil))
	body := rec.Body.String()
	for _, want := range []string{"'=1+1", "'@SUM(1)"} {
		if !strings.Contains(body, want) {
			t.Fatalf("CSV did not neutralise %q:\n%s", want, body)
		}
	}
	// A "/"-leading path is not a formula and is exported verbatim, which keeps
	// an ordinary log readable.
	if !strings.Contains(body, "/=cmd|'/C calc'!A0") {
		t.Fatalf("ordinary path was altered:\n%s", body)
	}
}

// Audit details quote provider URLs, command lines and webhook names; the same
// guard applies there.
func TestAuditCSVNeutralisesFormulaLeads(t *testing.T) {
	entries := []AuditEntry{{ID: 1, TS: "2026-01-01T00:00:00Z", Username: "=HYPERLINK()", Action: "@x", Target: "+y", Detail: "-z", IP: "1.2.3.4"}}
	rec := httptest.NewRecorder()
	auditCSV(rec, entries)
	for _, want := range []string{"'=HYPERLINK()", "'@x", "'+y", "'-z"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("audit CSV missing neutralised %q:\n%s", want, rec.Body.String())
		}
	}
}

// Usernames are operator-controlled but can still start with a formula lead.
func TestUsersCSVNeutralisesFormulaLeads(t *testing.T) {
	initDB()
	_, _ = db.Exec(`DELETE FROM users`)
	if _, err := db.Exec(`INSERT INTO users(username, password_hash, role, created_at, updated_at) VALUES(?,?,?,?,?)`,
		"=user", "x", "viewer", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	usersExportHandler(rec, httptest.NewRequest(http.MethodGet, "/api/export/users.csv", nil))
	if !strings.Contains(rec.Body.String(), "'=user") {
		t.Fatalf("users CSV not neutralised: %s", rec.Body.String())
	}
}

// A NULL connection_type must not make a whole log row disappear from the
// page and the exports: those columns have no NOT NULL constraint.
func TestFetchLogsKeepsRowsWithNullColumns(t *testing.T) {
	initDB()
	// A private, test-only IP: another test filters by 203.0.113.9 and expects
	// to see only its own row, so this row must not share that address, and it
	// is removed afterwards.
	const testIP = "192.0.2.201"
	_, _ = db.Exec(`DELETE FROM query_log WHERE ip = ?`, testIP)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM query_log WHERE ip = ?`, testIP) })
	if _, err := db.Exec(`INSERT INTO query_log(ts, method, path, ip, connection_type, country) VALUES(?,?,?,?,NULL,NULL)`,
		"2026-01-01T00:00:00Z", "GET", "/nullrow", testIP); err != nil {
		t.Fatal(err)
	}
	rows := fetchLogs(logFilter{IP: testIP, Limit: 200})
	if len(rows) != 1 {
		t.Fatalf("fetchLogs returned %d rows, want 1 (NULL columns must not drop the row)", len(rows))
	}
	if rows[0]["path"] != "/nullrow" {
		t.Fatalf("row path = %q", rows[0]["path"])
	}
	if rows[0]["connection_type"] != "" || rows[0]["country"] != "" {
		t.Fatalf("NULL columns not normalised: %+v", rows[0])
	}
}
