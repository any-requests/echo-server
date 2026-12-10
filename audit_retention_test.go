package main

import (
	"testing"
	"time"
)

// audit_log had no retention at all: it grew on every admin write and every
// audit query scanned an ever-larger table. The maintenance loop now trims it
// past audit_max_rows, mirroring the query-log ceiling. This pins the trim.
func TestTrimAuditCeiling(t *testing.T) {
	initDB()
	initExtraDB()
	setConfigForTest(t, "audit_max_rows", "5")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM audit_log`) })
	var maxID int64
	for i := 0; i < 10; i++ {
		res, err := db.Exec(`INSERT INTO audit_log(ts, username, action, target, detail, ip) VALUES(?,?,?,?,?,?)`,
			time.Now().UTC().Format(time.RFC3339), "u", "test.action", "t", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if id, _ := res.LastInsertId(); id > maxID {
			maxID = id
		}
	}
	if n := trimAuditCeiling(); n == 0 {
		t.Fatal("trimAuditCeiling trimmed nothing")
	}
	// Async audit writes from concurrent goroutines (webhook Notify) may add
	// fresh rows, so assert on the ids we inserted rather than an exact count:
	// nothing with id <= maxID-5 (the trimmed tail) should survive, and the
	// newest 5 of our rows (id > maxID-5) must remain.
	var survivingOld int
	_ = db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE id <= ?`, maxID-5).Scan(&survivingOld)
	if survivingOld != 0 {
		t.Fatalf("%d rows past the ceiling survived", survivingOld)
	}
	var remainingNew int
	_ = db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE id > ?`, maxID-5).Scan(&remainingNew)
	if remainingNew < 5 {
		t.Fatalf("only %d of the newest 5 rows remain", remainingNew)
	}
}

// audit_max_rows = 0 disables the ceiling.
func TestTrimAuditCeilingZeroDisables(t *testing.T) {
	initDB()
	initExtraDB()
	setConfigForTest(t, "audit_max_rows", "0")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM audit_log`) })
	for i := 0; i < 3; i++ {
		_, _ = db.Exec(`INSERT INTO audit_log(ts, username, action, target, detail, ip) VALUES(?,?,?,?,?,?)`,
			time.Now().UTC().Format(time.RFC3339), "u", "test.action", "t", "", "")
	}
	if n := trimAuditCeiling(); n != 0 {
		t.Fatalf("zero ceiling trimmed %d rows, want 0", n)
	}
	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&count)
	if count < 3 {
		t.Fatalf("zero ceiling deleted rows: %d", count)
	}
}

// Retention trims by row count, not by `MAX(id) - limit`. Id values have gaps
// (age-based purges and manual clears delete rows), so an id-arithmetic
// boundary deletes far more than the ceiling asks for; with sparse ids it can
// empty the table.
func TestTrimCeilingsUseRowCountNotIDArithmetic(t *testing.T) {
	initDB()
	initExtraDB() // audit_log lives in the extra schema
	_, _ = db.Exec(`DELETE FROM query_log`)
	_, _ = db.Exec(`DELETE FROM audit_log`)
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM query_log`)
		_, _ = db.Exec(`DELETE FROM audit_log`)
	})
	// Three rows with sparse ids: an "MAX(id) - 2" boundary is 99998, which
	// deletes every row.
	for _, id := range []int64{1, 1000, 100000} {
		if _, err := db.Exec(`INSERT INTO query_log(id, ts, method, path, ip) VALUES(?,?,?,?,?)`,
			id, "2026-01-01T00:00:00Z", "GET", "/e", "1.2.3.4"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO audit_log(id, ts, username, action, target, detail, ip) VALUES(?,?,?,?,?,?,?)`,
			id, "2026-01-01T00:00:00Z", "u", "a", "t", "d", "ip"); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		table, cfgKey string
		trim          func() int64
	}{
		{"query_log", "log_max_rows", trimLogCeiling},
		{"audit_log", "audit_max_rows", trimAuditCeiling},
	} {
		_ = SetConfig(tc.cfgKey, "2")
		tc.trim()
		_ = SetConfig(tc.cfgKey, "")
		var left int
		_ = db.QueryRow(`SELECT COUNT(*) FROM ` + tc.table).Scan(&left)
		if left != 2 {
			t.Errorf("%s: trim left %d rows, want 2", tc.table, left)
		}
	}
}
