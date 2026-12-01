package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"time"
)

type countRow struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// metricsSummaryHandler aggregates query_log by hour and by the dimensions the
// console charts need. ?hours=N (1..720, default 24).
func metricsSummaryHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	initDB()
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			hours = n
			if hours > 720 {
				hours = 720
			}
		}
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Truncate(time.Hour)
	sinceStr := since.Format(time.RFC3339)

	byHour, agg := summaryScan(sinceStr, since)
	// total is recomputed by summaryScan's single pass; unique_ips is the
	// cardinality of the tallied ip dimension.
	writeJSON(w, map[string]any{
		"hours":         hours,
		"since":         sinceStr,
		"total":         agg["_total"].m["total"],
		"unique_ips":    len(agg["ip"].m),
		"by_hour":       byHour,
		"top_ips":       topCounts(agg["ip"], 8),
		"top_countries": topCounts(agg["country"], 8),
		"top_methods":   topCounts(agg["method"], 8),
		"by_connection": topCounts(agg["connection_type"], 8),
		"top_clients":   topCounts(agg["client_name"], 10),
		"by_family":     topCounts(agg["client_family"], 8),
		"top_ja4":       topCounts(agg["ja4"], 8),
		"spoofed":       agg["_total"].m["spoofed"],
		"unnamed":       agg["_total"].m["unnamed"],
	})
}

// topCounts renders one dimension's tallies as the top `limit` labels, with
// empty labels collapsed to "unknown" (matching the old NULLIF expression).
// Ties are broken by label so the output is stable between calls.
func topCounts(d dimCounts, limit int) []countRow {
	out := make([]countRow, 0, len(d.m))
	for label, n := range d.m {
		if label == "" {
			label = "unknown"
		}
		out = append(out, countRow{Label: label, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// dimCounts is one dimension's tallies for the summary window.
type dimCounts struct {
	m map[string]int
}

// summaryScan walks the window ONCE, in (ts)-index order, and tallies every
// dimension the dashboard needs in the same pass. The old shape issued one
// GROUP BY per dimension (plus COUNT(DISTINCT ip) and two filtered counts),
// each doing its own full-window scan and temp-b-tree sort: at 300k rows that
// was ~300 ms per dimension and over 4 s for the endpoint, and concurrent
// dashboard refreshes serialised on SQLite's read pool. One pass is a single
// scan; adding a covering (ts, dim) index per dimension instead would have
// tripled every insert on the hot echo path, so this stays a read-side fix.
//
// byHour is pre-filled for the requested window; callers only read the hour
// buckets the window names.
func summaryScan(sinceStr string, since time.Time) ([]map[string]any, map[string]dimCounts) {
	dims := []string{"ip", "country", "method", "connection_type", "client_name", "client_family", "ja4", "_total"}
	agg := make(map[string]dimCounts, len(dims))
	for _, d := range dims {
		agg[d] = dimCounts{m: map[string]int{}}
	}
	hourCounts := map[string]int{}

	// The hour bucket is derived from the ts string in Go rather than with
	// SQLite's strftime(): the timestamp is ISO-8601 (…:00Z), so the hour key
	// is ts[:13] + ":00:00Z". strftime() cost ~100 ms over a 200k-row window on
	// top of the row reads; slicing the string costs nothing.
	rows, err := db.Query(`SELECT ts, ip, country, method,
		connection_type, client_name, client_family, ja4, spoofed
		FROM query_log WHERE ts >= ?`, sinceStr)
	if err == nil {
		for rows.Next() {
			var ts, ip string
			var country, method, connType, clientName, clientFamily, ja4 sql.NullString
			var sp int
			if err := rows.Scan(&ts, &ip, &country, &method, &connType, &clientName, &clientFamily, &ja4, &sp); err != nil {
				continue
			}
			hour := tsHourKey(ts)
			hourCounts[hour]++
			agg["ip"].m[ip]++
			agg["country"].m[country.String]++
			agg["method"].m[method.String]++
			agg["connection_type"].m[connType.String]++
			agg["client_name"].m[clientName.String]++
			agg["client_family"].m[clientFamily.String]++
			agg["ja4"].m[ja4.String]++
			agg["_total"].m["total"]++
			if sp == 1 {
				agg["_total"].m["spoofed"]++
			}
			if clientName.String == "" {
				agg["_total"].m["unnamed"]++
			}
		}
		rows.Close()
	}

	byHour := make([]map[string]any, 0, 24)
	for t := since; !t.After(time.Now().UTC()); t = t.Add(time.Hour) {
		byHour = append(byHour, map[string]any{"hour": t.Format(time.RFC3339), "count": hourCounts[t.Format(time.RFC3339)]})
	}
	return byHour, agg
}

// tsHourKey maps an RFC3339 UTC timestamp ("2026-11-30T07:12:00Z") to the
// hour bucket key the console charts use ("2026-11-30T07:00:00Z"). It is
// deliberately allocation-light: the prefix is the same string layout every
// row shares.
func tsHourKey(ts string) string {
	if len(ts) >= 19 && ts[10] == 'T' && ts[13] == ':' {
		return ts[:13] + ":00:00Z"
	}
	return ts
}

// metricsGateMiddleware keeps /metrics scrapeable without a credential by
// default while letting an operator close it. The body counts accounts and the
// database size, which on a small instance is a useful reconnaissance signal,
// so deployments that expose the service publicly should set
// metrics_public=false and scrape with a key or token instead.
func metricsGateMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Lite mode has no database, so the body is a bare liveness snapshot
		// with nothing instance-specific; keep it public for probes.
		public := GetConfig("metrics_public") != "false"
		if liteMode || os.Getenv("ECHO_SERVER_LITE") == "1" {
			public = true
		}
		if public || isAuthorized(r) {
			next(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}

// prometheusHandler exposes the same counters in Prometheus text format so
// the service can be scraped without an exporter.
func prometheusHandler(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	// Lite mode has no database: emit the runtime and fast-path counters only.
	if os.Getenv("ECHO_SERVER_LITE") == "1" || liteMode {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, "# HELP echo_uptime_seconds Seconds since the process started\n"+
			"# TYPE echo_uptime_seconds gauge\necho_uptime_seconds %d\n", int64(time.Since(serverStarted).Seconds()))
		fmt.Fprintf(w, "# HELP echo_go_goroutines Active goroutines\n"+
			"# TYPE echo_go_goroutines gauge\necho_go_goroutines %d\n", runtime.NumGoroutine())
		fmt.Fprintf(w, "# HELP echo_memory_alloc_bytes Allocated Go heap bytes\n"+
			"# TYPE echo_memory_alloc_bytes gauge\necho_memory_alloc_bytes %d\n", mem.Alloc)
		fmt.Fprintf(w, "# HELP echo_ip_only_requests_total Fast /ip requests\n"+
			"# TYPE echo_ip_only_requests_total counter\necho_ip_only_requests_total %d\n", ipOnlyRequests.Load())
		return
	}

	initDB()
	s := GetStats()
	var apiKeys, webhooks, unread int
	initExtraDB()
	_ = db.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE enabled = 1`).Scan(&apiKeys)
	_ = db.QueryRow(`SELECT COUNT(*) FROM webhooks WHERE enabled = 1`).Scan(&webhooks)
	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE read = 0`).Scan(&unread)
	dbSize := int64(0)
	if st, err := os.Stat(dbPath); err == nil {
		dbSize = st.Size()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	lines := []struct {
		name, help, typ string
		value           int64
	}{
		{"echo_queries_total", "Total echo requests recorded", "counter", int64(s.QueriesTotal)},
		{"echo_queries_today", "Echo requests recorded today (UTC)", "gauge", int64(s.QueriesToday)},
		{"echo_users_total", "Accounts on this instance", "gauge", int64(s.Users)},
		{"echo_uptime_seconds", "Seconds since the process started", "gauge", int64(time.Since(serverStarted).Seconds())},
		{"echo_go_goroutines", "Active goroutines", "gauge", int64(runtime.NumGoroutine())},
		{"echo_memory_alloc_bytes", "Allocated Go heap bytes", "gauge", int64(mem.Alloc)},
		{"echo_memory_sys_bytes", "Go runtime reserved bytes", "gauge", int64(mem.Sys)},
		{"echo_db_size_bytes", "SQLite database size", "gauge", dbSize},
		{"echo_api_keys_enabled", "Enabled API keys", "gauge", int64(apiKeys)},
		{"echo_webhooks_enabled", "Enabled webhooks", "gauge", int64(webhooks)},
		{"echo_notifications_unread", "Unread console notifications", "gauge", int64(unread)},
		{"echo_ip_only_requests_total", "Requests served by the fast /ip endpoint", "counter", int64(ipOnlyRequests.Load())},
	}
	for _, l := range lines {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", l.name, l.help, l.name, l.typ, l.name, l.value)
	}
}
