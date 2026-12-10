package main

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type logFilter struct {
	Limit     int
	Method    string
	Country   string
	ConnType  string
	IP        string
	Query     string
	SinceDays int
	// Client-identification filters (see the query_log client_* columns).
	Client      string
	Family      string
	Fingerprint string
	Spoofed     *bool
}

func parseLogFilter(r *http.Request) logFilter {
	f := logFilter{Limit: 200}
	q := r.URL.Query()
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		f.Limit = n
		if f.Limit > 10000 {
			f.Limit = 10000
		}
	}
	f.Method = strings.ToUpper(strings.TrimSpace(q.Get("method")))
	f.Country = strings.TrimSpace(q.Get("country"))
	f.ConnType = strings.TrimSpace(q.Get("type"))
	f.IP = strings.TrimSpace(q.Get("ip"))
	f.Query = strings.TrimSpace(q.Get("q"))
	if n, err := strconv.Atoi(q.Get("days")); err == nil && n > 0 {
		f.SinceDays = n
	}
	f.Client = strings.TrimSpace(q.Get("client"))
	f.Family = strings.TrimSpace(q.Get("family"))
	f.Fingerprint = strings.TrimSpace(q.Get("fp"))
	if v := strings.TrimSpace(q.Get("spoofed")); v != "" {
		b := v == "1" || strings.EqualFold(v, "true")
		f.Spoofed = &b
	}
	return f
}

// csvSafe neutralises spreadsheet formula injection. Log paths, User-Agents,
// usernames and audit details are attacker-influenced or operator-influenced
// text, and a cell starting with = + - @ (or a tab/CR) is interpreted as a formula
// by Excel, LibreOffice and Google Sheets on open: a logged path of
// /=cmd|'/C calc'!A0 runs a command when the operator opens the export. Prefixing
// a single quote makes the cell text. Values that already start with the quote
// are left alone so a round-trip is stable.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// csvSafeRow applies csvSafe to every field of a row.
func csvSafeRow(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = csvSafe(v)
	}
	return out
}

// fetchLogs applies the shared filters used by the log page and exports.
// The client-identification columns are included so the console can show and
// filter by them; older rows simply have empty values.
func fetchLogs(f logFilter) []map[string]string {
	initDB()
	query := `SELECT ts, method, path, ip, connection_type, country,
		client_name, client_family, client_source, ja4, ja3, user_agent, spoofed
		FROM query_log`
	var where []string
	var args []any
	if f.Method != "" {
		where = append(where, "UPPER(method) = ?")
		args = append(args, f.Method)
	}
	if f.Country != "" {
		where = append(where, "country = ?")
		args = append(args, f.Country)
	}
	if f.ConnType != "" {
		where = append(where, "connection_type = ?")
		args = append(args, f.ConnType)
	}
	if f.IP != "" {
		where = append(where, "ip = ?")
		args = append(args, f.IP)
	}
	if f.Client != "" {
		where = append(where, "client_name = ?")
		args = append(args, f.Client)
	}
	if f.Family != "" {
		where = append(where, "client_family = ?")
		args = append(args, f.Family)
	}
	if f.Fingerprint != "" {
		where = append(where, "(ja4 = ? OR ja3 = ?)")
		args = append(args, f.Fingerprint, f.Fingerprint)
	}
	if f.Spoofed != nil {
		if *f.Spoofed {
			where = append(where, "spoofed = 1")
		} else {
			where = append(where, "spoofed = 0")
		}
	}
	if f.Query != "" {
		where = append(where, "(path LIKE ? OR ip LIKE ? OR country LIKE ? OR client_name LIKE ? OR user_agent LIKE ?)")
		like := "%" + f.Query + "%"
		args = append(args, like, like, like, like, like)
	}
	if f.SinceDays > 0 {
		// AddDate overflows for a huge day count (a URL carrying days=2^63-1
		// produced a year -5877584 cutoff, which matches every row). Only a
		// representable window adds a condition; the endpoint caps days much
		// lower anyway, this is the last-line guard.
		if cutoff, ok := retentionCutoff(f.SinceDays); ok {
			where = append(where, "ts >= ?")
			args = append(args, cutoff)
		}
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		// connection_type and country have no NOT NULL constraint, and a
		// hand-edited or half-migrated database can contain NULL there. Scanning
		// into a plain string makes Scan fail, and the old code skipped the
		// whole row, so those requests silently vanished from the log page and
		// from every export. Read them as nullable and normalise to "".
		var ts, m, p, ip, cn, cf, cs, ja4, ja3, ua string
		var ct, c sql.NullString
		var spoofed int
		if err := rows.Scan(&ts, &m, &p, &ip, &ct, &c, &cn, &cf, &cs, &ja4, &ja3, &ua, &spoofed); err != nil {
			continue
		}
		out = append(out, map[string]string{
			"ts": ts, "method": m, "path": p, "ip": ip,
			"connection_type": ct.String, "country": c.String,
			"client_name": cn, "client_family": cf, "client_source": cs,
			"ja4": ja4, "ja3": ja3, "user_agent": ua,
			"spoofed": strconv.FormatBool(spoofed == 1),
		})
	}
	return out
}

// logsCSVHandler exports the (filtered) query log as CSV or JSON.
func logsExportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rows := fetchLogs(parseLogFilter(r))
	if strings.HasSuffix(r.URL.Path, ".json") {
		w.Header().Set("Content-Disposition", `attachment; filename="query-logs.json"`)
		writeJSON(w, rows)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="query-logs.csv"`)
	cw := csv.NewWriter(w)
	// The CSV columns match the JSON export's fields. The log page calls this
	// the "fixed fields" format for spreadsheet analysis, and it used to drop
	// every client-identification column (name/family/source, JA3/JA4, the
	// spoofed flag and the UA) that the JSON export carried — so a CSV of the
	// same rows could not answer the questions the console exists for.
	_ = cw.Write([]string{
		"ts", "method", "path", "ip", "connection_type", "country",
		"client_name", "client_family", "client_source", "ja4", "ja3", "spoofed", "user_agent",
	})
	for _, row := range rows {
		_ = cw.Write(csvSafeRow([]string{
			row["ts"], row["method"], row["path"], row["ip"], row["connection_type"], row["country"],
			row["client_name"], row["client_family"], row["client_source"],
			row["ja4"], row["ja3"], row["spoofed"], row["user_agent"],
		}))
	}
	cw.Flush()
}

// usersExportHandler dumps accounts (without password hashes).
func usersExportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	users, err := ListUsers()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.HasSuffix(r.URL.Path, ".json") {
		w.Header().Set("Content-Disposition", `attachment; filename="users.json"`)
		writeJSON(w, users)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="users.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "username", "role", "disabled", "created_at", "last_login"})
	for _, u := range users {
		_ = cw.Write(csvSafeRow([]string{
			strconv.FormatInt(u.ID, 10), u.Username, u.Role, strconv.FormatBool(u.Disabled), u.CreatedAt, u.LastLogin,
		}))
	}
	cw.Flush()
}

// configExportHandler downloads every config key that is safe to move between
// instances. Secrets (JWT signing key, tokens) are deliberately omitted.
func configExportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	initDB()
	rows, err := db.Query(`SELECT key, value FROM config ORDER BY key`)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	out := map[string]string{}
	skip := map[string]bool{"jwt_secret": true, "ipinfo_token": true, "api_token": true}
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) != nil || skip[k] {
			continue
		}
		// Provider lists are nested JSON: their headers and URLs carry upstream
		// API credentials, which the top-level key filter cannot see. Export is
		// documented as "secrets excluded", so those values are masked too.
		if strings.HasPrefix(k, "dataset_providers:") || k == "ja4_providers" ||
			k == "ip_lookup_providers" {
			out[k] = maskProviderListJSON(v)
			continue
		}
		out[k] = v
	}
	w.Header().Set("Content-Disposition", `attachment; filename="echo-config.json"`)
	writeJSON(w, out)
}

// replayHandler runs a synthetic request through echoHandler and returns the
// exact payload the endpoint would have produced. It is a debugging aid, so
// it is admin-only and capped at 256 KiB of request body.
func replayHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.Path == "" || !strings.HasPrefix(req.Path, "/") {
		http.Error(w, "path must start with /", http.StatusBadRequest)
		return
	}
	result := replayEcho(req.Method, req.Path, req.Headers, req.Body)
	writeJSON(w, result)
}

// maskProviderListJSON re-serialises a provider list with every header value,
// URL userinfo, command and credential-named query value masked. The stored
// form keeps real values (the instance needs them); the export is a document
// that operators move around, so it must not carry a third-party token.
func maskProviderListJSON(raw string) string {
	var providers []map[string]any
	if err := json.Unmarshal([]byte(raw), &providers); err != nil {
		// A shape this code does not understand is not exported raw: better an
		// empty value than an unknown credential in a downloadable file.
		return "[]"
	}
	for _, p := range providers {
		if h, ok := p["headers"].(map[string]any); ok {
			masked := make(map[string]any, len(h))
			for k := range h {
				masked[k] = "***"
			}
			p["headers"] = masked
		}
		if rawURL, ok := p["url"].(string); ok && rawURL != "" {
			p["url"] = maskURLForExport(rawURL)
		}
		if cmd, ok := p["command"].(string); ok && strings.TrimSpace(cmd) != "" {
			p["command"] = "***"
		}
	}
	b, err := json.Marshal(providers)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// maskURLForExport masks URL userinfo and credential-named query values.
func maskURLForExport(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	hadUser := u.User != nil
	u.User = nil
	q := u.Query()
	for k := range q {
		switch strings.ToLower(k) {
		case "token", "access_token", "apikey", "api_key", "key", "secret",
			"auth", "password", "sig", "signature", "subscription-key", "x-api-key":
			q.Set(k, "***")
		}
	}
	u.RawQuery = strings.ReplaceAll(q.Encode(), "%2A%2A%2A", "***")
	s := u.String()
	s = strings.ReplaceAll(s, "%7Bip%7D", "{ip}")
	s = strings.ReplaceAll(s, "%7Bip_raw%7D", "{ip_raw}")
	if hadUser {
		if i := strings.Index(s, "://"); i >= 0 {
			s = s[:i+3] + "***@" + s[i+3:]
		}
	}
	return s
}
