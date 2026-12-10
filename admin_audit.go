package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Console-side operational data lives in the same SQLite file as the echo
// config. All tables are created lazily so upgrades need no migration step.
var extraOnce sync.Once

func initExtraDB() {
	extraOnce.Do(func() {
		initDB()
		stmts := []string{
			`CREATE TABLE IF NOT EXISTS audit_log (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				ts TEXT NOT NULL,
				username TEXT NOT NULL DEFAULT '',
				action TEXT NOT NULL,
				target TEXT NOT NULL DEFAULT '',
				detail TEXT NOT NULL DEFAULT '',
				ip TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)`,
			// The console filters the audit trail by actor and by action
			// prefix; the query log's hottest lookups are by IP and by
			// connection type/country.
			`CREATE INDEX IF NOT EXISTS idx_audit_username ON audit_log(username)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action)`,
			// Single-use, expiring password-recovery tokens. The plaintext is
			// returned once when an admin issues it; only its SHA-256 is stored
			// (same contract as API keys), so a stolen database cannot mint a
			// working reset link.
			`CREATE TABLE IF NOT EXISTS password_resets (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				username TEXT NOT NULL,
				token_hash TEXT NOT NULL UNIQUE,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				used_at TEXT NOT NULL DEFAULT '',
				issued_by TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(username)`,
			`CREATE TABLE IF NOT EXISTS api_keys (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name TEXT NOT NULL UNIQUE,
				key_hash TEXT NOT NULL,
				prefix TEXT NOT NULL,
				scope TEXT NOT NULL DEFAULT 'viewer',
				enabled INTEGER NOT NULL DEFAULT 1,
				created_at TEXT NOT NULL,
				last_used TEXT NOT NULL DEFAULT '',
				expires_at TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE TABLE IF NOT EXISTS webhooks (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name TEXT NOT NULL UNIQUE,
				url TEXT NOT NULL,
				secret TEXT NOT NULL DEFAULT '',
				events TEXT NOT NULL DEFAULT '',
				enabled INTEGER NOT NULL DEFAULT 1,
				created_at TEXT NOT NULL,
				last_status TEXT NOT NULL DEFAULT '',
				last_sent TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE TABLE IF NOT EXISTS notifications (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				ts TEXT NOT NULL,
				level TEXT NOT NULL DEFAULT 'info',
				title TEXT NOT NULL,
				body TEXT NOT NULL DEFAULT '',
				source TEXT NOT NULL DEFAULT 'system',
				read INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE TABLE IF NOT EXISTS saved_views (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name TEXT NOT NULL,
				page TEXT NOT NULL,
				filters TEXT NOT NULL DEFAULT '{}',
				username TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				-- Unique per account: two viewers may each keep "errors" on the same page.
				UNIQUE(page, name, username)
			)`,
			// The console lists notifications by read state and time, saved
			// views by page, and API keys by hash on every key-authenticated
			// request.
			`CREATE INDEX IF NOT EXISTS idx_notifications_read_ts ON notifications(read, ts)`,
			`CREATE INDEX IF NOT EXISTS idx_saved_views_page ON saved_views(page)`,
			// Saved views are listed and deleted per owner.
			`CREATE INDEX IF NOT EXISTS idx_saved_views_owner ON saved_views(username)`,
			`CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)`,
			`CREATE INDEX IF NOT EXISTS idx_webhooks_enabled ON webhooks(enabled)`,
		}
		for _, s := range stmts {
			_, _ = db.Exec(s)
		}
		migrateSavedViewsOwner()
	})
}

// migrateSavedViewsOwner rebuilds saved_views when it still carries the old
// UNIQUE(page, name): that key is global, so a same-name save from one account
// replaced another account's row. It runs only when the old shape is present,
// so a database created with the new key is untouched, and rows are copied.
func migrateSavedViewsOwner() {
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'saved_views'`).Scan(&ddl); err != nil {
		return
	}
	if !strings.Contains(ddl, "UNIQUE(page, name)") || strings.Contains(ddl, "username)") {
		return // already the ownership-aware key, or a shape we do not know
	}
	steps := []string{
		`CREATE TABLE saved_views_owner_migration (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			page TEXT NOT NULL,
			filters TEXT NOT NULL DEFAULT '{}',
			username TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			UNIQUE(page, name, username)
		)`,
		`INSERT OR IGNORE INTO saved_views_owner_migration(id, name, page, filters, username, created_at)
			SELECT id, name, page, filters, username, created_at FROM saved_views`,
		`DROP TABLE IF EXISTS saved_views`,
		`ALTER TABLE saved_views_owner_migration RENAME TO saved_views`,
		`CREATE INDEX IF NOT EXISTS idx_saved_views_page ON saved_views(page)`,
		`CREATE INDEX IF NOT EXISTS idx_saved_views_owner ON saved_views(username)`,
	}
	for _, step := range steps {
		if _, err := db.Exec(step); err != nil {
			// Leave the old table in place rather than lose the rows.
			if strings.HasPrefix(step, "DROP TABLE") {
				_, _ = db.Exec(`DROP TABLE IF EXISTS saved_views_owner_migration`)
			}
			return
		}
	}
}

// AuditEntry is one recorded write operation.
type AuditEntry struct {
	ID       int64  `json:"id"`
	TS       string `json:"ts"`
	Username string `json:"username"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
	IP       string `json:"ip"`
}

// Notify inserts a console notification.
func Notify(level, title, body, source string) {
	initExtraDB()
	if len(body) > 4000 {
		// Truncate on a rune boundary, not a byte offset: a byte slice at 4000
		// chops a multi-byte character in half, and the invalid UTF-8 then
		// reaches the notifications list as a broken glyph (and is rejected by
		// strict JSON clients). Non-ASCII text is what this product is written
		// in, so the cut has to respect character boundaries.
		body = truncateUTF8(body, 4000)
	}
	_, _ = db.Exec(`INSERT INTO notifications(ts, level, title, body, source) VALUES(?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), level, title, body, source)
}

// truncateUTF8 cuts s so its byte length is at most max, backing off to the
// last valid rune boundary instead of splitting a character.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	// Walk back from max until the cut point is a rune start (not a 10xxxxxx
	// continuation byte).
	cut := max
	for cut > 0 && s[cut]&0xc0 == 0x80 {
		cut--
	}
	return s[:cut]
}

// RecordAudit stores one audit entry and optionally raises a notification.
func RecordAudit(r *http.Request, action, target, detail string) {
	initExtraDB()
	user := "-"
	ip := "-"
	if r != nil {
		if u := currentUser(r); u != nil {
			user = u.Username
		}
		ip = extractClientIP(r)
	}
	_, _ = db.Exec(`INSERT INTO audit_log(ts, username, action, target, detail, ip) VALUES(?,?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), user, action, target, detail, ip)
	if strings.HasPrefix(action, "user.") || strings.HasPrefix(action, "security.") ||
		strings.HasPrefix(action, "config.") || strings.HasPrefix(action, "system.") {
		level := "info"
		if strings.Contains(action, "delete") || strings.Contains(action, "rotate") || strings.Contains(action, "purge") {
			level = "warning"
		}
		Notify(level, auditTitle(action), target+" "+detail, "audit")
	}
}

func auditTitle(action string) string {
	switch action {
	case "config.update":
		return "配置已更新"
	case "user.create":
		return "新账号已创建"
	case "user.update":
		return "账号已修改"
	case "user.delete":
		return "账号已删除"
	case "security.rotate_jwt":
		return "已轮换会话签名密钥"
	case "system.purge_logs":
		return "查询日志已清理"
	case "system.backup":
		return "数据库备份已导出"
	case "apikey.create":
		return "API Key 已创建"
	case "apikey.delete":
		return "API Key 已删除"
	case "webhook.test":
		return "Webhook 测试已发送"
	}
	return "系统事件：" + action
}

func auditCSV(w http.ResponseWriter, rows []AuditEntry) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-log.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "ts", "username", "action", "target", "detail", "ip"})
	for _, e := range rows {
		_ = cw.Write(csvSafeRow([]string{strconv.FormatInt(e.ID, 10), e.TS, e.Username, e.Action, e.Target, e.Detail, e.IP}))
	}
	cw.Flush()
}

// auditHandler serves the audit trail: JSON by default, CSV with ?format=csv.
func auditHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	initExtraDB()
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
			if limit > 2000 {
				limit = 2000
			}
		}
	}
	q := `SELECT id, ts, username, action, target, detail, ip FROM audit_log`
	var args []any
	var where []string
	// The trail records who did what, from which address. A viewer may read
	// their own entries but not everyone else's activity (operators, IPs,
	// targets), and cannot widen the query with a username filter: the account
	// they may see is always their own. Admins keep the full view and filters.
	viewer := ""
	if u := currentUser(r); u == nil || u.Role != RoleAdmin {
		if u == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		viewer = strings.ToLower(u.Username)
		where = append(where, "username = ?")
		args = append(args, viewer)
	} else {
		if v := strings.TrimSpace(r.URL.Query().Get("action")); v != "" {
			where = append(where, "action LIKE ?")
			args = append(args, v+"%")
		}
		if v := strings.TrimSpace(r.URL.Query().Get("username")); v != "" {
			where = append(where, "username = ?")
			args = append(args, strings.ToLower(v))
		}
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := db.Query(q, args...)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Username, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out = append(out, e)
	}
	if r.URL.Query().Get("format") == "csv" || strings.HasSuffix(r.URL.Path, ".csv") {
		auditCSV(w, out)
		return
	}
	writeJSON(w, out)
}

// notificationHandler manages the bell list.
//
//	GET    /api/notifications?limit=&unread=1
//	POST   /api/notifications   {id} / {all:true}
//	DELETE /api/notifications   clears read entries (or all with ?all=1)
func notificationHandler(w http.ResponseWriter, r *http.Request) {
	initExtraDB()
	switch r.Method {
	case http.MethodGet:
		limit := 50
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				limit = min(n, 500)
			}
		}
		q := `SELECT id, ts, level, title, body, source, read FROM notifications`
		if r.URL.Query().Get("unread") == "1" {
			q += ` WHERE read = 0`
		}
		q += ` ORDER BY id DESC LIMIT ?`
		rows, err := db.Query(q, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id int64
			var ts, level, title, body, source string
			var read int
			if err := rows.Scan(&id, &ts, &level, &title, &body, &source, &read); err != nil {
				continue
			}
			out = append(out, map[string]any{
				"id": id, "ts": ts, "level": level, "title": title,
				"body": body, "source": source, "read": read != 0,
			})
		}
		var unread int
		_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE read = 0`).Scan(&unread)
		writeJSON(w, map[string]any{"items": out, "unread": unread})
	case http.MethodPost, http.MethodDelete:
		// Notifications are a shared operator queue: a viewer may read them
		// (GET) but marking them read or clearing them is an operational
		// action that hides events from the admin who acts on them.
		if u := currentUser(r); u == nil || u.Role != RoleAdmin {
			http.Error(w, "notifications are managed by an admin", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodDelete {
			if r.URL.Query().Get("all") == "1" {
				_, _ = db.Exec(`DELETE FROM notifications`)
			} else {
				_, _ = db.Exec(`DELETE FROM notifications WHERE read = 1`)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID  int64 `json:"id"`
			All bool  `json:"all"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			// Answering 200 for a body that never parsed told the console a
			// mark-as-read had happened when nothing was updated.
			writeDecodeError(w, err)
			return
		}
		if !req.All && req.ID == 0 {
			http.Error(w, "id or all is required", http.StatusBadRequest)
			return
		}
		if req.All {
			_, _ = db.Exec(`UPDATE notifications SET read = 1 WHERE read = 0`)
		} else if req.ID > 0 {
			res, err := db.Exec(`UPDATE notifications SET read = 1 WHERE id = ?`, req.ID)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			// A non-existent id used to answer "ok" while nothing changed; the
			// console then told the operator a notification was read. Report
			// the miss instead, matching the delete routes' 404 contract.
			if n, _ := res.RowsAffected(); n == 0 {
				http.Error(w, "no such notification", http.StatusNotFound)
				return
			}
		}
		writeJSON(w, map[string]string{"status": "ok"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// Saved-view bounds: one page per account is a small list, and a filter
// preset is a short query string, not a document.
const (
	maxSavedViewsReturned = 200
	maxSavedViewsPerPage  = 50
	maxSavedViewFilters   = 4 << 10
)

// savedViewHandler stores named filter presets for the console pages.
func savedViewHandler(w http.ResponseWriter, r *http.Request) {
	initExtraDB()
	switch r.Method {
	case http.MethodGet:
		page := r.URL.Query().Get("page")
		q := `SELECT id, name, page, filters, username, created_at FROM saved_views`
		var args []any
		var where []string
		// A saved view belongs to the account that saved it. Listing every
		// account's views showed one viewer's private filters to another.
		var owner string
		if u := currentUser(r); u == nil || u.Role != RoleAdmin {
			if u == nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			owner = u.Username
			where = append(where, "username = ?")
			args = append(args, owner)
		}
		if page != "" {
			where = append(where, "page = ?")
			args = append(args, page)
		}
		if len(where) > 0 {
			q += ` WHERE ` + strings.Join(where, " AND ")
		}
		// A saved view is a few hundred bytes; there is no reason to return
		// an unbounded list, and a viewer could otherwise fill the table and
		// make every page load stream it into memory.
		q += ` ORDER BY id DESC LIMIT ?`
		args = append(args, maxSavedViewsReturned)
		rows, err := db.Query(q, args...)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id int64
			var name, pg, filters, user, created string
			if rows.Scan(&id, &name, &pg, &filters, &user, &created) == nil {
				out = append(out, map[string]any{"id": id, "name": name, "page": pg, "filters": filters, "username": user, "created_at": created})
			}
		}
		writeJSON(w, out)
	case http.MethodPost:
		var req struct {
			Name    string `json:"name"`
			Page    string `json:"page"`
			Filters string `json:"filters"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		if strings.TrimSpace(req.Name) == "" || req.Page == "" {
			http.Error(w, "name and page are required", http.StatusBadRequest)
			return
		}
		if req.Filters == "" {
			req.Filters = "{}"
		}
		// A saved view is a filter preset, not a data store: refuse an
		// oversized blob and one that is not JSON at all, instead of storing
		// megabytes a later page load has to carry.
		if len(req.Filters) > maxSavedViewFilters {
			http.Error(w, "filters is too large", http.StatusBadRequest)
			return
		}
		var probe map[string]any
		if err := json.Unmarshal([]byte(req.Filters), &probe); err != nil {
			http.Error(w, "filters must be a JSON object", http.StatusBadRequest)
			return
		}
		user := ""
		if u := currentUser(r); u != nil {
			user = u.Username
		}
		// Cap what one account may keep on a page, so a viewer cannot grow the
		// table without bound. Overwriting an existing view of the same name
		// does not grow the table, so a view of that name may always be
		// replaced (the insert below deletes the caller's same-name row first).
		var owned, sameName int
		if err := db.QueryRow(`SELECT COUNT(*) FROM saved_views WHERE username = ? AND page = ?`,
			user, req.Page).Scan(&owned); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = db.QueryRow(`SELECT COUNT(*) FROM saved_views WHERE username = ? AND page = ? AND name = ?`,
			user, req.Page, req.Name).Scan(&sameName)
		if owned >= maxSavedViewsPerPage && sameName == 0 {
			http.Error(w, "too many saved views for this page; delete one first", http.StatusConflict)
			return
		}
		// UNIQUE(page, name) does not include the account, so INSERT OR REPLACE
		// would overwrite another account's view of the same name. Replace only
		// the caller's own row with that name, then insert.
		if _, err := db.Exec(`DELETE FROM saved_views WHERE username = ? AND page = ? AND name = ?`,
			user, req.Page, req.Name); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, err := db.Exec(`INSERT INTO saved_views(name, page, filters, username, created_at) VALUES(?,?,?,?,?)`,
			req.Name, req.Page, req.Filters, user, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})
	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		// Scope the delete to the caller unless they are an admin: an id is
		// guessable, and a viewer deleted another account's saved view with
		// nothing but the id.
		if u := currentUser(r); u == nil || u.Role != RoleAdmin {
			if u == nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			res, err := db.Exec(`DELETE FROM saved_views WHERE id = ? AND username = ?`, id, u.Username)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if n, _ := res.RowsAffected(); n == 0 {
				// Same answer whether the row is absent or belongs to someone
				// else, so the response does not confirm another account's id.
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		res, err := db.Exec(`DELETE FROM saved_views WHERE id = ?`, id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Report an unknown id rather than a silent 204: the same contract the
		// API-key and webhook deletes use, so "deleted" always means a row was
		// actually removed.
		if n, _ := res.RowsAffected(); n == 0 {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

var errNoRows = errors.New("no rows")

// RecordAuditDirect writes an audit row for an action that happened outside an
// HTTP request (the offline password reset). It takes the actor from the
// environment rather than a request context.
func RecordAuditDirect(action, target, detail string) {
	initExtraDB()
	_, _ = db.Exec(`INSERT INTO audit_log(ts, username, action, target, detail, ip) VALUES(?,?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), "offline:"+currentOSUser(), action, target, detail, "local")
}
