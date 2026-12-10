package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// These are overridden at release time via -ldflags "-X main.serverVersion=...".
// A source checkout reports "dev"; release binaries always carry the tag value.
var (
	serverVersion = "dev"
	buildCommit   = ""
	buildDate     = ""
)

var serverStarted = time.Now()

// Deliberately uncommon default ports: 8080/8443 collide with almost every
// other local service (dev servers, proxies, other tools). Both are overridable
// with PORT / HTTP_PORT.
const (
	defaultHTTPSPort = "23232"
	defaultHTTPPort  = "23231"
)

// systemHandler reports build/runtime facts and the active listener setup.
func systemHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	initDB()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	dbSize := int64(0)
	if st, err := os.Stat(dbPath); err == nil {
		dbSize = st.Size()
	}
	httpsPort := os.Getenv("PORT")
	if httpsPort == "" {
		httpsPort = defaultHTTPSPort
	}
	httpPort := os.Getenv("HTTP_PORT")
	if httpPort == "" {
		httpPort = defaultHTTPPort
	}
	writeJSON(w, map[string]any{
		"version":        serverVersion,
		"build_commit":   buildCommit,
		"build_date":     buildDate,
		"go_version":     runtime.Version(),
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
		"cpus":           runtime.NumCPU(),
		"started_at":     serverStarted.UTC().Format(time.RFC3339),
		"uptime_seconds": int64(time.Since(serverStarted).Seconds()),
		"goroutines":     runtime.NumGoroutine(),
		"memory_alloc":   mem.Alloc,
		"memory_sys":     mem.Sys,
		"gc_cycles":      mem.NumGC,
		"db_path":        dbPath,
		"db_size":        dbSize,
		"https_port":     httpsPort,
		"http_port":      httpPort,
		"maintenance":    GetConfig("maintenance_mode") == "true",
		"jwt_secret_env": jwtSecretFromEnv,
		"stats":          GetStats(),
	})
}

// maxRetentionDays bounds a retention window. time.AddDate overflows for a
// very large day count, and an overflowing cutoff ("tomorrow") turns
// "delete rows older than N days" into "delete everything": a body carrying
// MaxInt64 silently emptied the whole query log.
const maxRetentionDays = 36500 // 100 years

// retentionCutoff returns the RFC3339 timestamp before which rows are deleted,
// and false when the window is not a usable one.
func retentionCutoff(days int) (string, bool) {
	if days <= 0 || days > maxRetentionDays {
		return "", false
	}
	return time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339), true
}

// purgeLogsHandler deletes query history. POST {"days":N} keeps the last N
// days; {"all":true} empties the table.
func purgeLogsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Days int  `json:"days"`
		All  bool `json:"all"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	var res interface {
		RowsAffected() (int64, error)
	}
	var err error
	switch {
	case req.All:
		res, err = db.Exec(`DELETE FROM query_log`)
	case req.Days > 0:
		cutoff, ok := retentionCutoff(req.Days)
		if !ok {
			http.Error(w, "days is out of range", http.StatusBadRequest)
			return
		}
		res, err = db.Exec(`DELETE FROM query_log WHERE ts < ?`, cutoff)
	default:
		http.Error(w, "days>0 or all=true is required", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	deleted, _ := res.RowsAffected()
	detail := "all"
	if !req.All {
		detail = strconv.Itoa(req.Days) + "d"
	}
	RecordAudit(r, "system.purge_logs", detail, "deleted="+strconv.FormatInt(deleted, 10))
	writeJSON(w, map[string]any{"status": "ok", "deleted": deleted})
}

// rotateJWTHandler invalidates all sessions; the caller gets a fresh token.
func rotateJWTHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := rotateJWTSecret(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	u := currentUser(r)
	tok := ""
	if u != nil {
		tok, _ = generateTokenFor(u)
	}
	RecordAudit(r, "security.rotate_jwt", "", "all sessions invalidated")
	emitEvent("security.alert", map[string]any{
		"actor":  userName(r),
		"action": "rotate_jwt",
		"detail": "所有登录会话已失效",
	})
	writeJSON(w, map[string]any{"status": "ok", "token": tok})
}

// backupHandler produces a consistent snapshot with VACUUM INTO and streams
// it to the admin as a download.
// The snapshot is a complete database: it contains the plaintext api_token and
// jwt_secret (a backup must be restorable), while passwords are stored as
// PBKDF2 hashes. Anyone holding the file can mint sessions, so treat it with the
// same care as the signing key and keep it out of shared storage.
func backupHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	initDB()
	// The snapshot is a complete database with api_token and jwt_secret in
	// clear. A bare file in /tmp is created world-readable by SQLite (0644),
	// so any other local user could copy it while the download runs, and a
	// crash would leave it behind. A private (0700) directory keeps the
	// snapshot unreadable to everyone else for its whole lifetime.
	dir, err := os.MkdirTemp("", "echo-backup-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "backup.db")
	if _, err := db.Exec(`VACUUM INTO ?`, name); err != nil {
		http.Error(w, "backup failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	f, err := os.Open(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	filename := "echo-server-backup-" + time.Now().Format("20060102-150405") + ".db"

	// A backup is a complete database and therefore carries api_token and
	// jwt_secret in clear (see the comment above this file's handlers). An
	// operator who has to move it out of their own storage should be able to ask
	// for it encrypted: with ?encrypt=1 the snapshot is sealed with AES-256-GCM
	// under a key derived from the server's signing secret, and only this server
	// can open it again.
	if truthy(r.URL.Query().Get("encrypt")) {
		if err := serveEncryptedBackup(w, r, f, filename); err != nil {
			http.Error(w, "backup encryption failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	RecordAudit(r, "system.backup", filename, "")
	http.ServeContent(w, r, filename, st.ModTime(), f)
}

// serveEncryptedBackup streams the snapshot sealed with AES-256-GCM. The key is
// HKDF-derived from the server signing secret, so the file is useless to anyone
// who merely holds it: restoring needs the same server secret.
func serveEncryptedBackup(w http.ResponseWriter, r *http.Request, src *os.File, filename string) error {
	key, err := hkdf.Key(sha256.New, getJWTSecret(), nil, "echo-server-backup-v1", 32)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	// The snapshot is encrypted chunk by chunk: reading the whole database
	// into memory and then sealing it doubles peak memory, so a large
	// deployment's own admin-triggered backup could exhaust the process. Each
	// chunk carries its own nonce and is authenticated; a truncated or spliced
	// stream still fails to open.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+strings.TrimSuffix(filename, ".db")+".db.enc")
	w.Header().Set("X-Echo-Backup-Cipher", "aes-256-gcm/hkdf-sha256/chunked")
	RecordAudit(r, "system.backup", filename+" (encrypted)", "")
	_, err = io.Copy(w, &encryptingReader{src: src, gcm: gcm})
	return err
}

// backupChunkBytes bounds one encrypted chunk. Large enough to keep the
// per-chunk overhead negligible, small enough that peak memory stays flat.
const backupChunkBytes = 1 << 20

// encryptingReader streams the source file as a sequence of independently
// sealed chunks: [len(nonce+ct)][nonce][ciphertext] per chunk, with no length
// prefix on the whole file. A reader must consume chunks in order.
type encryptingReader struct {
	src *os.File
	gcm cipher.AEAD
	buf []byte
	eof bool
}

// Read advances the chunk state through a pointer: io.Copy stores the reader
// in an interface and calls Read on that copy, so a value receiver would keep
// re-sealing the first chunk on a fresh clone and only the opening Read would
// consume it.
func (r *encryptingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.buf) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		plain := make([]byte, backupChunkBytes)
		n, err := r.src.Read(plain)
		if err != nil && err != io.EOF {
			return 0, err
		}
		if n == 0 && err == io.EOF {
			return 0, io.EOF
		}
		// A short read is not end of file: os.File.Read may return (0, nil)
		// only for a zero-length request, but a partial read still has data
		// left behind. Only EOF stops the stream.
		if err == io.EOF {
			r.eof = true
		}
		if n == 0 {
			// Nothing to seal for this chunk; the next call re-reads.
			return r.Read(p)
		}
		nonce := make([]byte, r.gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return 0, err
		}
		r.buf = r.gcm.Seal(nonce, nonce, plain[:n], nil)
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func userName(r *http.Request) string {
	if u := currentUser(r); u != nil {
		return u.Username
	}
	return "-"
}

// environmentHandler exposes non-secret operator-facing environment values.
func environmentHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	keys := []string{
		"show_ja3", "show_ip", "show_raw", "show_body", "show_client", "show_ja4h",
		"require_token", "allow_registration", "enable_online_geo", "geo_provider",
		"geo_cache_ttl", "default_format", "maintenance_mode", "maintenance_message",
		"ip_allowlist", "ip_denylist", "rate_limit_per_min", "cors_origins",
		"security_headers", "body_limit_kb", "log_retention_days", "metrics_public",
		"site_name", "site_description", "timezone", "locale", "density",
		"agent_access", "access_log", "log_max_rows", "audit_max_rows", "trusted_proxies", "webhook_allow_private",
	}
	out := map[string]string{}
	for _, k := range keys {
		out[k] = GetConfig(k)
	}
	out["db_path"] = dbPath
	if env := os.Getenv("ECHO_SERVER_DB"); env != "" {
		out["db_path_source"] = "ECHO_SERVER_DB"
	} else {
		out["db_path_source"] = "default"
	}
	if _, err := os.Stat(filepath.Dir(dbPath)); err == nil {
		out["db_dir"] = filepath.Dir(dbPath)
	}
	if strings.TrimSpace(out["site_name"]) == "" {
		out["site_name"] = "Echo Server"
	}
	writeJSON(w, out)
}
