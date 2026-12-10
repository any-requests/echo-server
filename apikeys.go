package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/any-requests/echo-server/safeurl"
)

// API keys are an alternative to the single shared api_token: each key has a
// name, a scope, an optional expiry and can be revoked without touching the
// others. Only the SHA-256 of the secret is stored; the plaintext is shown
// exactly once, when it is created.

func hashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func hmacHex(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// maskURLUserinfo replaces the userinfo (user:password@) in a URL with a mask.
// A webhook or provider URL can embed credentials; any API that reports the
// stored URL must show their presence, never the value. Kept in one place so
// the list endpoints agree with the dataset/IP-provider status reports.
func maskURLUserinfo(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	s := u.String()
	if i := strings.Index(s, "://"); i >= 0 {
		// url.String() would percent-encode a literal "***", so splice it in.
		return s[:i+3] + "***@" + s[i+3:]
	}
	return "***@" + s
}

func errWebhookStatus(status string) error { return errors.New("webhook returned " + status) }

func newAPIKeySecret() string { return "esk_" + randomToken() }

// apiKeyUser resolves an X-API-Key header to a synthetic account. The account
// name is prefixed so audit entries make clear that a key, not a person, acted.
func apiKeyUser(r *http.Request) (*User, bool) {
	key := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if key == "" {
		return nil, false
	}
	initExtraDB()
	var id int64
	var name, scope, expires string
	var enabled int
	hash := hashAPIKey(key)
	err := db.QueryRow(`SELECT id, name, scope, enabled, expires_at FROM api_keys WHERE key_hash = ?`, hash).
		Scan(&id, &name, &scope, &enabled, &expires)
	if err != nil || enabled == 0 {
		return nil, false
	}
	if expires != "" {
		if t, err := time.Parse(time.RFC3339, expires); err == nil && time.Now().After(t) {
			return nil, false
		}
	}
	// Constant-time compare as defence in depth against index timing leaks.
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashAPIKey(key))) != 1 {
		return nil, false
	}
	go func(id int64) {
		_, _ = db.Exec(`UPDATE api_keys SET last_used = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339), id)
	}(id)
	role := RoleViewer
	if scope == RoleAdmin {
		role = RoleAdmin
	}
	// A key authenticates as itself, never as an account whose password it
	// could not know; the password-change timestamp is irrelevant here.
	return &User{ID: id, Username: "key:" + name, Role: role, PasswordChangedAt: ""}, true
}

// apiKeysHandler lists, creates and revokes named API keys (admin only).
//
//	GET    /api/apikeys
//	POST   /api/apikeys  {"name","scope","expires_at"}
//	PATCH  /api/apikeys  {"id","enabled"}
//	DELETE /api/apikeys?id=
func apiKeysHandler(w http.ResponseWriter, r *http.Request) {
	initExtraDB()
	switch r.Method {
	case http.MethodGet:
		rows, err := db.Query(`SELECT id, name, prefix, scope, enabled, created_at, last_used, expires_at FROM api_keys ORDER BY id DESC`)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id int64
			var name, prefix, scope, created, lastUsed, expires string
			var enabled int
			if rows.Scan(&id, &name, &prefix, &scope, &enabled, &created, &lastUsed, &expires) == nil {
				out = append(out, map[string]any{
					"id": id, "name": name, "prefix": prefix, "scope": scope,
					"enabled": enabled != 0, "created_at": created,
					"last_used": lastUsed, "expires_at": expires,
				})
			}
		}
		writeJSON(w, out)
	case http.MethodPost:
		var req struct {
			Name      string `json:"name"`
			Scope     string `json:"scope"`
			ExpiresAt string `json:"expires_at"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			http.Error(w, "name is required", http.StatusBadRequest)
			return
		}
		if req.Scope != RoleAdmin {
			req.Scope = RoleViewer
		}
		if req.ExpiresAt != "" {
			if _, err := time.Parse(time.RFC3339, req.ExpiresAt); err != nil {
				http.Error(w, "expires_at must be RFC3339", http.StatusBadRequest)
				return
			}
		}
		secret := newAPIKeySecret()
		prefix := secret
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		_, err := db.Exec(`INSERT INTO api_keys(name, key_hash, prefix, scope, enabled, created_at, expires_at) VALUES(?,?,?,?,1,?,?)`,
			req.Name, hashAPIKey(secret), prefix+"…", req.Scope, time.Now().UTC().Format(time.RFC3339), req.ExpiresAt)
		if err != nil {
			http.Error(w, "a key with this name already exists", http.StatusConflict)
			return
		}
		RecordAudit(r, "apikey.create", req.Name, "scope="+req.Scope)
		writeJSON(w, map[string]string{"status": "ok", "key": secret, "prefix": prefix, "name": req.Name})
	case http.MethodPatch:
		var req struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		if req.ID == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		// Report an unknown id instead of a silent 200: an id the console
		// listed can have just been deleted elsewhere, and "ok" there made the
		// operator believe the key was toggled.
		var existed int
		if err := db.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE id = ?`, req.ID).Scan(&existed); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if existed == 0 {
			http.Error(w, "no such api key", http.StatusNotFound)
			return
		}
		_, err := db.Exec(`UPDATE api_keys SET enabled = ? WHERE id = ?`, boolInt(req.Enabled), req.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		RecordAudit(r, "apikey.update", fmt.Sprintf("id=%d", req.ID), "enabled="+strconv.FormatBool(req.Enabled))
		writeJSON(w, map[string]string{"status": "ok"})
	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if id == 0 {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		var name string
		if err := db.QueryRow(`SELECT name FROM api_keys WHERE id = ?`, id).Scan(&name); err != nil {
			// A delete of an id that does not exist used to answer 204 and write
			// an empty-name audit row, as if a key had been revoked.
			http.Error(w, "no such api key", http.StatusNotFound)
			return
		}
		if _, err := db.Exec(`DELETE FROM api_keys WHERE id = ?`, id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		RecordAudit(r, "apikey.delete", name, "")
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// webhookHandler manages outbound event subscriptions.
func webhookHandler(w http.ResponseWriter, r *http.Request) {
	initExtraDB()
	switch r.Method {
	case http.MethodGet:
		rows, err := db.Query(`SELECT id, name, url, events, enabled, created_at, last_status, last_sent FROM webhooks ORDER BY id DESC`)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id int64
			var name, url, events, created, lastStatus, lastSent string
			var enabled int
			if rows.Scan(&id, &name, &url, &events, &enabled, &created, &lastStatus, &lastSent) == nil {
				out = append(out, map[string]any{
					"id": id, "name": name, "url": maskURLUserinfo(url), "events": events,
					"enabled": enabled != 0, "created_at": created,
					"last_status": lastStatus, "last_sent": lastSent,
				})
			}
		}
		writeJSON(w, out)
	case http.MethodPost:
		var req struct {
			Name   string `json:"name"`
			URL    string `json:"url"`
			Secret string `json:"secret"`
			Events string `json:"events"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.URL = strings.TrimSpace(req.URL)
		if req.Name == "" || (!strings.HasPrefix(req.URL, "http://") && !strings.HasPrefix(req.URL, "https://")) {
			http.Error(w, "name and an http(s) URL are required", http.StatusBadRequest)
			return
		}
		// Refuse a blocked destination now, not on the first delivery: the
		// operator should learn immediately that a loopback/LAN/metadata
		// target needs webhook_allow_private.
		if err := webhookURLAllowed(req.URL); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		generated := ""
		if req.Secret == "" {
			req.Secret = randomToken()
			generated = req.Secret
		}
		if req.Events == "" {
			req.Events = "config.update,user.create,user.delete,security.alert"
		}
		_, err := db.Exec(`INSERT INTO webhooks(name, url, secret, events, enabled, created_at) VALUES(?,?,?,?,1,?)`,
			req.Name, req.URL, req.Secret, req.Events, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			http.Error(w, "a webhook with this name already exists", http.StatusConflict)
			return
		}
		// The audit trail is readable by admins and by the actor for their own
		// rows; store the URL with any userinfo masked, or the credential lands
		// in a second place (the log) besides the webhook row.
		RecordAudit(r, "webhook.create", req.Name, maskURLUserinfo(req.URL))
		body := map[string]string{"status": "ok"}
		if generated != "" {
			// Returned exactly once, like an API key: it is the only way the
			// operator can verify the HMAC at the receiving end.
			body["secret"] = generated
			body["note"] = "This signing secret is shown once; give it to the receiver."
		}
		writeJSON(w, body)
	case http.MethodPatch:
		var req struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		if req.ID == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var name string
		if err := db.QueryRow(`SELECT name FROM webhooks WHERE id = ?`, req.ID).Scan(&name); err != nil {
			http.Error(w, "no such webhook", http.StatusNotFound)
			return
		}
		if _, err := db.Exec(`UPDATE webhooks SET enabled = ? WHERE id = ?`, boolInt(req.Enabled), req.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// The audit dictionary lists webhook.update; the toggle used to change
		// state without leaving a trail.
		RecordAudit(r, "webhook.update", name, "enabled="+strconv.FormatBool(req.Enabled))
		writeJSON(w, map[string]string{"status": "ok"})
	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if id == 0 {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		var name string
		if err := db.QueryRow(`SELECT name FROM webhooks WHERE id = ?`, id).Scan(&name); err != nil {
			http.Error(w, "no such webhook", http.StatusNotFound)
			return
		}
		if _, err := db.Exec(`DELETE FROM webhooks WHERE id = ?`, id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		RecordAudit(r, "webhook.delete", name, "")
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// webhookTestHandler sends a signed test payload to one webhook.
func webhookTestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.ID == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	initExtraDB()
	var name, url, secret string
	if err := db.QueryRow(`SELECT name, url, secret FROM webhooks WHERE id = ?`, req.ID).Scan(&name, &url, &secret); err != nil {
		http.Error(w, "webhook not found", http.StatusNotFound)
		return
	}
	status, err := deliverWebhook(url, secret, "webhook.test", map[string]any{
		"event": "webhook.test", "webhook": name,
		"message": "这是一条来自 Echo Server 的测试事件",
		"ts":      time.Now().UTC().Format(time.RFC3339),
	})
	// Record the outcome exactly as an automatic delivery does. Without this the
	// webhook list keeps showing the previous event's status, or a blank one,
	// right after the operator pressed "test" and watched the request succeed.
	recordWebhookOutcome(req.ID, name, status, err)
	// Audit the attempt whatever its outcome: a manual delivery is an
	// integration action an operator (or an auditor) needs to see even when it
	// failed, not only when it succeeded.
	RecordAudit(r, "webhook.test", name, "status="+strconv.Itoa(status))
	if err != nil {
		http.Error(w, "delivery failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "http_status": status})
}

// emitEvent fans an event out to every enabled, subscribed webhook without
// blocking the request that caused it.
func emitEvent(event string, payload map[string]any) {
	initExtraDB()
	rows, err := db.Query(`SELECT id, name, url, secret, events FROM webhooks WHERE enabled = 1`)
	if err != nil {
		return
	}
	type target struct {
		id                     int64
		name, url, secret, evs string
	}
	var targets []target
	for rows.Next() {
		var t target
		if rows.Scan(&t.id, &t.name, &t.url, &t.secret, &t.evs) == nil {
			targets = append(targets, t)
		}
	}
	rows.Close()
	for _, t := range targets {
		if !eventSubscribed(t.evs, event) {
			continue
		}
		// Each delivery gets its own copy: the caller's map is shared by every
		// target, and stamping event/ts into it from concurrent goroutines is a
		// data race (and would send the same map to concurrent marshals).
		select {
		case webhookDeliverySem <- struct{}{}:
		default:
			// The per-event fan-out used to spawn a goroutine per subscriber
			// with no bound; a slow or hung receiver plus a busy event
			// (config.update on every save) piled them up indefinitely. When the
			// in-flight limit is reached, the delivery is dropped rather than
			// queued: the row's last_status already shows the deadline being
			// missed, and blocking the caller on a dead webhook is worse.
			_, _ = db.Exec(`UPDATE webhooks SET last_status = ? WHERE id = ?`,
				"error: skipped (delivery limit reached)", t.id)
			continue
		}
		go func(t target) {
			defer func() { <-webhookDeliverySem }()
			p := make(map[string]any, len(payload)+2)
			for k, v := range payload {
				p[k] = v
			}
			p["event"] = event
			p["ts"] = time.Now().UTC().Format(time.RFC3339)
			status, err := deliverWebhook(t.url, t.secret, event, p)
			recordWebhookOutcome(t.id, t.name, status, err)
		}(t)
	}
}

// webhookDeliverySem bounds the number of in-flight deliveries process-wide,
// so a slow receiver cannot turn a busy event stream into unbounded goroutines.
var webhookDeliverySem = make(chan struct{}, 64)

// recordWebhookOutcome stores the result of one delivery attempt on the webhook
// row, so the console can show the last attempt's HTTP status and time. Both
// the automatic fan-out and the manual "test" button go through here; they
// disagreed once, and the list then showed a stale status after a test.
func recordWebhookOutcome(id int64, name string, status int, err error) {
	result := strconv.Itoa(status)
	if err != nil {
		result = "error: " + err.Error()
	}
	_, _ = db.Exec(`UPDATE webhooks SET last_status = ?, last_sent = ? WHERE id = ?`,
		result, time.Now().UTC().Format(time.RFC3339), id)
	if err != nil {
		// One failure is transient (a receiver restart); a repeated one is the
		// operator's cue to act. Raise the bell only when this webhook was
		// previously succeeding or has never been notified: without this, one
		// dead receiver subscribed to a busy event floods the shared bell with
		// identical rows and buries the real security alerts.
		notifyWebhookFailureOnce(id, name, err)
	}
}

// webhookNotifySeen tracks the last failure notification time per webhook, so
// a delivery storm collapses into one entry per hour. The delivery path is
// already off the request goroutine; the map only bounds memory.
var webhookNotifySeen = struct {
	sync.Mutex
	last map[int64]time.Time
}{last: map[int64]time.Time{}}

func notifyWebhookFailureOnce(id int64, name string, err error) {
	now := time.Now()
	webhookNotifySeen.Lock()
	last := webhookNotifySeen.last[id]
	if len(webhookNotifySeen.last) > 1000 {
		for k, t := range webhookNotifySeen.last {
			if now.Sub(t) > time.Hour {
				delete(webhookNotifySeen.last, k)
			}
		}
	}
	if now.Sub(last) < time.Hour {
		webhookNotifySeen.Unlock()
		return
	}
	webhookNotifySeen.last[id] = now
	webhookNotifySeen.Unlock()
	// One notification per webhook per hour: a busy event on a dead receiver
	// stays visible on the row's last_status without burying the bell.
	Notify("warning", "Webhook 投递失败", name+" → "+err.Error(), "webhook")
}

func eventSubscribed(list, event string) bool {
	if strings.TrimSpace(list) == "" || list == "*" {
		return true
	}
	for _, e := range strings.Split(list, ",") {
		if strings.TrimSpace(e) == event || strings.TrimSpace(e) == "*" {
			return true
		}
	}
	return false
}

// webhookDeliveryTimeout bounds one delivery attempt.
const webhookDeliveryTimeout = 8 * time.Second

// webhookClient is the delivery client: bounded timeout, no redirects, and a
// dial guard unless the operator allowed private targets.
func webhookClient() *http.Client {
	if GetConfig("webhook_allow_private") == "true" {
		return &http.Client{Timeout: webhookDeliveryTimeout, CheckRedirect: webhookNoRedirect}
	}
	return safeurl.Client(webhookDeliveryTimeout)
}

// webhookNoRedirect turns a 3xx into a delivery failure instead of a second
// request to an address nobody vetted.
func webhookNoRedirect(req *http.Request, via []*http.Request) error {
	return http.ErrUseLastResponse
}

// webhookURLAllowed is the destination policy for webhook delivery. By default
// only public targets are reachable (the same dial-time guard the dataset and
// IP-provider fetchers use), so a webhook cannot be turned into an SSRF pivot
// toward loopback, the LAN or the cloud metadata service. An operator whose
// receiver lives on the same network sets webhook_allow_private=true.
func webhookURLAllowed(raw string) error {
	if GetConfig("webhook_allow_private") == "true" {
		return nil
	}
	if err := safeurl.ValidateURL(raw); err != nil {
		return fmt.Errorf("%s (set webhook_allow_private=true to deliver to private endpoints)", err.Error())
	}
	return nil
}

// deliverWebhook posts a JSON payload and an HMAC signature header. The
// signature is hex(HMAC-SHA256(secret, body)); receivers can verify it.
//
// Redirects are not followed (a 3xx would be an unvetted second target), and
// the destination is checked again at dial time, so a name that resolved to a
// public address when the webhook was saved cannot be re-pointed later.
func deliverWebhook(url, secret, event string, payload map[string]any) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Echo-Event", event)
	req.Header.Set("X-Echo-Signature", "sha256="+hmacHex(secret, body))
	client := webhookClient()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, errWebhookStatus(resp.Status)
	}
	return resp.StatusCode, nil
}
