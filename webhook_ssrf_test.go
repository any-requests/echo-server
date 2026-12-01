package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crawler-requests/echo-server/safeurl"
)

// A webhook destination is operator-supplied and fetched by the server, which
// is an SSRF primitive unless the same guard the dataset/IP-provider fetchers
// use is applied. The README promised this behaviour before the code had it,
// so the tests assert the promise.
func TestWebhookRefusesLoopbackTargetsByDefault(t *testing.T) {
	setConfigForTest(t, "webhook_allow_private", "")
	// TestMain relaxes the process-wide safeurl override so httptest servers
	// are reachable; the webhook policy itself must still refuse loopback.
	prev := safeurl.PrivateAllowedForTests()
	safeurl.AllowPrivateForTests(false)
	t.Cleanup(func() { safeurl.AllowPrivateForTests(prev) })

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
	}))
	defer srv.Close()

	if err := webhookURLAllowed(srv.URL); err == nil {
		t.Fatal("a loopback webhook destination was allowed")
	} else if !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("refusal does not name the reason: %v", err)
	}
	_, err := deliverWebhook(srv.URL, "secret", "webhook.test", map[string]any{"x": 1})
	if err == nil {
		t.Fatal("a loopback webhook target was delivered to")
	}
	if hit {
		t.Fatal("the loopback receiver was reached")
	}
}

// webhook_allow_private is the documented opt-out for receivers on the
// operator's own network.
func TestWebhookAllowPrivateDeliversToLoopback(t *testing.T) {
	setConfigForTest(t, "webhook_allow_private", "true")
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	status, err := deliverWebhook(srv.URL, "secret", "webhook.test", map[string]any{"x": 1})
	if err != nil || status != http.StatusOK {
		t.Fatalf("delivery status=%d err=%v", status, err)
	}
	if !strings.Contains(got, `"x":1`) {
		t.Fatalf("payload not delivered: %q", got)
	}
}

// The save path refuses a blocked destination up front, so the operator sees
// why instead of watching every delivery fail later.
func TestWebhookCreateRefusesBlockedDestination(t *testing.T) {
	setConfigForTest(t, "webhook_allow_private", "")
	prev := safeurl.PrivateAllowedForTests()
	safeurl.AllowPrivateForTests(false)
	t.Cleanup(func() { safeurl.AllowPrivateForTests(prev) })
	initExtraDB()
	body := `{"name":"ssrf-probe","url":"http://169.254.169.254/latest/meta-data/"}`
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	webhookHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("metadata-Service target accepted with %d", rec.Code)
	}
}

// A generated signing secret is the receiver's only way to verify the HMAC,
// so it must be returned once on creation. It used to be stored and never
// shown, while the list endpoint did not expose it either.
func TestWebhookCreateReturnsGeneratedSecret(t *testing.T) {
	setConfigForTest(t, "webhook_allow_private", "true")
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM webhooks WHERE name = 'secret-probe'`)
	defer db.Exec(`DELETE FROM webhooks WHERE name = 'secret-probe'`)

	req := httptest.NewRequest(http.MethodPost, "/api/webhooks",
		strings.NewReader(`{"name":"secret-probe","url":"http://127.0.0.1:1/hook"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	webhookHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status = %d (%s)", rec.Code, rec.Body.String())
	}
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["secret"] == "" {
		t.Fatalf("no generated secret returned: %v", out)
	}
	var stored string
	if err := db.QueryRow(`SELECT secret FROM webhooks WHERE name = 'secret-probe'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != out["secret"] {
		t.Fatal("the returned secret is not the one stored for signing")
	}
}

// A webhook URL may embed credentials as userinfo (https://user:token@host).
// The list endpoint must report the URL with the userinfo masked, never
// verbatim; it used to return the token in clear.
func TestWebhookListMasksURLUserinfo(t *testing.T) {
	setConfigForTest(t, "webhook_allow_private", "true")
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM webhooks WHERE name = 'cred-probe'`)
	defer db.Exec(`DELETE FROM webhooks WHERE name = 'cred-probe'`)
	_, err := db.Exec(`INSERT INTO webhooks(name, url, secret, events, enabled, created_at)
		VALUES(?,?,?,?,1,?)`,
		"cred-probe", "https://u:WHSECRET@public.example.com/h", "s", "*", "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	webhookHandler(rec, httptest.NewRequest(http.MethodGet, "/api/webhooks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	var rows []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row["name"] != "cred-probe" {
			continue
		}
		u, _ := row["url"].(string)
		if strings.Contains(u, "WHSECRET") || strings.Contains(u, "u:") {
			t.Fatalf("webhook URL userinfo leaked: %q", u)
		}
		if !strings.Contains(u, "***@") {
			t.Fatalf("webhook URL userinfo not masked: %q", u)
		}
		return
	}
	t.Fatal("cred-probe not listed")
}

// An event fan-out shares one payload map across targets; stamping event/ts
// into it from each goroutine raced (detected by -race). Each delivery must
// see its own copy.
func TestEmitEventDoesNotRaceOnSharedPayload(t *testing.T) {
	setConfigForTest(t, "webhook_allow_private", "true")
	initExtraDB()
	defer func() {
		_, _ = db.Exec(`DELETE FROM webhooks WHERE name LIKE 'race-%'`)
	}()
	for i := 0; i < 3; i++ {
		_, err := db.Exec(`INSERT INTO webhooks(name, url, secret, events, enabled, created_at) VALUES(?,?,?,?,1,?)`,
			"race-"+string(rune('a'+i)), "http://127.0.0.1:1/hook", "s", "race.event", "2026-01-01T00:00:00Z")
		if err != nil {
			t.Fatal(err)
		}
	}
	// The delivery goroutines copy the map; sharing it would be a race the
	// detector reports even though the dials fail.
	for i := 0; i < 20; i++ {
		emitEvent("race.event", map[string]any{"actor": "test"})
	}
}
