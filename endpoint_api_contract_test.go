package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// registeredAPIPaths mirrors the /api routes main's mux registers, so a route
// added without a catalogue entry fails here instead of drifting silently.
// /api/ is a disabled namespace and / is the echo catch-all, so neither is
// listed as an endpoint.
func registeredAPIPaths() []string {
	return []string{
		"/api/apikeys", "/api/audit", "/api/audit/export.csv", "/api/config",
		"/api/datasets", "/api/datasets/sync", "/api/endpoints", "/api/export/config.json",
		"/api/export/logs.csv", "/api/export/logs.json", "/api/export/users.csv",
		"/api/export/users.json", "/api/github", "/api/public/github", "/api/ip/history", "/api/ip/lookup",
		"/api/ip/lookup/bulk", "/api/ipproviders", "/api/ipproviders/test",
		"/api/ja4/search", "/api/ja4/stats", "/api/ja4providers", "/api/ja4providers/sync",
		"/api/login", "/api/logs", "/api/me", "/api/me/password", "/api/metrics/summary",
		"/api/notifications", "/api/openapi.json", "/api/password/redeem",
		"/api/password/reset", "/api/register", "/api/replay", "/api/setup",
		"/api/setup/status", "/api/stats", "/api/system", "/api/system/backup",
		"/api/system/environment", "/api/system/purge-logs", "/api/system/rotate-jwt",
		"/api/users", "/api/views", "/api/webhooks", "/api/webhooks/test",
	}
}

func TestEndpointCatalogueCoversEveryRoute(t *testing.T) {
	documented := map[string]bool{}
	for _, e := range endpointDocs {
		documented[e.Path] = true
	}
	var missing []string
	for _, p := range registeredAPIPaths() {
		if !documented[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("routes registered in main but missing from endpointDocs: %v", missing)
	}
}

func TestEndpointCatalogueHasNoDuplicateMethodPath(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range endpointDocs {
		key := e.Method + " " + e.Path
		if seen[key] {
			t.Fatalf("duplicate catalogue entry %q", key)
		}
		seen[key] = true
	}
}

func TestOpenAPIEmbedsEveryCatalogueEntry(t *testing.T) {
	rec := httptest.NewRecorder()
	openAPIHandler(rec, httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/openapi.json = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, e := range endpointDocs {
		// Every documented path becomes a key in the paths object.
		if !strings.Contains(body, `"`+e.Path+`"`) {
			t.Errorf("OpenAPI document has no path %q", e.Path)
		}
	}
}

// A body past maxJSONBody must be refused explicitly (413), not partially
// decoded: io.LimitReader used to feed the first 1 MiB to the decoder, so the
// client saw a misleading "unexpected EOF" / "bad request".
func TestOversizedJSONBodyIs413(t *testing.T) {
	var req struct {
		Name string `json:"name"`
	}
	body := bytes.Repeat([]byte("x"), maxJSONBody+1)
	r := httptest.NewRequest(http.MethodPost, "/api/anything", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	err := decodeJSONBody(r, &req)
	if err == nil {
		t.Fatal("expected an error for a body past maxJSONBody")
	}
	rec := httptest.NewRecorder()
	writeDecodeError(rec, err)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body answered %d, want 413", rec.Code)
	}
}

func TestSmallJSONBodyIsAccepted(t *testing.T) {
	var req struct {
		Name string `json:"name"`
	}
	r := httptest.NewRequest(http.MethodPost, "/api/anything", strings.NewReader(`{"name":"ok"}`))
	r.Header.Set("Content-Type", "application/json")
	if err := decodeJSONBody(r, &req); err != nil {
		t.Fatalf("small body rejected: %v", err)
	}
	if req.Name != "ok" {
		t.Fatalf("decoded name %q, want ok", req.Name)
	}
}

// /metrics is public by default (Prometheus scrapes without a credential),
// and metrics_public=false closes it: the body reports account counts and the
// database size, which are reconnaissance signals on a public deployment.
func TestMetricsGateRespectsMetricsPublicConfig(t *testing.T) {
	inner := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	gate := metricsGateMiddleware(inner)

	setConfigForTest(t, "metrics_public", "")
	rec := httptest.NewRecorder()
	gate(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("default /metrics = %d, want 200 (public by default)", rec.Code)
	}

	setConfigForTest(t, "metrics_public", "false")
	rec = httptest.NewRecorder()
	gate(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("closed /metrics answered %d, want 401", rec.Code)
	}

	// The configured API token still gets through while closed.
	setConfigForTest(t, "api_token", "scrape-token")
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("X-API-Token", "scrape-token")
	gate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated /metrics while closed = %d, want 200", rec.Code)
	}
}

func TestWebhookDeliveryRecordsLastStatus(t *testing.T) {
	initExtraDB()
	_, _ = db.Exec(`DELETE FROM webhooks`)
	if _, err := db.Exec(`INSERT INTO webhooks(id, name, url, events, enabled, created_at) VALUES(7,?,?,?,1,?)`,
		"t-records", "http://127.0.0.1/", "test", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	recordWebhookOutcome(7, "t-records", http.StatusAccepted, nil)
	var lastStatus, lastSent string
	if err := db.QueryRow(`SELECT last_status, last_sent FROM webhooks WHERE id = 7`).Scan(&lastStatus, &lastSent); err != nil {
		t.Fatal(err)
	}
	if lastStatus != "202" || lastSent == "" {
		t.Fatalf("last_status=%q last_sent=%q, want 202 and a timestamp", lastStatus, lastSent)
	}
}
