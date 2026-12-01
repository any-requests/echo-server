package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// configAsAdmin posts a config body as an admin and returns the status.
func configAsAdmin(t *testing.T, body string) int {
	t.Helper()
	initDB()
	req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	configHandler(rec, req)
	return rec.Code
}

// The signing key is not a console setting. Accepting it let an admin session
// overwrite jwt_secret, so the next restart would validate every session
// against a key the caller chose.
func TestConfigRejectsTheJWTSecret(t *testing.T) {
	if code := configAsAdmin(t, `{"jwt_secret":"attacker-chosen"}`); code != http.StatusBadRequest {
		t.Fatalf("jwt_secret accepted with %d", code)
	}
	var stored string
	_ = db.QueryRow(`SELECT value FROM config WHERE key = 'jwt_secret'`).Scan(&stored)
	if stored == "attacker-chosen" {
		t.Fatal("jwt_secret was overwritten")
	}
}

// Writing arbitrary rows into the config table is not a feature: a typo or a
// crafted body should be refused, and the whole body is refused rather than
// partially applied, so the settings form cannot half-save.
func TestConfigRejectsUnknownKeysAtomically(t *testing.T) {
	if code := configAsAdmin(t, `{"site_name":"ok","totally_unknown":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("a body with an unknown key was accepted with %d", code)
	}
	if got := GetConfig("site_name"); got == "ok" {
		t.Fatal("the valid key in a rejected body was still written")
	}
}

// A body made only of real settings keys still applies. The keys used here do
// not affect another test's expected response (show_ip=false would hide the ip
// field from TestRealTLSHandler), and the original values are restored.
func TestConfigAcceptsTheDocumentedKeys(t *testing.T) {
	prevName, prevGeo := GetConfig("site_name"), GetConfig("default_format")
	t.Cleanup(func() {
		_ = SetConfig("site_name", prevName)
		_ = SetConfig("default_format", prevGeo)
	})
	if code := configAsAdmin(t, `{"site_name":"Fine","default_format":"json"}`); code != http.StatusOK {
		t.Fatalf("a valid settings body was rejected with %d", code)
	}
	if got := GetConfig("site_name"); got != "Fine" {
		t.Fatalf("site_name = %q", got)
	}
}

// Every key the GET side renders must also be writable, or the settings form
// would show a control that cannot save.
func TestConfigGetKeysAreAllWritable(t *testing.T) {
	rec := httptest.NewRecorder()
	configHandler(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	var cfg map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	for k := range cfg {
		if !configWritableKeys[k] {
			t.Errorf("GET exposes %q but POST refuses it", k)
		}
	}
}

// The console masks api_token / ipinfo_token as "***" for non-admins, and the
// settings pages round-trip that value. Posting the mask back must keep the
// stored secret, not overwrite it with the literal three characters. Verified
// live: an admin who saved the IP-intel page (which sent "" for a masked token)
// silently erased a configured ipinfo_token.
func TestConfigPayloadMaskKeepsStoredSecrets(t *testing.T) {
	prevAPI, prevInfo := GetConfig("api_token"), GetConfig("ipinfo_token")
	t.Cleanup(func() {
		_ = SetConfig("api_token", prevAPI)
		_ = SetConfig("ipinfo_token", prevInfo)
	})
	if err := SetConfig("api_token", "real-api-token"); err != nil {
		t.Fatal(err)
	}
	if err := SetConfig("ipinfo_token", "real-ipinfo-token"); err != nil {
		t.Fatal(err)
	}
	// Post the mask for both secrets, plus a real setting that must change.
	if code := configAsAdmin(t, `{"api_token":"***","ipinfo_token":"***","site_name":"Masked"}`); code != http.StatusOK {
		t.Fatalf("mask payload rejected with %d", code)
	}
	if got := GetConfig("api_token"); got != "real-api-token" {
		t.Fatalf("api_token was overwritten by the mask: %q", got)
	}
	if got := GetConfig("ipinfo_token"); got != "real-ipinfo-token" {
		t.Fatalf("ipinfo_token was overwritten by the mask: %q", got)
	}
	if got := GetConfig("site_name"); got != "Masked" {
		t.Fatalf("the real setting alongside the masks did not apply: %q", got)
	}
}

// An explicit empty value still clears a secret: masking is the only no-op,
// so an operator who really means to remove a token can.
func TestConfigEmptyValueClearsSecret(t *testing.T) {
	prevAPI := GetConfig("api_token")
	t.Cleanup(func() { _ = SetConfig("api_token", prevAPI) })
	if err := SetConfig("api_token", "real-api-token"); err != nil {
		t.Fatal(err)
	}
	if code := configAsAdmin(t, `{"api_token":""}`); code != http.StatusOK {
		t.Fatalf("clearing api_token rejected with %d", code)
	}
	if got := GetConfig("api_token"); got != "" {
		t.Fatalf("api_token not cleared: %q", got)
	}
}
