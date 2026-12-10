package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The config export is documented as "secrets excluded". Provider lists hide
// their credentials one level down (nested JSON), which the top-level key
// filter used to miss.
func TestConfigExportMasksProviderCredentials(t *testing.T) {
	initDB()
	providers := `[{"name":"cloud","kind":"remote","url":"https://api.example.com/x.csv?apikey=QUERY-SECRET","headers":{"Authorization":"Bearer HEADER-SECRET"}}]`
	if err := SetConfig("dataset_providers:ja4", providers); err != nil {
		t.Fatal(err)
	}
	ipProviders := `[{"name":"ipcloud","kind":"http","url":"https://USER-SECRET@ip.example.com/lookup?ip={ip}","command":"curl -H 'Authorization: Bearer CMD-SECRET' https://x/{ip}"}]`
	if err := SetConfig("ip_lookup_providers", ipProviders); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = SetConfig("dataset_providers:ja4", "")
		_ = SetConfig("ip_lookup_providers", "")
	})

	rec := httptest.NewRecorder()
	configExportHandler(rec, httptest.NewRequest(http.MethodGet, "/api/export/config.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("export = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"HEADER-SECRET", "QUERY-SECRET", "USER-SECRET", "CMD-SECRET"} {
		if strings.Contains(body, secret) {
			t.Fatalf("config export leaked %s: %s", secret, body)
		}
	}
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("export is not a JSON object: %v", err)
	}
	if !strings.Contains(out["dataset_providers:ja4"], "***") {
		t.Fatalf("provider list was not masked: %q", out["dataset_providers:ja4"])
	}
}
