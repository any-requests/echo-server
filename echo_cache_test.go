package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// The echo payload reflects the caller's address, headers, body and TLS/HTTP2
// fingerprint. /ip already refused caching; /echo did not, so a shared cache in
// front of the service could hand one client's request (and address) to the
// next.
func TestEchoResponsesAreNotCacheable(t *testing.T) {
	withOfflineGeo(t)
	for _, path := range []string{"/echo", "/", "/ip"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "127.0.0.1:1"
		switch path {
		case "/ip":
			ipOnlyHandler(rec, req)
		default:
			echoHandler(rec, req)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s Cache-Control = %q, want no-store", path, got)
		}
	}
}

// The header must survive the serializer, not just be set before it runs.
func TestEchoCacheHeaderInRawResponse(t *testing.T) {
	withOfflineGeo(t)
	rec := httptest.NewRecorder()
	echoHandler(rec, httptest.NewRequest("GET", "/echo?format=text", nil))
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("text format lost the cache header: %q", cc)
	}
}
