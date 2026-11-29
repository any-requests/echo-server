package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// Hot-path benchmarks. The /echo handler is the product: every request that a
// crawler sends to this service runs through it, so its fixed overhead matters
// more than the console APIs. Run with `go test -bench . -benchmem`.

func echoResponseForBench(b *testing.B) EchoResponse {
	b.Helper()
	initDB()
	r := httptest.NewRequest("GET", "/echo", nil)
	r.RemoteAddr = "203.0.113.7:1234"
	r.Header.Set("User-Agent", "curl/8.5.0")
	r.Header.Set("Accept", "*/*")
	return buildEchoResponse(r, []byte(""), nil, nil)
}

// No field filter: the common case. This path marshals the struct directly, so
// the allocation count should stay near two rather than ~70 for the
// map round-trip.
func BenchmarkSerializeEchoNoFields(b *testing.B) {
	resp := echoResponseForBench(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := serializeEcho(resp, "", ""); err != nil {
			b.Fatal(err)
		}
	}
}

// A narrow field filter needs the generic walk; keep it from regressing badly.
func BenchmarkSerializeEchoFieldFilter(b *testing.B) {
	resp := echoResponseForBench(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := serializeEcho(resp, "", "ip.ip,client.name,client_hello.ja4"); err != nil {
			b.Fatal(err)
		}
	}
}

// Text output always walks the map.
func BenchmarkSerializeEchoText(b *testing.B) {
	resp := echoResponseForBench(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := serializeEcho(resp, "text", "ip.city,ip.country"); err != nil {
			b.Fatal(err)
		}
	}
}

// The direct encode is the floor for the JSON path: if this and
// BenchmarkSerializeEchoNoFields diverge, the fast path grew back into a
// round-trip.
func BenchmarkJSONMarshalEchoResponse(b *testing.B) {
	resp := echoResponseForBench(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(resp); err != nil {
			b.Fatal(err)
		}
	}
}

// The whole request path with identification, IP lookup and log write; this is
// the number that tracks end-to-end cost.
func BenchmarkEchoHandler(b *testing.B) {
	initDB()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("GET", "/echo?fields=ip.ip", nil)
		req.RemoteAddr = "203.0.113.7:1234"
		req.Header.Set("User-Agent", "curl/8.5.0")
		rec := httptest.NewRecorder()
		echoHandler(rec, req)
		if rec.Code != 200 {
			b.Fatalf("status %d", rec.Code)
		}
	}
}

// The lite-build fast path, measured separately because it skips all of the
// above by design.
func BenchmarkIPOnlyHandler(b *testing.B) {
	initDB()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("GET", "/ip", nil)
		req.RemoteAddr = "203.0.113.7:1234"
		rec := httptest.NewRecorder()
		ipOnlyHandler(rec, req)
	}
}

// GetConfig runs dozens of times per request, so its cost is the floor of every
// handler's overhead.
func BenchmarkGetConfig(b *testing.B) {
	initDB()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = GetConfig("show_ip")
	}
}
