package main

import (
	"net/http/httptest"
	"testing"
)

// The forwarding headers used to be believed unconditionally, so any direct
// client could name an address it did not own and be judged by the IP
// allow/deny lists and the rate limiter as that address. Verified before this
// test existed: a peer on the LAN sent "X-Forwarded-For: 8.8.8.8" and passed a
// denylist covering its real address.
func TestForwardingHeadersAreOnlyBelievedFromATrustedProxy(t *testing.T) {
	setConfigForTest(t, "trusted_proxies", "")
	resetCredentialBudgets()

	cases := []struct {
		name   string
		remote string
		header [2]string
		want   string
	}{
		{"direct client, XFF spoofed", "203.0.113.50:1234", [2]string{"X-Forwarded-For", "8.8.8.8"}, "203.0.113.50"},
		{"direct client, X-Real-IP spoofed", "203.0.113.50:1234", [2]string{"X-Real-IP", "8.8.8.8"}, "203.0.113.50"},
		{"direct client, CF header spoofed", "203.0.113.50:1234", [2]string{"CF-Connecting-IP", "8.8.8.8"}, "203.0.113.50"},
		{"loopback peer is the operator's proxy", "127.0.0.1:5000", [2]string{"X-Forwarded-For", "8.8.8.8"}, "8.8.8.8"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/echo", nil)
		req.RemoteAddr = c.remote
		req.Header.Set(c.header[0], c.header[1])
		if got := clientIPForSecurity(req); got != c.want {
			t.Errorf("%s: resolved %q, want %q", c.name, got, c.want)
		}
	}
}

// With trusted_proxies configured, the real client is the first entry from the
// right that is not itself a proxy - anything an attacker prepended is ignored.
func TestTrustedProxyChainUsesTheRealClient(t *testing.T) {
	setConfigForTest(t, "trusted_proxies", "10.9.9.9")
	resetCredentialBudgets()

	req := httptest.NewRequest("GET", "/echo", nil)
	req.RemoteAddr = "10.9.9.9:4000"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.7")
	if got := clientIPForSecurity(req); got != "198.51.100.7" {
		t.Fatalf("spoofed leading hop won: resolved %q, want 198.51.100.7", got)
	}

	// A peer that is not in the trusted list is judged by its own address.
	req = httptest.NewRequest("GET", "/echo", nil)
	req.RemoteAddr = "198.51.100.9:4000"
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	if got := clientIPForSecurity(req); got != "198.51.100.9" {
		t.Fatalf("untrusted peer's header was believed: resolved %q", got)
	}
}

// The echo surface must describe the same address the access decisions used.
func TestExtractClientIPMatchesSecurityResolution(t *testing.T) {
	setConfigForTest(t, "trusted_proxies", "")
	resetCredentialBudgets()
	req := httptest.NewRequest("GET", "/echo", nil)
	req.RemoteAddr = "203.0.113.77:9999"
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	if got := extractClientIP(req); got != "203.0.113.77" {
		t.Fatalf("echo reported %q for a direct client", got)
	}
	if got := clientIPForSecurity(req); got != "203.0.113.77" {
		t.Fatalf("security used %q", got)
	}
}
