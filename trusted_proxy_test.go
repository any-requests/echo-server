package main

import (
	"net/http/httptest"
	"strings"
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

// Forwarding headers are not always a bare literal: nginx deployments write
// "$host:$port" in some configurations and WAFs emit bracketed IPv6 with a
// port. Parsing only a bare literal dropped those entries, so every such
// client was attributed to the proxy's own address and collapsed into one log
// row (and one rate-limit/denylist identity) even though the header was
// believed.
func TestForwardedEntriesWithPortAreParsed(t *testing.T) {
	setConfigForTest(t, "trusted_proxies", "127.0.0.1")
	resetCredentialBudgets()

	cases := map[string]string{
		"8.8.8.8":           "8.8.8.8",
		"8.8.8.8:1234":      "8.8.8.8",
		"[2001:db8::1]:443": "2001:db8::1",
		"2001:db8::1":       "2001:db8::1",
		"fe80::1%eth0":      "fe80::1",
	}
	for raw, want := range cases {
		req := httptest.NewRequest("GET", "/ip", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("X-Forwarded-For", raw)
		if got := clientIPForSecurity(req); got != want {
			t.Errorf("XFF %q resolved to %q, want %q", raw, got, want)
		}
	}
}

// Notifications are stored verbatim and served as JSON; a byte-offset truncation
// of a multi-byte body produced invalid UTF-8 in the database and as a broken
// glyph in the console. The cut must land on a rune boundary.
func TestTruncateUTF8DoesNotSplitCharacters(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 5, "abc"},
		{strings.Repeat("中", 10), 4000, strings.Repeat("中", 10)},
		{strings.Repeat("中", 10), 7, "中中"}, // 7 bytes -> 6 bytes (2 runes)
		{strings.Repeat("中", 10), 6, "中中"},
	}
	for _, c := range cases {
		if got := truncateUTF8(c.in, c.max); got != c.want {
			t.Errorf("truncateUTF8(%d bytes, %d) = %d bytes, want %d",
				len(c.in), c.max, len(got), len(c.want))
		}
	}
}
