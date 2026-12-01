package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The catalogue in apidocs.go is a promise the OpenAPI document repeats. A
// route whose actual auth is stricter than its documented level misleads every
// API consumer (the notifications POST/DELETE once said "user" while only an
// admin could call them). This reads main.go's route table — the single source
// of truth for which middleware wraps a handler — and checks each catalogue
// entry against it, so drift fails a test instead of shipping.
//
// A route's protection is the middleware tier plus any in-handler admin check.
// Rather than parse handler bodies too, handler-admin routes are listed here
// explicitly with the reason; a route that gains or loses one should update
// this list, and a mismatch between it and endpointDocs fails.
func TestCatalogueAuthMatchesRouteMiddleware(t *testing.T) {
	tiers := routeTiersFromMain(t)

	// In-handler admin enforcement on an authMiddleware route (the middleware
	// only requires a valid user; the handler then refuses non-admins).
	handlerAdmin := map[string]bool{
		"/api/notifications": true, // POST/DELETE: "managed by an admin" (GET is any user)
	}

	for _, e := range endpointDocs {
		switch e.Auth {
		case "public", "optional", "user", "admin":
		default:
			t.Errorf("%s %s: unknown auth label %q", e.Method, e.Path, e.Auth)
		}
		want, ok := tiers[e.Path]
		if !ok {
			continue // not in the tier map (e.g. "/", "/echo", "/health")
		}
		switch want {
		case "none":
			// Public or throttle-only: the documented label is whatever the
			// author chose (public/optional). Nothing to cross-check.
		case "agentGate":
			// /ip: agent_access policy; the doc calls it "optional".
			if e.Auth != "optional" {
				t.Errorf("GET %s: documented %q, agent-gated route is optional", e.Path, e.Auth)
			}
		case "adminMiddleware":
			if e.Auth != "admin" {
				t.Errorf("%s %s: documented %q, middleware requires admin", e.Method, e.Path, e.Auth)
			}
		case "adminWrite":
			expect := "user"
			if e.Method != "GET" && e.Method != "HEAD" {
				expect = "admin"
			}
			if e.Auth != expect {
				t.Errorf("%s %s: documented %q, adminWrite requires %q for this verb", e.Method, e.Path, e.Auth, expect)
			}
		case "authMiddleware":
			expect := "user"
			if handlerAdmin[e.Path] && e.Method != "GET" && e.Method != "HEAD" {
				expect = "admin"
			}
			if e.Auth != expect {
				t.Errorf("%s %s: documented %q, actual %q", e.Method, e.Path, e.Auth, expect)
			}
		case "resetThrottle":
			// /api/password/redeem is public: the token IS the credential.
			if e.Auth != "public" {
				t.Errorf("%s %s: documented %q, redeem is public", e.Method, e.Path, e.Auth)
			}
		}
	}
}

var (
	wrapRe      = regexp.MustCompile(`(adminMiddleware|adminWriteMiddleware|authMiddleware|agentGateMiddleware|resetThrottleMiddleware|authThrottleMiddleware)\(`)
	routeLineRe = regexp.MustCompile(`mux\.HandleFunc\("(/[^"]*)", (.+)\)`)
)

// routeTiersFromMain returns a map of path -> middleware tier name (the first
// wrapping middleware on the line), or "none" when the handler is bare.
func routeTiersFromMain(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		m := routeLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		path, expr := m[1], m[2]
		tier := "none"
		if w := wrapRe.FindStringSubmatch(expr); w != nil {
			switch w[1] {
			case "adminMiddleware":
				tier = "adminMiddleware"
			case "adminWriteMiddleware":
				tier = "adminWrite"
			case "authMiddleware":
				tier = "authMiddleware"
			case "agentGateMiddleware":
				tier = "agentGate"
			case "resetThrottleMiddleware":
				tier = "resetThrottle"
			case "authThrottleMiddleware":
				tier = "none"
			}
		}
		if _, seen := out[path]; !seen { // first registration wins (the real one)
			out[path] = tier
		}
	}
	return out
}
