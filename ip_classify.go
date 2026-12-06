package main

import "github.com/any-requests/echo-server/ipclass"

// classifyIP is the thin wrapper that the real handler and tests call.
// It delegates to the pure ipclass.Classify for determinism.
// Results are only "datacenter", "residential_proxy", or "unknown".
func classifyIP(ipStr string) string {
	return ipclass.Classify(ipStr)
}
