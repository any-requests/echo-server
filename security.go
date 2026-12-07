package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Edge protections for the public echo endpoint. The console (/ui, /api) is
// deliberately exempt from the IP lists and rate limiter: locking yourself out
// of the console would make the settings impossible to undo. Maintenance mode
// likewise only pauses echo traffic.

var rateState = struct {
	sync.Mutex
	buckets map[string]*rateBucket
}{buckets: map[string]*rateBucket{}}

type rateBucket struct {
	count int
	reset time.Time
}

type ipRules struct {
	allow []*net.IPNet
	deny  []*net.IPNet
}

var ipRuleCache = struct {
	sync.Mutex
	allowRaw, denyRaw string
	rules             ipRules
}{}

func parseIPRules(spec string) []*net.IPNet {
	var out []*net.IPNet
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' '
	}) {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "#") {
			continue
		}
		if strings.Contains(part, "/") {
			if _, n, err := net.ParseCIDR(part); err == nil {
				out = append(out, n)
			}
			continue
		}
		if ip := net.ParseIP(part); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func currentIPRules() ipRules {
	allowRaw := GetConfig("ip_allowlist")
	denyRaw := GetConfig("ip_denylist")
	ipRuleCache.Lock()
	defer ipRuleCache.Unlock()
	if ipRuleCache.allowRaw != allowRaw || ipRuleCache.denyRaw != denyRaw {
		ipRuleCache.allowRaw, ipRuleCache.denyRaw = allowRaw, denyRaw
		ipRuleCache.rules = ipRules{allow: parseIPRules(allowRaw), deny: parseIPRules(denyRaw)}
	}
	return ipRuleCache.rules
}

func ruleMatches(list []*net.IPNet, ip net.IP) bool {
	for _, n := range list {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// checkIP applies the deny list first, then the allow list (an empty allow
// list means "everyone").
func checkIP(ipStr string) (bool, string) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return true, ""
	}
	rules := currentIPRules()
	if ruleMatches(rules.deny, ip) {
		return false, "来源 IP 在拒绝列表中"
	}
	if len(rules.allow) > 0 && !ruleMatches(rules.allow, ip) {
		return false, "来源 IP 不在允许列表中"
	}
	return true, ""
}

// allowRate returns true when the request is within the per-minute budget.
// A limit of 0 disables the limiter.
//
// Two buckets are charged: the address the client claims (X-Forwarded-For or
// the TCP peer) and the TCP peer itself. Charging the peer prevents a client
// from rotating a spoofed X-Forwarded-For value to escape the limit while
// still giving each real client behind a proxy its own budget.
func allowRate(ip, peer string) bool {
	limit, _ := strconv.Atoi(GetConfig("rate_limit_per_min"))
	if limit <= 0 {
		return true
	}
	now := time.Now()
	rateState.Lock()
	defer rateState.Unlock()
	if len(rateState.buckets) > 20000 {
		for k, b := range rateState.buckets {
			if now.After(b.reset) {
				delete(rateState.buckets, k)
			}
		}
	}
	keys := []string{"client:" + ip}
	if peer != "" && peer != ip {
		keys = append(keys, "peer:"+peer)
	}
	// Charge every key or none: checking first keeps a rejected request from
	// spending the other bucket's budget.
	for _, k := range keys {
		if b := rateState.buckets[k]; b != nil && !now.After(b.reset) && b.count >= limit {
			return false
		}
	}
	for _, k := range keys {
		b := rateState.buckets[k]
		if b == nil || now.After(b.reset) {
			rateState.buckets[k] = &rateBucket{count: 1, reset: now.Add(time.Minute)}
			continue
		}
		b.count++
	}
	return true
}

// tcpPeer returns the connection's real peer address, ignoring forwarding
// headers. Used as the anti-spoofing anchor for rate limiting and login
// throttling.
// trustedProxyList returns the configured trusted proxies. ok=false means the
// list is not configured and the default heuristic applies.
func trustedProxyList() ([]string, bool) {
	cfg := strings.TrimSpace(GetConfig("trusted_proxies"))
	if cfg == "" {
		return nil, false
	}
	var out []string
	for _, p := range strings.Split(cfg, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out, true
}

// ipMatchesList reports whether ip is named by a list of addresses or CIDRs.
func ipMatchesList(ip net.IP, list []string) bool {
	for _, item := range list {
		if strings.Contains(item, "/") {
			if _, cidr, err := net.ParseCIDR(item); err == nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if p := net.ParseIP(item); p != nil && p.Equal(ip) {
			return true
		}
	}
	return false
}

// peerIsTrustedProxy reports whether forwarding headers arriving from this peer
// may be believed. Without trusted_proxies only loopback counts as the
// operator's own reverse proxy: with the headers believed unconditionally, any
// direct client (on the public internet or the office LAN) could send
// "X-Forwarded-For: 8.8.8.8" and be judged by the ip_allowlist/ip_denylist and
// the rate limiter as an address it does not own.
func peerIsTrustedProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if list, configured := trustedProxyList(); configured {
		return ipMatchesList(ip, list)
	}
	return ip.IsLoopback()
}

// forwardingChain returns the addresses named by the forwarding headers, in the
// order they were appended.
func forwardingChain(r *http.Request) []string {
	var chain []string
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP"} {
		for _, part := range strings.Split(r.Header.Get(h), ",") {
			if v := strings.TrimSpace(part); v != "" {
				chain = append(chain, v)
			}
		}
	}
	return chain
}

// clientIPForSecurity is the one client-address resolution used by the echo
// handler, the /ip fast path and every access decision.
func clientIPForSecurity(r *http.Request) string {
	peer := tcpPeer(r)
	peerIP := net.ParseIP(peer)
	if peerIP == nil || !peerIsTrustedProxy(peerIP) {
		return peer
	}
	// Each proxy appends the address it received from, so read the chain from
	// the right: the first entry that is not one of our proxies is the real
	// client, and anything an attacker wrote in front of it was spoofed.
	chain := forwardingChain(r)
	for i := len(chain) - 1; i >= 0; i-- {
		ip := net.ParseIP(chain[i])
		if ip == nil || peerIsTrustedProxy(ip) {
			continue
		}
		return ip.String()
	}
	return peer
}

func tcpPeer(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// Credential endpoints (login / setup / register) are not echo traffic, so the
// operator's echo limiter never covered them. They get a separate, always-on
// budget per TCP peer: the peer address is not client-controlled, so rotating
// X-Forwarded-For does not reset it.
const (
	authFailWindow   = 15 * time.Minute
	authFailLimit    = 10 // failed attempts per peer per window
	authAttemptLimit = 30 // total attempts per peer per window
)

var authThrottle = struct {
	sync.Mutex
	peers map[string]*authPeerState
}{peers: map[string]*authPeerState{}}

type authPeerState struct {
	attempts int
	failures int
	window   time.Time
}

// authAccountThrottle is the composite budget: one key per (client, account).
//
// The address-scoped budget alone lets whoever shares a client address - every
// caller behind one reverse proxy - lock everyone out: ten wrong passwords for
// a made-up username answer 429 for the administrator too, because the budget
// belongs to the address, not the account. Failures are therefore also charged
// to (address, account), and a login is refused when either that pair or the
// address as a whole has spent its failure allowance. Successful or merely
// attempted logins are never charged, so a legitimate user sharing the proxy
// address cannot be locked out by someone else's failures.
var authAccountThrottle = struct {
	sync.Mutex
	accounts map[string]*authPeerState
}{accounts: map[string]*authPeerState{}}

func authFailKey(client, account string) string {
	return "pair\x00" + client + "\x00" + strings.ToLower(strings.TrimSpace(account))
}

func authClientKey(client string) string { return "client\x00" + client }

// authFailureBudgetExceeded reports whether either budget for this client has
// spent its allowance in the current window.
// authClientFailLimit is the address-wide ceiling. It is deliberately higher
// than per-account limit: one client legitimately failing over several accounts
// (a password manager typo on two accounts, a shared office address) must not
// block the address, and only a spray across many accounts reaches it.
const authClientFailLimit = 3 * authFailLimit

func authFailureBudgetExceeded(client, account string) (bool, time.Duration) {
	now := time.Now()
	authAccountThrottle.Lock()
	defer authAccountThrottle.Unlock()
	if st := authAccountThrottle.accounts[authFailKey(client, account)]; st != nil &&
		!now.After(st.window) && st.failures >= authFailLimit {
		return true, time.Until(st.window)
	}
	if st := authAccountThrottle.accounts[authClientKey(client)]; st != nil &&
		!now.After(st.window) && st.failures >= authClientFailLimit {
		return true, time.Until(st.window)
	}
	return false, 0
}

// authRecordFailure charges one failed attempt to both budgets.
func authRecordFailure(client, account string) {
	now := time.Now()
	authAccountThrottle.Lock()
	defer authAccountThrottle.Unlock()
	if len(authAccountThrottle.accounts) > 20000 {
		for k, st := range authAccountThrottle.accounts {
			if now.After(st.window) {
				delete(authAccountThrottle.accounts, k)
			}
		}
	}
	for _, k := range []string{authClientKey(client), authFailKey(client, account)} {
		st := authAccountThrottle.accounts[k]
		if st == nil || now.After(st.window) {
			authAccountThrottle.accounts[k] = &authPeerState{failures: 1, window: now.Add(authFailWindow)}
			continue
		}
		st.failures++
	}
}

// authThrottleAllow meters one credential attempt. It returns ok=false with a
// retry-after when the peer has spent its budget.
func authThrottleAllow(peer string) (bool, time.Duration) {
	now := time.Now()
	authThrottle.Lock()
	defer authThrottle.Unlock()
	if len(authThrottle.peers) > 20000 {
		for k, st := range authThrottle.peers {
			if now.After(st.window) {
				delete(authThrottle.peers, k)
			}
		}
	}
	st := authThrottle.peers[peer]
	if st == nil || now.After(st.window) {
		authThrottle.peers[peer] = &authPeerState{attempts: 1, window: now.Add(authFailWindow)}
		return true, 0
	}
	if st.failures >= authFailLimit || st.attempts >= authAttemptLimit {
		return false, time.Until(st.window)
	}
	st.attempts++
	return true, 0
}

// authThrottleRecord records the outcome so only failures burn the tighter
// failure budget (a busy legitimate user is not locked out by successful logins).
func authThrottleRecord(peer string, failed bool) {
	if !failed {
		return
	}
	authThrottle.Lock()
	defer authThrottle.Unlock()
	if st := authThrottle.peers[peer]; st != nil {
		st.failures++
	}
}

// authThrottleMiddleware guards login/setup/register with the always-on budget.
//
// The attempt is charged up front and the OUTCOME is recorded afterwards (the
// status the handler wrote): only failures may spend the tighter failure
// budget. Recording the outcome here rather than inside each handler keeps the
// one middleware in step with every credential endpoint it wraps.
func authThrottleMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		peer := tcpPeer(r)
		if ok, retry := authThrottleAllow(peer); !ok {
			secs := int(retry.Seconds()) + 1
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			http.Error(w, "too many credential attempts; retry later", http.StatusTooManyRequests)
			return
		}
		rec := &credentialStatusRecorder{ResponseWriter: w, status: http.StatusOK}
		next(rec, r)
		// 401 is the "invalid username or password" answer: that is a guess.
		// Other refusals (setup already done, registration closed, a bad body)
		// are configuration answers, not failed credentials, and must not burn
		// the failure budget.
		authThrottleRecord(peer, rec.status == http.StatusUnauthorized)
	}
}

// credentialStatusRecorder remembers the status the wrapped handler wrote so
// the middleware can tell a successful credential check from a failed one.
type credentialStatusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *credentialStatusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *credentialStatusRecorder) Write(p []byte) (int, error) {
	// The handler may write the body without an explicit WriteHeader; the
	// implicit status is 200, which the zero-value recorder already holds.
	return r.ResponseWriter.Write(p)
}

// defaultEchoBodyLimit bounds the echo request body when the operator left
// body_limit_kb at 0. The echo handler reads the whole body into memory, so an
// unset cap is a memory-exhaustion vector; 8 MB is generous for real use.
const defaultEchoBodyLimit = 8 << 20

// isEchoTraffic identifies requests that belong to the public echo surface
// rather than the console, its APIs, health checks or metrics.
func isEchoTraffic(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case p == "/health" || p == "/metrics" || p == "/favicon.ico":
		return false
	case strings.HasPrefix(p, "/api/") || p == "/api":
		return false
	case strings.HasPrefix(p, "/ui"):
		return false
	}
	return true
}

// securityMiddleware wraps the whole mux: baseline headers, CORS, IP rules,
// rate limiting and the optional maintenance window.
func securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if GetConfig("security_headers") != "false" {
			w.Header().Set("X-XSS-Protection", "0")
			w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
			w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		// CORS: only when the operator configured origins. The echo endpoint
		// keeps its historical Access-Control-Allow-Origin: * otherwise.
		if origin := r.Header.Get("Origin"); origin != "" {
			if allowed, ok := corsOriginAllowed(origin); ok && allowed != "" {
				w.Header().Set("Access-Control-Allow-Origin", allowed)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Token, X-API-Key, X-Echo-Format, X-Echo-Fields")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Max-Age", "600")
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}

		if isEchoTraffic(r) {
			ip := clientIPForSecurity(r)
			if ok, reason := checkIP(ip); !ok {
				http.Error(w, reason, http.StatusForbidden)
				return
			}
			// The peer bucket makes a revolving X-Forwarded-For useless as a
			// limiter bypass; the claimed-IP bucket keeps per-client fairness
			// behind a proxy.
			if !allowRate(ip, tcpPeer(r)) {
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			if GetConfig("maintenance_mode") == "true" && !isAuthorized(r) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprintf(w, "service is under maintenance%s\n", maintenanceMessage())
				return
			}
		}

		if kb, _ := strconv.Atoi(GetConfig("body_limit_kb")); kb > 0 && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, int64(kb)*1024)
		} else if r.Body != nil && isEchoTraffic(r) {
			// Even with no operator cap, bound the echo body: reading it with
			// io.ReadAll into memory means an unbounded body is a trivial
			// memory-exhaustion vector. 8 MB is far above any request a client
			// would want echoed back (logs show typical bodies are KBs).
			r.Body = http.MaxBytesReader(w, r.Body, defaultEchoBodyLimit)
		}

		next.ServeHTTP(w, r)
	})
}

func maintenanceMessage() string {
	if msg := strings.TrimSpace(GetConfig("maintenance_message")); msg != "" {
		return ": " + msg
	}
	return ""
}

// corsOriginAllowed returns the value to echo in Access-Control-Allow-Origin.
// "" with ok=false means CORS is not configured, so leave the response alone.
func corsOriginAllowed(origin string) (string, bool) {
	cfg := strings.TrimSpace(GetConfig("cors_origins"))
	if cfg == "" {
		return "", false
	}
	for _, o := range strings.Split(cfg, ",") {
		o = strings.TrimSpace(o)
		if o == "*" {
			return "*", true
		}
		if strings.EqualFold(o, origin) {
			return origin, true
		}
	}
	return "", false
}

// startMaintenanceWorker enforces log retention and keeps helper tables tidy.
func startMaintenanceWorker() {
	go func() {
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		time.Sleep(30 * time.Second) // let the server finish booting
		for {
			purgeExpiredLogs()
			trimAuditCeiling()
			_, _ = db.Exec(`DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT 500)`)
			<-ticker.C
		}
	}()
}

// defaultAuditMaxRows bounds audit_log when audit_max_rows is unset. The
// audit trail had no retention at all: it grew on every admin write and every
// audit query scanned an ever-larger table. 500k rows is years of ordinary
// operator activity.
const defaultAuditMaxRows = 500_000

// trimAuditCeiling deletes the oldest audit_log rows beyond audit_max_rows. 0
// disables the ceiling.
func trimAuditCeiling() int64 {
	limit, err := strconv.Atoi(strings.TrimSpace(GetConfig("audit_max_rows")))
	if err != nil {
		limit = defaultAuditMaxRows
	}
	if limit <= 0 {
		return 0
	}
	res, err := db.Exec(`DELETE FROM audit_log WHERE id <= (SELECT MAX(id) FROM audit_log) - ?`, limit)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		log.Printf("audit retention: trimmed %d rows past the %d-row ceiling", n, limit)
	}
	return n
}

// defaultLogMaxRows is the row ceiling used when the operator left
// log_max_rows unset: retention by age alone lets a high-traffic instance grow
// the table (and every console query over it) without bound.
const defaultLogMaxRows = 1_000_000

// trimLogCeiling deletes the oldest query_log rows beyond log_max_rows. 0
// disables the ceiling; an unset value means defaultLogMaxRows.
func trimLogCeiling() int64 {
	limit, err := strconv.Atoi(strings.TrimSpace(GetConfig("log_max_rows")))
	if err != nil {
		limit = defaultLogMaxRows
	}
	if limit <= 0 {
		return 0
	}
	res, err := db.Exec(`DELETE FROM query_log WHERE id <= (SELECT MAX(id) FROM query_log) - ?`, limit)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		log.Printf("log retention: trimmed %d rows past the %d-row ceiling", n, limit)
	}
	return n
}

// purgeExpiredLogs deletes query_log rows older than log_retention_days.
func purgeExpiredLogs() int64 {
	trimLogCeiling()
	days, _ := strconv.Atoi(GetConfig("log_retention_days"))
	if days <= 0 {
		return 0
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339)
	res, err := db.Exec(`DELETE FROM query_log WHERE ts < ?`, cutoff)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		log.Printf("log retention: removed %d query rows older than %d days", n, days)
	}
	return n
}
