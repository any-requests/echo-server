package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The signing key is loaded once per process: ECHO_SERVER_JWT_SECRET wins,
// otherwise a random key is generated and persisted in SQLite so sessions
// survive a restart. It is independent from every user password.
var (
	jwtSecretOnce    sync.Once
	jwtSecretMu      sync.RWMutex
	jwtSecretKey     []byte
	jwtSecretFromEnv bool
)

func getJWTSecret() []byte {
	jwtSecretOnce.Do(func() {
		secret := os.Getenv("ECHO_SERVER_JWT_SECRET")
		if secret != "" {
			jwtSecretFromEnv = true
		} else {
			secret = GetConfig("jwt_secret")
		}
		if secret == "" {
			secret = randomToken()
			_ = SetConfig("jwt_secret", secret)
		}
		jwtSecretMu.Lock()
		jwtSecretKey = []byte(secret)
		jwtSecretMu.Unlock()
	})
	jwtSecretMu.RLock()
	defer jwtSecretMu.RUnlock()
	return jwtSecretKey
}

// rotateJWTSecret invalidates every issued JWT immediately. It is refused
// when the secret comes from ECHO_SERVER_JWT_SECRET, because the operator owns
// that value and restarting would otherwise silently undo the rotation.
func rotateJWTSecret() error {
	getJWTSecret()
	if jwtSecretFromEnv {
		return errors.New("签名密钥来自 ECHO_SERVER_JWT_SECRET，请在该环境变量中轮换后重启")
	}
	secret := randomToken()
	if err := SetConfig("jwt_secret", secret); err != nil {
		return err
	}
	jwtSecretMu.Lock()
	jwtSecretKey = []byte(secret)
	jwtSecretMu.Unlock()
	return nil
}

// Claims for admin JWT
type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role,omitempty"`
	jwt.RegisteredClaims
}

// generateTokenFor creates a signed JWT for the given user (12h expiry).
func generateTokenFor(u *User) (string, error) {
	return generateTokenForRole(u, u.Role)
}

// generateTokenForRole issues a token carrying the role resolved by the caller.
// A password change compares the token's IssuedAt against the account's
// password_changed_at, so the "changing the password ends every other session"
// promise in the console holds.
func generateTokenForRole(u *User, role string) (string, error) {
	claims := &Claims{
		Username: u.Username,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.Username,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(12 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString(getJWTSecret())
}

// validateToken parses and validates the JWT (HS256 only).
func validateToken(tokenStr string) (*Claims, bool) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		return getJWTSecret(), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil || !token.Valid {
		return nil, false
	}
	if claims, ok := token.Claims.(*Claims); ok {
		return claims, true
	}
	return nil, false
}

type userCtxKey struct{}

// authenticatedUser resolves the bearer token AND re-reads the account, so a
// disabled or deleted user loses access immediately — no waiting for the JWT
// to expire.
func authenticatedUser(r *http.Request) (*User, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return apiKeyUser(r)
	}
	claims, ok := validateToken(strings.TrimPrefix(auth, "Bearer "))
	if !ok {
		return apiKeyUser(r)
	}
	u, err := GetUser(claims.Username)
	if err != nil || u.Disabled {
		return nil, false
	}
	// A password change (by the owner or an admin reset) invalidates every
	// token issued before the change itself; a token minted in the same
	// instant still works, so the client that made the change keeps its session
	// (the rotate handlers issue a fresh token right after). Rejecting the
	// token outright - rather than falling back to the API-key check - also
	// stops a stale token from riding an X-API-Key header on the same request.
	if !tokenIssuedAfterPasswordChange(claims, u) {
		return nil, false
	}
	return u, true
}

// tokenIssuedAfterPasswordChange reports whether a JWT was issued in the same
// second as, or after, the account's last password change. The comparison is
// truncated to seconds because the change timestamp is RFC3339 with no
// sub-second part: a token minted microseconds before a change in the same
// second would otherwise be rejected even though the client had just logged in.
// Accounts created before the timestamp existed have an empty value and accept
// every token.
func tokenIssuedAfterPasswordChange(claims *Claims, u *User) bool {
	if u == nil || u.PasswordChangedAt == "" || claims == nil || claims.IssuedAt == nil {
		return true
	}
	changed, err := time.Parse(time.RFC3339, u.PasswordChangedAt)
	if err != nil {
		return true
	}
	return !claims.IssuedAt.Time.Truncate(time.Second).Before(changed)
}

// authMiddleware protects admin routes with JWT (Authorization: Bearer <jwt>),
// requiring an existing, enabled account.
func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := authenticatedUser(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userCtxKey{}, u)))
	}
}

// adminMiddleware additionally requires the admin role. The role is read from
// SQLite, not from the token, so demoting a user takes effect immediately.
// A named API key carries its own scope; an admin-scoped key is an admin
// credential by design (that is what the scope field promises automation
// clients), while a viewer-scoped key is refused here exactly like a viewer.
func adminMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		if u := currentUser(r); u == nil || u.Role != RoleAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

// adminWriteMiddleware allows every enabled user to read (GET/HEAD) but only
// admins to change anything. This is what makes the "viewer" role read-only.
func adminWriteMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		if u := currentUser(r); u == nil || u.Role != RoleAdmin {
			http.Error(w, "forbidden: view-only account", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

// currentUser returns the account attached by authMiddleware.
func currentUser(r *http.Request) *User {
	u, _ := r.Context().Value(userCtxKey{}).(*User)
	return u
}

// apiTokenMiddleware allows access via X-API-Token header for non-browser clients
func apiTokenMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-API-Token")
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		// The static API token is a secret; compare it in constant time like the
		// password, API-key and reset-token checks do, so a caller cannot learn
		// it byte by byte from response timing.
		expected := GetConfig("api_token")
		if expected != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// isAuthorized reports whether the request carries a valid JWT for an enabled
// user or the configured API token. Used when require_token is enabled.
func isAuthorized(r *http.Request) bool {
	if _, ok := authenticatedUser(r); ok {
		return true
	}
	expected := GetConfig("api_token")
	if expected == "" {
		return false
	}
	tok := r.Header.Get("X-API-Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

// loginHandler validates credentials against the users table and issues a JWT.
func loginHandler(w http.ResponseWriter, r *http.Request) {
	initUsers()
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	// Bounded exactly like every other JSON body: a credential endpoint that
	// decodes an unbounded body lets one request buffer gigabytes in memory.
	if err := decodeJSONBody(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	client := tcpPeer(r)
	// Two budgets, both failure-only: the (client, account) pair stops a
	// focused guessing run, and the client's total across all accounts stops a
	// spray. Neither charges a successful or merely attempted login, so a
	// legitimate user sharing the proxy address is never locked out by
	// someone else's failures.
	if blocked, retry := authFailureBudgetExceeded(client, req.Username); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "too many failed attempts for this account from this client; retry later", http.StatusTooManyRequests)
		return
	}
	u, err := AuthenticateUser(req.Username, req.Password)
	if err != nil {
		// Only an actual failure is charged, and only to the pair and the client,
		// never to an account the caller did not name.
		authRecordFailure(client, req.Username)
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
		return
	}
	tok, err := generateTokenFor(u)
	if err != nil {
		http.Error(w, "failed to issue token", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"token": tok, "user": u})
}

// randomToken generates a secure random API token
func randomToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
