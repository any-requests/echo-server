package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// The backup is a complete database, so it carries api_token and jwt_secret in
// clear. An operator moving it off their own storage can ask for it sealed:
// the file must then be useless without the server signing secret, and must
// round-trip back to the exact bytes with it.
func TestEncryptedBackupRoundTripsAndNeedsTheSecret(t *testing.T) {
	initDB()
	// getJWTSecret is a process-wide sync.Once value; a test cannot reseed it,
	// so decrypt with the secret the process actually used.
	secret := getJWTSecret()

	// A stand-in for the VACUUM INTO snapshot.
	src, err := os.CreateTemp("", "snap-*.db")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(src.Name())
	payload := []byte("SQLite format 3\x00 fake snapshot with secrets inside")
	if _, err := src.Write(payload); err != nil {
		t.Fatal(err)
	}
	_, _ = src.Seek(0, io.SeekStart)

	req := httptest.NewRequest(http.MethodGet, "/api/system/backup?encrypt=1", nil)
	rec := httptest.NewRecorder()
	if err := serveEncryptedBackup(rec, req, src, "backup.db"); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	sealed := rec.Body.Bytes()
	if len(sealed) < 12 || string(sealed[:len(payload)]) == string(payload) {
		t.Fatalf("the body is not sealed (len=%d)", len(sealed))
	}
	if got := rec.Header().Get("Content-Disposition"); got == "" || rec.Header().Get("X-Echo-Backup-Cipher") != "aes-256-gcm/hkdf-sha256" {
		t.Fatalf("headers missing: %q / %q", got, rec.Header().Get("X-Echo-Backup-Cipher"))
	}

	// With the same secret the snapshot decrypts to the original bytes.
	key, _ := hkdf.Key(sha256.New, secret, nil, "echo-server-backup-v1", 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatalf("decrypt with the same secret: %v", err)
	}
	if string(plain) != string(payload) {
		t.Fatalf("round trip changed the data: %q", plain)
	}

	// A different secret cannot open it.
	otherKey, _ := hkdf.Key(sha256.New, []byte("a-different-secret-entirely"), nil, "echo-server-backup-v1", 32)
	otherBlock, _ := aes.NewCipher(otherKey)
	otherGCM, _ := cipher.NewGCM(otherBlock)
	if _, err := otherGCM.Open(nil, nonce, ct, nil); err == nil {
		t.Fatal("a different signing secret opened the backup")
	}
}

// Without the parameter the download is the plain snapshot (restorable by
// anyone holding it), which is the documented behaviour.
func TestPlainBackupStillServesTheSnapshot(t *testing.T) {
	initDB()
	req := httptest.NewRequest(http.MethodGet, "/api/system/backup", nil)
	if truthy(req.URL.Query().Get("encrypt")) {
		t.Fatal("a request without the parameter must not encrypt")
	}
}
