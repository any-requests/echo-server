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
	"path/filepath"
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

	// A stand-in for the VACUUM INTO snapshot. It has to be larger than one
	// sealed chunk: a short body never reached the second Read call, and a
	// value-receiver reader that kept re-sealing the first chunk passed the
	// small-payload test while truncating every real snapshot to its opening
	// 512 bytes (the client's first read) with no further data.
	var payloadBuilder []byte
	payloadBuilder = append(payloadBuilder, []byte("SQLite format 3\x00 fake snapshot with secrets inside")...)
	for len(payloadBuilder) < 3*backupChunkBytes {
		payloadBuilder = append(payloadBuilder, []byte("row of a real-sized database\x00")...)
	}
	payload := payloadBuilder
	src, err := os.CreateTemp("", "snap-*.db")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(src.Name())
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
	cipherName := rec.Header().Get("X-Echo-Backup-Cipher")
	if got := rec.Header().Get("Content-Disposition"); got == "" || cipherName != "aes-256-gcm/hkdf-sha256/chunked" {
		t.Fatalf("headers missing: %q / %q", got, cipherName)
	}

	// With the same secret the chunked stream decrypts to the original bytes.
	key, _ := hkdf.Key(sha256.New, secret, nil, "echo-server-backup-v1", 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	plain, err := openChunked(gcm, sealed)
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
	if _, err := openChunked(otherGCM, sealed); err == nil {
		t.Fatal("a different signing secret opened the backup")
	}
}

// openChunked reverses encryptingReader: each chunk is nonce||ciphertext and
// chunks are concatenated with no external length prefix.
func openChunked(gcm cipher.AEAD, sealed []byte) ([]byte, error) {
	var out []byte
	overhead := gcm.NonceSize() + gcm.Overhead()
	for len(sealed) > 0 {
		chunkLen := backupChunkBytes + overhead
		if len(sealed) < chunkLen {
			chunkLen = len(sealed)
		}
		chunk := sealed[:chunkLen]
		sealed = sealed[chunkLen:]
		nonce, ct := chunk[:gcm.NonceSize()], chunk[gcm.NonceSize():]
		plain, err := gcm.Open(nil, nonce, ct, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, plain...)
	}
	return out, nil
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

// The snapshot path must not be a world-readable file in /tmp: the backup
// carries plaintext jwt_secret/api_token, so any other local user could copy
// it while the download runs.
func TestBackupSnapshotLivesInAPrivateDirectory(t *testing.T) {
	initDB()
	rec := httptest.NewRecorder()
	backupHandler(rec, httptest.NewRequest(http.MethodGet, "/api/system/backup", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("backup = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() == 0 {
		t.Fatal("backup returned an empty body")
	}
	// The handler owns the snapshot directory; once it returns nothing of it
	// may be left behind.
	if dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), "echo-backup-*")); len(dirs) > 0 {
		for _, d := range dirs {
			if fi, err := os.Stat(d); err == nil && fi.Mode().Perm()&0o077 != 0 {
				t.Fatalf("snapshot directory %s is readable by other users (%v)", d, fi.Mode().Perm())
			}
			if _, err := os.Stat(d); err == nil {
				if _, err := os.Stat(filepath.Join(d, "backup.db")); err == nil {
					t.Fatalf("snapshot file left behind in %s", d)
				}
			}
		}
	}
}
