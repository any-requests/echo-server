package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

// seal mirrors the server's encryptingReader: 1 MiB plaintext chunks,
// nonce||ciphertext each, concatenated with no length prefix.
func seal(t *testing.T, secret string, plain []byte) []byte {
	t.Helper()
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, keyInfo, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for len(plain) > 0 {
		n := chunkBytes
		if len(plain) < n {
			n = len(plain)
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		out = append(out, gcm.Seal(nonce, nonce, plain[:n], nil)...)
		plain = plain[n:]
	}
	return out
}

func TestDecryptRoundTripAndWrongKey(t *testing.T) {
	secret := "a-deployment-signing-secret"
	// Larger than one chunk on purpose: the first 512-byte bug only showed when
	// the client read a second time.
	plain := bytes.Repeat([]byte("SQLite format 3\x00"), 300000) // ~4.5 MB
	encPath := filepath.Join(t.TempDir(), "snap.enc")
	if err := os.WriteFile(encPath, seal(t, secret, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "snap.db")
	if err := decrypt(secret, encPath, outPath); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted %d bytes, want %d", len(got), len(plain))
	}
	if err := decrypt("a-different-secret", encPath, filepath.Join(t.TempDir(), "x.db")); err == nil {
		t.Fatal("a different secret opened the snapshot")
	}
}

func TestDecryptRejectsTruncation(t *testing.T) {
	secret := "a-deployment-signing-secret"
	plain := bytes.Repeat([]byte("x"), chunkBytes+1024)
	sealed := seal(t, secret, plain)
	dir := t.TempDir()
	path := filepath.Join(dir, "trunc.enc")
	// Drop the last 8 bytes: the final chunk no longer authenticates.
	if err := os.WriteFile(path, sealed[:len(sealed)-8], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := decrypt(secret, path, filepath.Join(dir, "out.db")); err == nil {
		t.Fatal("a truncated stream decrypted")
	}
}
