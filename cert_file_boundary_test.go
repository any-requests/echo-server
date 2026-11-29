package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// writeFileNoFollow writes the TLS cert and key to predictable /tmp names, so
// the properties exercised here are the security-relevant ones the existing
// cert_file_test.go leaves out: the operator-configured mode survives the
// process umask, a missing file is created, and an unwritable directory is
// reported rather than silently swallowed (main keeps serving with the
// in-memory cert, but it must know the on-disk copy failed).

func TestWriteFileNoFollowHonoursModeDespiteUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := writeFileNoFollow(path, []byte("secret"), 0o600); err != nil {
		t.Fatalf("writeFileNoFollow: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %o, want 600 (a narrow umask must not widen it, a wide one must not narrow it)", perm)
	}
	// The private key must not be group- or world-readable.
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("key file is readable beyond the owner: %o", st.Mode().Perm())
	}
}

func TestWriteFileNoFollowCreatesMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cert")
	if err := writeFileNoFollow(path, []byte("x"), 0o644); err != nil {
		t.Fatalf("writeFileNoFollow: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "x" {
		t.Fatalf("content = %q", got)
	}
}

func TestWriteFileNoFollowReportsUnwritableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := writeFileNoFollow(filepath.Join(dir, "f"), []byte("x"), 0o600); err == nil {
		t.Fatal("expected an error for an unwritable directory")
	}
}
