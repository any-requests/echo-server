package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The existing tests cover the symlink and overwrite paths. These cover what an
// operator relies on: the configured mode survives the umask (the private key
// stays 0600), a missing file is created, and an unwritable directory is
// reported instead of pretending the on-disk copy was written.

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
		t.Fatalf("mode = %o, want 600", perm)
	}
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
