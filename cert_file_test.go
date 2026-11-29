package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileNoFollowDoesNotWriteThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "echo-server.key")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if err := writeFileNoFollow(link, []byte("secret"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "original" {
		t.Fatalf("symlink target was overwritten: %q", got)
	}
	st, err := os.Lstat(link)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("path is not a regular file after write: %v %v", st, err)
	}
	if got, _ := os.ReadFile(link); string(got) != "secret" {
		t.Fatalf("new file content = %q", got)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want 0600", st.Mode().Perm())
	}
}

func TestWriteFileNoFollowOverwritesRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "echo-server.crt")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileNoFollow(path, []byte("new"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("content = %q", got)
	}
}
