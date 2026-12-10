package datasets

import (
	"os"
	"path/filepath"
	"testing"
)

// An intermediate directory symlink (root/evil -> outside) with a regular file
// beneath it passed the old check, which only ran Lstat on the final component.
func TestCheckFileRejectsIntermediateDirectorySymlink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	// root/evil -> outside, then read root/evil/secret.txt
	if err := os.Symlink(outside, filepath.Join(root, "evil")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if _, err := checkFileUnder(filepath.Join(root, "evil", "secret.txt"), root); err == nil {
		t.Fatal("an intermediate directory symlink escaped the data root")
	}
	// The root itself still works, and a real file inside it is allowed.
	inside := filepath.Join(root, "ok.txt")
	if err := os.WriteFile(inside, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkFileUnder(inside, root); err != nil {
		t.Fatalf("a normal file inside the root was refused: %v", err)
	}
}

// A missing leaf beneath a real directory is reported as absent, not as an
// escape (the provider may be pointed at a file that appears later).
func TestCheckFileMissingLeafInsideRootIsNotAnEscape(t *testing.T) {
	root := t.TempDir()
	if _, err := checkFileUnder(filepath.Join(root, "later.txt"), root); err != nil {
		t.Fatalf("missing leaf inside the root: %v", err)
	}
	if _, err := checkFileUnder(filepath.Join(root, "..", "escape.txt"), root); err == nil {
		t.Fatal("a path escaping through .. was allowed")
	}
}

// A directory holding a symlink to an outside file must not leak it into the
// dataset: the engine now vets every entry against the same root.
func TestCheckFileEntrySymlinkIsRejected(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "passwd"), []byte("root:x:0:0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if _, err := checkFileUnder(filepath.Join(root, "escape"), root); err == nil {
		t.Fatal("a directory entry that is a symlink to outside was allowed")
	}
}
