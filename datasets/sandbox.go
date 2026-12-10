package datasets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// File-provider sandbox.
//
// A `file` provider takes a path from the admin API and reads it with
// os.ReadFile. Without a boundary that is an arbitrary-file-read primitive
// (read /etc/passwd, other services' configs, a mounted secret) reachable
// through the same endpoint as an innocent dataset edit — and, on a shared
// host, from a viewer who was mistakenly given admin. The engine therefore
// confines file providers to a data directory.
//
// The root defaults to the dataset cache directory and can be widened
// explicitly by the operator (ECHO_SERVER_DATA_DIR) for deployments that mount
// their tables elsewhere. An absolute path outside the root is refused, as is
// any path whose cleaned form escapes it through "..".
//
// Symlinks are resolved for the WHOLE path, not only the last component: an
// intermediate directory (`root/evil -> /tmp` with a regular file beneath a
// link) used to pass the Lstat check that only looked at the final segment.
var allowedRoot atomic.Pointer[string]

// SetFileRoot installs the directory file providers may read from. An empty
// value means "no root configured", which disables file providers rather than
// silently allowing every path.
func SetFileRoot(root string) {
	if strings.TrimSpace(root) == "" {
		allowedRoot.Store(nil)
		allowedRootValue = ""
		return
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	// The root itself may be reached through a symlink (a bind-mounted volume,
	// /tmp on some distros). Resolve it once so comparisons below are made
	// between two real paths; a root that does not exist yet keeps its literal
	// form.
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	allowedRoot.Store(&abs)
	allowedRootValue = abs
}

// allowedRootValue mirrors the atomic pointer for error messages.
var allowedRootValue string

// FileRoot returns the configured root ("" when unset).
func FileRoot() string {
	if p := allowedRoot.Load(); p != nil {
		return *p
	}
	return ""
}

// CheckFilePath validates that p is inside the configured data root and returns
// the cleaned absolute path to read. root may be "" to fall back to the
// process-wide root set by SetFileRoot.
func CheckFilePath(p string) (string, error) {
	return checkFileUnder(p, FileRoot())
}

// checkFileUnder is CheckFilePath with an explicit root, used by a Manager that
// declares its own data directory.
func checkFileUnder(p, root string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("no path given")
	}
	if root == "" {
		return "", errors.New("file data sources are disabled: set ECHO_SERVER_DATA_DIR to the directory that holds dataset files")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("bad path %q: %w", p, err)
	}
	clean := filepath.Clean(abs)

	// Compare against the root's real form as well as its literal form: a
	// caller may hand in a root that is itself a symlink.
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}

	// A path is allowed only when it is the root itself or lies beneath it.
	if !underRoot(clean, root) {
		return "", fmt.Errorf("path %q is outside the data directory (%s)", p, root)
	}

	// Resolve every symlink along the path, including intermediate
	// directories. A missing final component (a file a provider is about to
	// create or that is not there yet) is reported as such: the caller
	// distinguishes "not found" from "escape" through os.IsNotExist.
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("bad path %q: %w", p, err)
		}
		// Walk the existing prefix so an intermediate link cannot smuggle the
		// read outside on the next attempt either.
		if existing, perr := existingPrefix(clean); perr == nil {
			if !underRoot(existing, root) {
				return "", fmt.Errorf("path %q resolves outside the data directory (%s)", p, root)
			}
		}
		return clean, nil
	}
	if !underRoot(real, root) {
		return "", fmt.Errorf("path %q resolves outside the data directory (%s)", p, root)
	}
	// A file provider must not block the refresh loop on a FIFO or device.
	if fi, err := os.Stat(real); err == nil && !fi.Mode().IsRegular() && !fi.IsDir() {
		return "", fmt.Errorf("path %q is not a regular file or directory", p)
	}
	return real, nil
}

// underRoot reports whether clean is root itself or lies beneath it.
func underRoot(clean, root string) bool {
	return clean == root || strings.HasPrefix(clean, root+string(os.PathSeparator))
}

// existingPrefix returns the deepest existing directory of p after resolving
// symlinks, so an intermediate link can be checked even when the leaf is
// absent.
func existingPrefix(p string) (string, error) {
	for d := p; d != "." && d != string(os.PathSeparator); d = filepath.Dir(d) {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			return real, nil
		}
	}
	return "", errors.New("no existing ancestor")
}
