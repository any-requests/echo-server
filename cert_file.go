package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// writeFileNoFollow replaces path with data without ever opening through a
// pre-existing symlink. The TLS key is written to a predictable /tmp name; on
// a shared host another local user could plant a link there and make the
// server overwrite (or chmod) a file it should not touch. O_EXCL refuses to
// open an existing entry, so the loop removes the entry (a link, not its
// target) and retries if an attacker races a new one in.
func writeFileNoFollow(path string, data []byte, perm os.FileMode) error {
	for attempt := 0; attempt < 4; attempt++ {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			// O_EXCL still honours the process umask; force the intended mode
			// on the open descriptor. Chmod by path would be a TOCTOU opening:
			// another local user could swap the entry for a symlink between
			// close and chmod and have us chmod the target instead.
			cerr := f.Chmod(perm)
			_, werr := f.Write(data)
			if cerr == nil {
				cerr = f.Close()
			} else {
				_ = f.Close()
			}
			if werr != nil {
				_ = os.Remove(path)
				return werr
			}
			if cerr != nil {
				_ = os.Remove(path)
				return cerr
			}
			return nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return rerr
		}
	}
	return fmt.Errorf("could not create %s without following a link", path)
}
