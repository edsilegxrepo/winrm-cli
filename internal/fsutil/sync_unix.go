//go:build !windows

// Unix implementation of parent directory fsync after atomic file commits inside os.Root.
package fsutil

import (
	"errors"
	"os"
	"syscall"
)

// --- Directory Sync ---

// syncDir opens dirRel inside root and calls Sync to persist directory entry updates
// (create/rename/unlink). Filesystems that do not support directory fsync (EINVAL,
// ENOTSUP, EROFS) are treated as non-fatal.
func syncDir(root *os.Root, dirRel string) error {
	d, err := root.Open(dirRel)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EROFS) {
			return nil
		}
		return err
	}
	return nil
}
