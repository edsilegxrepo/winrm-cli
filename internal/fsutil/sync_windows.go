//go:build windows

// Windows implementation of parent directory fsync (no-op because NTFS does not
// support POSIX-style fsync on directory handles via os.File.Sync).
package fsutil

import "os"

// --- Directory Sync ---

// syncDir is a no-op on Windows.
func syncDir(_ *os.Root, _ string) error {
	return nil
}
