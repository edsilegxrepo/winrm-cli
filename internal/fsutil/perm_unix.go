//go:build !windows

// Unix implementation of pre-open and post-open POSIX permission validation and
// owner-only file restriction for config and script files.
//
// Config files disallow any group/other access bits (0o077), while script files
// disallow group/other write bits (0o022). RestrictPrivateFile enforces 0600 on
// an already-opened descriptor.
package fsutil

import (
	"fmt"
	"os"
)

// --- Config Permission Checks ---

// CheckConfigPreOpen validates Unix POSIX permission bits on a config file before open (mode 0600 or stricter).
func CheckConfigPreOpen(info os.FileInfo, path string) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("config %q permissions %04o are too open; chmod 0600 required", path, info.Mode().Perm())
	}
	return nil
}

// CheckConfigFile re-validates an opened config file descriptor on Unix.
func CheckConfigFile(_ *os.File, info os.FileInfo, path string) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("config %q permissions %04o are too open; chmod 0600 required", path, info.Mode().Perm())
	}
	return nil
}

// --- Script Permission Checks ---

// CheckScriptPreOpen validates Unix POSIX permission bits on a script file before open (no group/world write).
func CheckScriptPreOpen(info os.FileInfo, path string) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("script %q is group/world-writable (mode %04o); chmod go-w required", path, info.Mode().Perm())
	}
	return nil
}

// CheckScriptFile re-validates an opened script file descriptor on Unix.
func CheckScriptFile(_ *os.File, info os.FileInfo, path string) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("script %q is group/world-writable (mode %04o); chmod go-w required", path, info.Mode().Perm())
	}
	return nil
}

// --- Private File Restriction ---

// RestrictPrivateFile locks an opened private file to owner-only read/write (0600 on Unix).
func RestrictPrivateFile(f *os.File) error {
	return f.Chmod(0o600)
}
