//go:build !windows

// Package testutil provides compiler-isolated cross-platform filesystem and ACL helpers
// for winrm-cli tests. It must only be imported from *_test.go files.
//
// Core components (Unix implementation):
//   - Private temp directory helpers delegating directly to t.TempDir().
//   - No-op ACL mutation stubs (Unix tests set POSIX modes directly via os.Chmod).
//   - Windows-only junction stub and false-returning symlink privilege check.
package testutil

import "testing"

// --- Unix Test Helpers ---

// RestrictDirOwnerOnly is a no-op on Unix (POSIX modes govern directory access).
func RestrictDirOwnerOnly(_ *testing.T, _ string) {}

// MakePrivateTempDir returns t.TempDir() on Unix.
func MakePrivateTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// MakePrivateTempDirInWD returns t.TempDir() on Unix.
func MakePrivateTempDirInWD(t *testing.T, _ string) string {
	t.Helper()
	return t.TempDir()
}

// GrantUsersReadACE is a no-op on Unix (callers set 0644 directly).
func GrantUsersReadACE(_ *testing.T, _ string) {}

// GrantUsersWriteACE is a no-op on Unix (callers set 0664 directly).
func GrantUsersWriteACE(_ *testing.T, _ string) {}

// MakeDirJunction is unused on Unix (os.Symlink works unprivileged).
func MakeDirJunction(t *testing.T, _, _ string) {
	t.Helper()
	t.Fatal("MakeDirJunction is Windows-only")
}

// IsSymlinkPrivError always returns false on Unix.
func IsSymlinkPrivError(_ error) bool {
	return false
}
