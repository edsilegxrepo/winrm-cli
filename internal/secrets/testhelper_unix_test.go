//go:build !windows

// Test strategy for Unix key-file fixtures:
//   - Provides platform-specific helpers consumed by secrets_test.go on non-Windows hosts.
//   - Isolation: creates isolated directories via t.TempDir() so tests never touch host key files.
//   - Edge cases: explicitly enforces chmod 0644 after WriteFile (bypassing umask) to trigger
//     ErrInsecurePermissions; skips the Windows-only NTFS ACL helper.
package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

// --- Unix Key File Helpers ---

// makeProtectedKeyDir returns an isolated temporary directory for valid 0600 key files on Unix.
func makeProtectedKeyDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// makeInsecureKeyFile writes a world/group-readable 0644 key file to trigger ErrInsecurePermissions.
func makeInsecureKeyFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "insecure.key")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("WriteFile insecure key: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("Chmod insecure key: %v", err)
	}
	return path
}

// makeBroadACLKeyFile is a Windows-only helper and skips unconditionally on Unix.
func makeBroadACLKeyFile(t *testing.T, _ []byte) string {
	t.Helper()
	t.Skip("Windows-only NTFS ACL helper")
	return ""
}
