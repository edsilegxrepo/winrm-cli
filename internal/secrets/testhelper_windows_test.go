//go:build windows

// Test strategy for Windows key-file fixtures:
//   - Provides platform-specific helpers consumed by secrets_test.go on Windows hosts.
//   - Isolation: places protected key files in a private directory under the working directory
//     (outside %TEMP%) via testutil.MakePrivateTempDirInWD to satisfy libsecsecrets location checks.
//   - Edge cases: uses t.TempDir() deliberately to trigger ErrInsecureLocation and grants a Users
//     read ACE via testutil.GrantUsersReadACE to trigger ErrInsecurePermissions.
package secrets

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

// --- Windows Key File Helpers ---

// makeProtectedKeyDir creates a private temporary directory outside %TEMP% for valid key files.
func makeProtectedKeyDir(t *testing.T) string {
	t.Helper()
	return testutil.MakePrivateTempDirInWD(t, "winrm_secrets_test_")
}

// makeInsecureKeyFile writes a key file inside t.TempDir() to trigger Windows ErrInsecureLocation.
func makeInsecureKeyFile(t *testing.T, content []byte) string {
	t.Helper()
	// Placing a key file inside t.TempDir() triggers Windows ErrInsecureLocation
	// regardless of ACLs, matching libsecsecrets' additive %TEMP% block.
	path := filepath.Join(t.TempDir(), "insecure.key")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile insecure key: %v", err)
	}
	return path
}

// makeBroadACLKeyFile creates a key file in a protected directory and grants Users read access
// to trigger Windows ErrInsecurePermissions.
func makeBroadACLKeyFile(t *testing.T, content []byte) string {
	t.Helper()
	dir := makeProtectedKeyDir(t)
	path := filepath.Join(dir, "users-read.key")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile broad-ACL key: %v", err)
	}
	testutil.GrantUsersReadACE(t, path)
	return path
}
