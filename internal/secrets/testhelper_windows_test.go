//go:build windows

package secrets

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

func makeProtectedKeyDir(t *testing.T) string {
	t.Helper()
	return testutil.MakePrivateTempDirInWD(t, "winrm_secrets_test_")
}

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
