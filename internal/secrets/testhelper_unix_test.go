//go:build !windows

package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func makeProtectedKeyDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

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

func makeBroadACLKeyFile(t *testing.T, _ []byte) string {
	t.Helper()
	t.Skip("Windows-only NTFS ACL helper")
	return ""
}
