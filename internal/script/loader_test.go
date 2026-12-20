// Tests for os.Root-confined script loading, SHA-256 pinning, and text sanitization.
//
// Strategy:
//   - Uses testutil.MakePrivateTempDir so Windows files do not inherit permissive %TEMP% ACEs.
//   - Verifies BOM stripping, CRLF normalization, case-insensitive SHA-256 pin matching,
//     absolute paths through symlinked/junction roots, and rejection of traversal, leaf
//     symlinks, non-regular files, writable permissions, oversize files, and bad pins.
//   - Verifies SanitizeText rejects invalid UTF-8, C0/C1 controls, bare CR, bidi/zero-width
//     Unicode chars, mid-file BOMs, and whitespace-only content.
//   - Platform notes: Windows falls back to NTFS directory junctions when unprivileged
//     os.Symlink fails, and checks NTFS ACL rejection text instead of POSIX mode text.
package script

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

// --- Loader Happy Path and Symlink Tests ---

func TestLoadFileHappyPathBOMCRLFAndSHA256(t *testing.T) {
	dir := testutil.MakePrivateTempDir(t)
	path := filepath.Join(dir, "ok.ps1")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte("Get-Date\r\nWrite-Output 'hi'\t# ok\r\n")...)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	sum := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sum[:])

	loaded, err := LoadPSFile(path, LoadOptions{
		RootDir:        dir,
		ExpectedSHA256: strings.ToUpper(sumHex),
	})
	if err != nil {
		t.Fatalf("LoadPSFile error: %v", err)
	}
	if loaded.SHA256 != sumHex {
		t.Fatalf("SHA256 = %q, want %q", loaded.SHA256, sumHex)
	}
	want := "Get-Date\nWrite-Output 'hi'\t# ok\n"
	if loaded.Content != want {
		t.Fatalf("Content = %q, want %q", loaded.Content, want)
	}
}

func TestLoadFileAbsolutePathThroughSymlinkedRoot(t *testing.T) {
	realRoot := testutil.MakePrivateTempDir(t)
	scriptPath := filepath.Join(realRoot, "hello.ps1")
	if err := os.WriteFile(scriptPath, []byte("Write-Output 'ok'\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	linkParent := testutil.MakePrivateTempDir(t)
	symRoot := filepath.Join(linkParent, "root-link")
	if err := os.Symlink(realRoot, symRoot); err != nil {
		if runtime.GOOS == "windows" && testutil.IsSymlinkPrivError(err) {
			// Fall back to an unprivileged NTFS directory junction on Windows.
			testutil.MakeDirJunction(t, realRoot, symRoot)
		} else {
			t.Fatalf("symlink root: %v", err)
		}
	}

	loaded, err := LoadPSFile(filepath.Join(symRoot, "hello.ps1"), LoadOptions{RootDir: symRoot})
	if err != nil {
		t.Fatalf("expected absolute path via symlinked/junction root to succeed, got: %v", err)
	}
	if loaded.Content != "Write-Output 'ok'\n" {
		t.Fatalf("unexpected content: %q", loaded.Content)
	}

	// Symlinked leaf script inside the symlinked/junction root must still be rejected.
	leafLink := filepath.Join(realRoot, "leaf-link.ps1")
	if err := os.Symlink(scriptPath, leafLink); err != nil {
		if runtime.GOOS == "windows" && testutil.IsSymlinkPrivError(err) {
			t.Logf("skipping leaf file symlink assertion on unprivileged Windows: %v", err)
			return
		}
		t.Fatalf("symlink leaf: %v", err)
	}
	if _, err := LoadPSFile(filepath.Join(symRoot, "leaf-link.ps1"), LoadOptions{RootDir: symRoot}); err == nil {
		t.Fatal("expected symlinked leaf script to be rejected")
	}
}

// --- Security Rejection Tests ---

func TestLoadFileSecurityRejections(t *testing.T) {
	root := testutil.MakePrivateTempDir(t)
	outside := testutil.MakePrivateTempDir(t)

	outsideFile := filepath.Join(outside, "evil.ps1")
	if err := os.WriteFile(outsideFile, []byte("whoami\n"), 0o644); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	hasFileSymlink := true
	linkPath := filepath.Join(root, "link.ps1")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		if runtime.GOOS == "windows" && testutil.IsSymlinkPrivError(err) {
			hasFileSymlink = false
			t.Logf("skipping file symlink rejection on unprivileged Windows: %v", err)
		} else {
			t.Fatalf("symlink: %v", err)
		}
	}

	writablePath := filepath.Join(root, "writable.ps1")
	if err := os.WriteFile(writablePath, []byte("whoami\n"), 0o666); err != nil {
		t.Fatalf("write writable: %v", err)
	}
	if runtime.GOOS == "windows" {
		testutil.GrantUsersWriteACE(t, writablePath)
	} else if err := os.Chmod(writablePath, 0o664); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	bigPath := filepath.Join(root, "big.ps1")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("a", 128)), 0o644); err != nil {
		t.Fatalf("write big: %v", err)
	}

	subDir := filepath.Join(root, "dir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	shaPath := filepath.Join(root, "pin.ps1")
	if err := os.WriteFile(shaPath, []byte("whoami\n"), 0o644); err != nil {
		t.Fatalf("write pin: %v", err)
	}

	writableWant := "group/world-writable"
	if runtime.GOOS == "windows" {
		writableWant = "NTFS ACL"
	}
	tests := []struct {
		name string
		path string
		opts LoadOptions
		want string
	}{
		{
			name: "dot-dot traversal",
			path: "../" + filepath.Base(outside) + "/evil.ps1",
			opts: LoadOptions{RootDir: root},
			want: "escapes allowed root",
		},
		{
			name: "absolute outside root",
			path: outsideFile,
			opts: LoadOptions{RootDir: root},
			want: "escapes allowed root",
		},
		{
			name: "directory rejected",
			path: "dir",
			opts: LoadOptions{RootDir: root},
			want: "regular file",
		},
		{
			name: "group-writable rejected",
			path: "writable.ps1",
			opts: LoadOptions{RootDir: root},
			want: writableWant,
		},
		{
			name: "oversize rejected",
			path: "big.ps1",
			opts: LoadOptions{RootDir: root, MaxBytes: 64},
			want: "exceeds limit",
		},
		{
			name: "sha256 mismatch",
			path: "pin.ps1",
			opts: LoadOptions{RootDir: root, ExpectedSHA256: strings.Repeat("0", 64)},
			want: "SHA-256 mismatch",
		},
		{
			name: "sha256 bad length",
			path: "pin.ps1",
			opts: LoadOptions{RootDir: root, ExpectedSHA256: "deadbeef"},
			want: "invalid --script-sha256 length",
		},
	}

	if hasFileSymlink {
		tests = append(tests, struct {
			name string
			path string
			opts LoadOptions
			want string
		}{
			name: "symlink escape",
			path: "link.ps1",
			opts: LoadOptions{RootDir: root},
			want: "symlink",
		})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFile(tc.path, tc.opts)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q missing %q", err.Error(), tc.want)
			}
		})
	}
}

// --- Sanitization Tests ---

func TestSanitizeTextRejectsDangerousBytes(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{"invalid utf8", []byte{0xff, 0xfe}, "valid UTF-8"},
		{"nul byte", []byte("whoami\x00"), "control character"},
		{"escape char", []byte("echo \x1b[31mred"), "control character"},
		{"bare CR", []byte("echo ok\recho evil"), "control character"},
		{"bidi override", []byte("echo \u202Eevil"), "bidi character"},
		{"zero width space", []byte("echo \u200Bhi"), "bidi character"},
		{"mid-file BOM", []byte("echo \uFEFFhi"), "bidi character"},
		{"C1 NEL control", []byte("echo \u0085hi"), "control character"},
		{"C1 CSI escape", []byte("echo \u009B31mhi"), "control character"},
		{"line separator", []byte("echo \u2028hi"), "bidi character"},
		{"paragraph separator", []byte("echo \u2029hi"), "bidi character"},
		{"empty whitespace", []byte("  \r\n\t  "), "empty"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := SanitizeText(tc.raw)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q missing %q", err.Error(), tc.want)
			}
		})
	}
}
