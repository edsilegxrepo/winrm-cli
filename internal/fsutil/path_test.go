// Tests for path confinement, random temp suffix generation, and os.Root atomic writes.
//
// Strategy:
//   - Isolates filesystem operations in t.TempDir() opened via os.OpenRoot.
//   - Verifies traversal, absolute escape, root-self, NUL byte, non-dir root, and
//     symlinked-root / symlinked-leaf handling in ConfinePath.
//   - Verifies O_EXCL overwrite protection, force-replace atomicity, nested subdirs,
//     hard-link no-overwrite commits, and temp-file rollback on write/rename failures.
//   - Platform notes: POSIX mode assertions and symlink creation tests are skipped on Windows.
package fsutil

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// --- Path Confinement Tests ---

func TestConfinePath(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "root")
	if err := os.MkdirAll(filepath.Join(realRoot, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	evalRealRoot, err := filepath.EvalSymlinks(realRoot)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}

	// Relative path inside root.
	gotRoot, gotRel, err := ConfinePath(realRoot, filepath.Join("sub", "a.txt"), "test")
	if err != nil {
		t.Fatalf("relative inside root failed: %v", err)
	}
	if gotRoot != evalRealRoot || gotRel != filepath.Join("sub", "a.txt") {
		t.Fatalf("got (%q, %q), want (%q, %q)", gotRoot, gotRel, evalRealRoot, filepath.Join("sub", "a.txt"))
	}

	// Absolute path inside root.
	absInside := filepath.Join(realRoot, "sub", "b.txt")
	gotRoot, gotRel, err = ConfinePath(realRoot, absInside, "test")
	if err != nil {
		t.Fatalf("abs inside root failed: %v", err)
	}
	if gotRoot != evalRealRoot || gotRel != filepath.Join("sub", "b.txt") {
		t.Fatalf("got (%q, %q), want (%q, %q)", gotRoot, gotRel, evalRealRoot, filepath.Join("sub", "b.txt"))
	}

	// Traversal, absolute escape, root itself, and NUL byte must be rejected.
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"traversal", filepath.Join("..", "escape.txt"), "escapes allowed root"},
		{"abs-escape", filepath.Join(base, "outside.txt"), "escapes allowed root"},
		{"root-self", ".", "root directory itself"},
		{"nul-byte", "a\x00b.txt", "NUL byte"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ConfinePath(realRoot, tc.raw, "test"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ConfinePath(%q): got err=%v, want substring %q", tc.raw, err, tc.want)
			}
		})
	}

	// Root pointing to a regular file must be rejected.
	regFile := filepath.Join(base, "notadir.txt")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regFile: %v", err)
	}
	if _, _, err := ConfinePath(regFile, "a.txt", "test"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected non-dir error, got %v", err)
	}

	// Symlinked root resolves to canonical target; symlinked leaf preserves leaf name.
	if runtime.GOOS != "windows" {
		linkRoot := filepath.Join(base, "linkroot")
		if err := os.Symlink(realRoot, linkRoot); err != nil {
			t.Fatalf("symlink root: %v", err)
		}
		gotRoot, gotRel, err := ConfinePath(linkRoot, "a.txt", "test")
		if err != nil {
			t.Fatalf("symlinked root failed: %v", err)
		}
		if gotRoot != evalRealRoot || gotRel != "a.txt" {
			t.Fatalf("symlinked root got (%q, %q), want (%q, %q)", gotRoot, gotRel, evalRealRoot, "a.txt")
		}

		outside := filepath.Join(base, "outside.txt")
		if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
			t.Fatalf("write outside: %v", err)
		}
		leafLink := filepath.Join(realRoot, "leaf.txt")
		if err := os.Symlink(outside, leafLink); err != nil {
			t.Fatalf("symlink leaf: %v", err)
		}
		_, gotRel, err = ConfinePath(realRoot, leafLink, "test")
		if err != nil {
			t.Fatalf("symlinked leaf should return leaf rel for root.Lstat rejection: %v", err)
		}
		if gotRel != "leaf.txt" {
			t.Fatalf("expected leaf name \"leaf.txt\", got %q", gotRel)
		}
	}

	// Empty root defaults to current working directory.
	t.Chdir(realRoot)
	gotRoot, gotRel, err = ConfinePath("", "local.txt", "test")
	if err != nil {
		t.Fatalf("empty root failed: %v", err)
	}
	if gotRoot != evalRealRoot || gotRel != "local.txt" {
		t.Fatalf("empty root got (%q, %q), want (%q, %q)", gotRoot, gotRel, evalRealRoot, "local.txt")
	}
}

// --- Random Naming Tests ---

func TestRandomHex8(t *testing.T) {
	a, err := RandomHex8()
	if err != nil {
		t.Fatalf("RandomHex8: %v", err)
	}
	b, err := RandomHex8()
	if err != nil {
		t.Fatalf("RandomHex8 second: %v", err)
	}
	if len(a) != 16 || a != strings.ToLower(a) {
		t.Fatalf("unexpected format: %q", a)
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatalf("invalid hex %q: %v", a, err)
	}
	if a == b {
		t.Fatalf("expected distinct random values, both were %q", a)
	}
}

// --- Atomic Write and Rollback Tests ---

func TestWriteNewFileAndAtomicScoped(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	payload := []byte("secret-bytes")
	if err := WriteNewFile(root, "private.key", payload, 0o600); err != nil {
		t.Fatalf("WriteNewFile(0600): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "private.key"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("content mismatch: got %q, want %q", got, payload)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "private.key"))
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600, got %04o", info.Mode().Perm())
		}
	}

	// O_EXCL must reject overwriting an existing file.
	if err := WriteNewFile(root, "private.key", []byte("other"), 0o600); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists error, got %v", err)
	}

	// Non-private perm applies Chmod branch.
	if err := WriteNewFile(root, "public.crt", []byte("cert"), 0o644); err != nil {
		t.Fatalf("WriteNewFile(0644): %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "public.crt"))
		if err != nil {
			t.Fatalf("Stat public.crt: %v", err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("expected mode 0644, got %04o", info.Mode().Perm())
		}
	}

	// WriteAtomicScoped with force=false must fail on existing file.
	if err := WriteAtomicScoped(root, "private.key", []byte("v2"), 0o600, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("WriteAtomicScoped(force=false): got %v", err)
	}

	// WriteAtomicScoped with force=true replaces file cleanly without leftover temp siblings.
	updated := []byte("updated-secret")
	if err := WriteAtomicScoped(root, "private.key", updated, 0o600, true); err != nil {
		t.Fatalf("WriteAtomicScoped(force=true): %v", err)
	}
	got, err = os.ReadFile(filepath.Join(dir, "private.key"))
	if err != nil {
		t.Fatalf("ReadFile updated: %v", err)
	}
	if !bytes.Equal(got, updated) {
		t.Fatalf("updated mismatch: got %q, want %q", got, updated)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}
}

func TestWriteNewFileRollbackRemovesPartialOnError(t *testing.T) {
	// Ensure WriteAtomicScoped cleans up temp file when rename target is an existing directory.
	dir := t.TempDir()
	subDir := filepath.Join(dir, "dest")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir dest: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	if err := WriteAtomicScoped(root, "dest", []byte("data"), 0o600, true); err == nil {
		t.Fatal("expected rename-over-directory error")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file after failed rename: %s", e.Name())
		}
	}
}

func TestWriteAtomicScopedNestedSubdir(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	rel := filepath.Join("sub", "nested.txt")
	if err := WriteAtomicScoped(root, rel, []byte("nested-v1"), 0o600, false); err != nil {
		t.Fatalf("WriteAtomicScoped(nested, force=false): %v", err)
	}
	if err := WriteAtomicScoped(root, rel, []byte("nested-v2"), 0o600, true); err != nil {
		t.Fatalf("WriteAtomicScoped(nested, force=true): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil || string(got) != "nested-v2" {
		t.Fatalf("nested content mismatch: got %q (%v)", got, err)
	}
}

func TestStreamAtomicScopedForceFalseAndRollback(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// force=false succeeds via hard link and leaves no temp file.
	if err := StreamAtomicScoped(root, "new.bin", 0o600, false, func(f *os.File) error {
		_, werr := f.Write([]byte("atomic-link"))
		return werr
	}); err != nil {
		t.Fatalf("StreamAtomicScoped(force=false): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "new.bin"))
	if err != nil || string(got) != "atomic-link" {
		t.Fatalf("content mismatch: %q (%v)", got, err)
	}

	// force=false refuses to overwrite existing file and cleans up temp sibling.
	if err := StreamAtomicScoped(root, "new.bin", 0o600, false, func(f *os.File) error {
		_, werr := f.Write([]byte("overwrite"))
		return werr
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists error, got %v", err)
	}

	// force=true with writeFn error leaves existing file untouched and removes temp file.
	if err := StreamAtomicScoped(root, "new.bin", 0o600, true, func(f *os.File) error {
		_, _ = f.Write([]byte("partial"))
		return os.ErrPermission
	}); err == nil {
		t.Fatal("expected writeFn error")
	}
	got, err = os.ReadFile(filepath.Join(dir, "new.bin"))
	if err != nil || string(got) != "atomic-link" {
		t.Fatalf("original file should be preserved, got %q (%v)", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}

	// Missing root and abs path with missing parent inside root.
	if _, _, err := ConfinePath(filepath.Join(dir, "nope"), "a.txt", "test"); err == nil {
		t.Fatal("expected missing root error")
	}
	absMissingParent := filepath.Join(dir, "newsub", "file.txt")
	if _, rel, err := ConfinePath(dir, absMissingParent, "test"); err != nil || rel != filepath.Join("newsub", "file.txt") {
		t.Fatalf("abs missing parent: rel=%q err=%v", rel, err)
	}
}
