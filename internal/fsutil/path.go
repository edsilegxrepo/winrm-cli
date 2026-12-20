// Package fsutil provides cross-platform filesystem confinement, durability, and
// permission enforcement helpers for reading untrusted scripts/configs and writing
// sensitive files safely.
//
// Core components:
//   - ConfinePath: canonicalizes a root directory and ensures candidate paths stay
//     strictly inside it without resolving leaf symlinks.
//   - WriteNewFile, WriteAtomicScoped, StreamAtomicScoped: os.Root-scoped atomic
//     writers with owner-only permission hardening, fsync durability, and rollback.
//   - CheckConfig*/CheckScript*/RestrictPrivateFile (perm_unix.go, perm_windows.go):
//     POSIX mode checks on Unix and handle-based NTFS DACL inspection/hardening on Windows.
//   - syncDir (sync_unix.go, sync_windows.go): parent directory fsync after atomic commits.
//
// Data flow: callers confine paths with ConfinePath, open the returned evalRoot via
// os.OpenRoot, validate existing files via pre-open/post-open checks, or persist new
// files via WriteNewFile/WriteAtomicScoped/StreamAtomicScoped.
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// --- Path Confinement ---

// ConfinePath resolves rootDir (defaulting to cwd) via EvalSymlinks, verifies it is a
// directory, and confirms rawPath resolves strictly inside evalRoot without escaping via
// ".." or symlinked leaf paths. Returns the canonical root and relative path.
func ConfinePath(rootDir, rawPath, label string) (evalRoot, relPath string, err error) {
	// Reject embedded NUL bytes before passing paths to OS calls.
	if strings.ContainsRune(rawPath, '\x00') {
		return "", "", fmt.Errorf("%s path contains NUL byte", label)
	}
	if rootDir == "" {
		rootDir, err = os.Getwd()
		if err != nil {
			return "", "", fmt.Errorf("determine working directory: %w", err)
		}
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve %s root %q: %w", label, rootDir, err)
	}
	evalRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", "", fmt.Errorf("resolve %s root symlinks %q: %w", label, absRoot, err)
	}
	rootInfo, err := os.Stat(evalRoot)
	if err != nil {
		return "", "", fmt.Errorf("stat %s root %q: %w", label, evalRoot, err)
	}
	if !rootInfo.IsDir() {
		return "", "", fmt.Errorf("%s root %q is not a directory", label, evalRoot)
	}

	var candidate string
	if filepath.IsAbs(rawPath) {
		cleaned := filepath.Clean(rawPath)
		// Resolve symlinks on the parent directory (never the leaf filename) so
		// symlinked leaf files are still rejected by root.Lstat.
		if evalDir, derr := filepath.EvalSymlinks(filepath.Dir(cleaned)); derr == nil {
			candidate = filepath.Join(evalDir, filepath.Base(cleaned))
		} else {
			candidate = cleaned
		}
	} else {
		candidate = filepath.Clean(filepath.Join(evalRoot, rawPath))
	}

	rel, err := filepath.Rel(evalRoot, candidate)
	if err != nil {
		return "", "", fmt.Errorf("compute relative path for %q: %w", rawPath, err)
	}
	// Reject escaping segments (".."), foreign absolute results, and the root itself.
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("%s path %q escapes allowed root %q", label, rawPath, evalRoot)
	}
	if rel == "." {
		return "", "", fmt.Errorf("%s path %q refers to the root directory itself", label, rawPath)
	}
	return evalRoot, rel, nil
}

// --- Random Naming ---

// RandomHex8 returns 16 lowercase hex characters from crypto/rand.
func RandomHex8() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// --- Scoped Atomic Writes ---

// WriteNewFile creates a brand-new file inside root using O_EXCL, enforces owner-only
// permissions (including protected NTFS DACL on Windows) when perm&0o077 == 0, and
// calls f.Sync() before close.
func WriteNewFile(root *os.Root, name string, data []byte, perm os.FileMode) error {
	return writeNewFileFunc(root, name, os.O_WRONLY, perm, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

// writeNewFileFunc opens name inside root with O_CREATE|O_EXCL, applies permission
// hardening before writing any payload bytes, calls writeFn, syncs, and closes.
// If any step fails before commit completes, the deferred cleanup closes the handle
// and removes the partial file from root.
func writeNewFileFunc(root *os.Root, name string, access int, perm os.FileMode, writeFn func(*os.File) error) error {
	f, err := root.OpenFile(name, access|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("file %q already exists (pass --force to overwrite)", name)
		}
		return err
	}
	closed := false
	committed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if !committed {
			_ = root.Remove(name)
		}
	}()

	// Enforce restrictive owner-only ACL/mode before writing sensitive bytes.
	if perm&0o077 == 0 {
		if err := RestrictPrivateFile(f); err != nil {
			return err
		}
	} else if err := f.Chmod(perm); err != nil {
		return err
	}
	if err := writeFn(f); err != nil {
		return err
	}
	// Flush file data/metadata to stable storage before closing and committing.
	if err := f.Sync(); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	committed = true
	return nil
}

// WriteAtomicScoped writes data to relPath inside root with fsync durability. When force
// is false it uses O_EXCL directly; when force is true it writes to a random temp sibling
// and renames, then syncs the parent directory on Unix.
func WriteAtomicScoped(root *os.Root, relPath string, data []byte, perm os.FileMode, force bool) error {
	dirRel := filepath.Dir(relPath)
	if !force {
		if err := WriteNewFile(root, relPath, data, perm); err != nil {
			return err
		}
		return syncDir(root, dirRel)
	}
	return StreamAtomicScoped(root, relPath, perm, true, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

// StreamAtomicScoped streams content into a random temp sibling inside root, enforces perm,
// syncs and closes the temp file, and atomically commits it to relPath (removing the temp
// file on any error). When force is false it uses a hard link for atomic no-overwrite semantics.
func StreamAtomicScoped(root *os.Root, relPath string, perm os.FileMode, force bool, writeFn func(*os.File) error) error {
	dirRel := filepath.Dir(relPath)
	suffix, err := RandomHex8()
	if err != nil {
		return err
	}
	tmpRel := filepath.Join(dirRel, "."+filepath.Base(relPath)+".tmp-"+suffix)
	if err := writeNewFileFunc(root, tmpRel, os.O_RDWR, perm, writeFn); err != nil {
		return err
	}
	if force {
		// Atomic replace within the same directory inside os.Root.
		if err := root.Rename(tmpRel, relPath); err != nil {
			_ = root.Remove(tmpRel)
			return err
		}
		return syncDir(root, dirRel)
	}
	// Hard-link commit guarantees atomic no-overwrite semantics even if relPath races.
	if err := root.Link(tmpRel, relPath); err != nil {
		_ = root.Remove(tmpRel)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("file %q already exists (pass --force to overwrite)", relPath)
		}
		return err
	}
	_ = root.Remove(tmpRel)
	return syncDir(root, dirRel)
}
