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

// ConfinePath resolves rootDir (defaulting to cwd) via EvalSymlinks, verifies it is a
// directory, and confirms rawPath resolves strictly inside evalRoot without escaping via
// ".." or symlinked leaf paths. Returns the canonical root and relative path.
func ConfinePath(rootDir, rawPath, label string) (evalRoot, relPath string, err error) {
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
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("%s path %q escapes allowed root %q", label, rawPath, evalRoot)
	}
	if rel == "." {
		return "", "", fmt.Errorf("%s path %q refers to the root directory itself", label, rawPath)
	}
	return evalRoot, rel, nil
}

// RandomHex8 returns 16 lowercase hex characters from crypto/rand.
func RandomHex8() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// WriteNewFile creates a brand-new file inside root using O_EXCL, enforces owner-only
// permissions (including protected NTFS DACL on Windows) when perm&0o077 == 0, and
// calls f.Sync() before close.
func WriteNewFile(root *os.Root, name string, data []byte, perm os.FileMode) error {
	return writeNewFileFunc(root, name, os.O_WRONLY, perm, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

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
		if err := root.Rename(tmpRel, relPath); err != nil {
			_ = root.Remove(tmpRel)
			return err
		}
		return syncDir(root, dirRel)
	}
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
