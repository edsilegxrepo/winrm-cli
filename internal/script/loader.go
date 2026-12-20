// Package script loads, verifies, sanitizes, parses, and executes local PowerShell
// and batch script files over WinRM.
//
// Core components:
//   - LoadPSFile / LoadFile: os.Root-confined readers enforcing regular-file checks,
//     POSIX/NTFS write restrictions, size limits, and optional constant-time SHA-256 pinning.
//   - SanitizeText: strips an optional UTF-8 BOM, normalizes CRLF to LF, and rejects
//     invalid UTF-8, dangerous control characters, and Unicode bidi/formatting runes.
//   - ParseCommands / RunBatch / RunBatchWithOptions (batch.go): parses sanitized batch
//     text into bounded commands and executes them sequentially over a WinRM shell.
//
// Data flow: local script path -> fsutil.ConfinePath + os.OpenRoot -> metadata/ACL checks
// -> bounded read -> SHA-256 verification -> SanitizeText -> LoadedFile (and optionally
// ParseCommands -> RunBatchWithOptions).
package script

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/edsilegxrepo/winrm-cli/internal/fsutil"
)

// --- Script Limits and Types ---

const (
	// MaxPSFileBytes caps local PowerShell script size (respecting WinRM envelope/argv limits).
	MaxPSFileBytes = 512 * 1024
	// MaxBatchFileBytes caps local batch script file size.
	MaxBatchFileBytes = 1024 * 1024
)

// LoadedFile holds verified, sanitized script contents and its raw SHA-256 hex digest.
type LoadedFile struct {
	Path    string
	Content string
	SHA256  string
}

// LoadOptions configures strict os.Root loading and sanitization.
type LoadOptions struct {
	RootDir        string
	ExpectedSHA256 string
	MaxBytes       int64
}

// --- Confined Script Loading ---

// LoadPSFile reads and sanitizes a PowerShell script strictly confined under opts.RootDir.
func LoadPSFile(path string, opts LoadOptions) (LoadedFile, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = MaxPSFileBytes
	}
	return LoadFile(path, opts)
}

// LoadFile enforces path confinement via os.Root, regular-file & permission checks,
// size cap, optional constant-time SHA-256 pin verification, strict UTF-8 validation,
// and control/bidi-override character rejection.
func LoadFile(path string, opts LoadOptions) (LoadedFile, error) {
	if strings.TrimSpace(path) == "" {
		return LoadedFile{}, errors.New("script path must not be empty")
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = MaxBatchFileBytes
	}

	evalRoot, relPath, err := fsutil.ConfinePath(opts.RootDir, path, "script")
	if err != nil {
		return LoadedFile{}, err
	}

	root, err := os.OpenRoot(evalRoot)
	if err != nil {
		return LoadedFile{}, fmt.Errorf("open script root %q: %w", evalRoot, err)
	}
	defer func() { _ = root.Close() }()

	// Check Lstat inside os.Root to reject symlinks, directories, FIFOs, sockets, and devices.
	linfo, err := root.Lstat(relPath)
	if err != nil {
		return LoadedFile{}, fmt.Errorf("stat script %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return LoadedFile{}, fmt.Errorf("refusing symlink script %q", path)
	}
	if !linfo.Mode().IsRegular() {
		return LoadedFile{}, fmt.Errorf("script %q must be a regular file", path)
	}
	if err := fsutil.CheckScriptPreOpen(linfo, path); err != nil {
		return LoadedFile{}, err
	}
	if linfo.Size() > opts.MaxBytes {
		return LoadedFile{}, fmt.Errorf("script %q size %d bytes exceeds limit of %d bytes", path, linfo.Size(), opts.MaxBytes)
	}

	f, err := root.Open(relPath)
	if err != nil {
		return LoadedFile{}, fmt.Errorf("open script %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	// Re-verify opened fd metadata to close any TOCTOU window.
	finfo, err := f.Stat()
	if err != nil {
		return LoadedFile{}, fmt.Errorf("stat opened script %q: %w", path, err)
	}
	if !finfo.Mode().IsRegular() {
		return LoadedFile{}, fmt.Errorf("script %q failed security checks after open", path)
	}
	if err := fsutil.CheckScriptFile(f, finfo, path); err != nil {
		return LoadedFile{}, err
	}

	// Read at most MaxBytes+1 so files that grow after Stat are still rejected.
	raw, err := io.ReadAll(io.LimitReader(f, opts.MaxBytes+1))
	if err != nil {
		return LoadedFile{}, fmt.Errorf("read script %q: %w", path, err)
	}
	if int64(len(raw)) > opts.MaxBytes {
		return LoadedFile{}, fmt.Errorf("script %q exceeds size limit of %d bytes", path, opts.MaxBytes)
	}

	digest := sha256.Sum256(raw)
	actualHex := hex.EncodeToString(digest[:])
	// Compare pinned SHA-256 in constant time against the raw (pre-sanitized) file bytes.
	if opts.ExpectedSHA256 != "" {
		want := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
		if len(want) != sha256.Size*2 {
			return LoadedFile{}, fmt.Errorf("invalid --script-sha256 length %d (expected %d hex chars)", len(want), sha256.Size*2)
		}
		if subtle.ConstantTimeCompare([]byte(actualHex), []byte(want)) != 1 {
			return LoadedFile{}, fmt.Errorf("script %q SHA-256 mismatch: got %s, want %s", path, actualHex, want)
		}
	}

	content, err := SanitizeText(raw)
	if err != nil {
		return LoadedFile{}, fmt.Errorf("sanitize script %q: %w", path, err)
	}

	return LoadedFile{
		Path:    filepath.Join(evalRoot, relPath),
		Content: content,
		SHA256:  actualHex,
	}, nil
}

// --- Text Sanitization ---

// SanitizeText validates UTF-8, strips an optional leading BOM, normalizes CRLF to LF,
// rejects NUL / unsafe ASCII control chars / Unicode bidi-override & zero-width chars,
// and ensures the resulting content is non-empty.
func SanitizeText(raw []byte) (string, error) {
	// Strip optional leading UTF-8 BOM explicitly.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	if !utf8.Valid(raw) {
		return "", errors.New("script is not valid UTF-8")
	}

	text := string(raw)
	text = strings.ReplaceAll(text, "\r\n", "\n")

	for idx, r := range text {
		// Allow LF and horizontal tab; reject bare CR and all other C0/DEL/C1 controls.
		if r == '\n' || r == '\t' {
			continue
		}
		if r == 0 || (r >= 0x01 && r <= 0x08) || (r >= 0x0B && r <= 0x1F) || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			return "", fmt.Errorf("disallowed control character U+%04X at byte offset %d", r, idx)
		}
		if isDangerousUnicodeFormat(r) {
			return "", fmt.Errorf("disallowed Unicode formatting/bidi character U+%04X at byte offset %d", r, idx)
		}
	}

	if strings.TrimSpace(text) == "" {
		return "", errors.New("script content is empty")
	}
	return text, nil
}

// isDangerousUnicodeFormat reports invisible, line-break, BOM, or bidirectional
// formatting runes that can obscure reviewed script content (Trojan Source attacks).
func isDangerousUnicodeFormat(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) || // zero-width & LRM/RLM
		(r >= 0x2028 && r <= 0x2029) || // line & paragraph separators
		(r >= 0x202A && r <= 0x202E) || // bidi embedding/override
		(r >= 0x2060 && r <= 0x2069) || // word joiner & bidi isolates
		r == 0xFEFF // mid-file BOM / ZWNBSP
}
