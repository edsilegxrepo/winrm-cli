//go:build !windows

// Tests for Unix POSIX config/script permission checks and RestrictPrivateFile.
//
// Strategy:
//   - Uses t.TempDir() with explicit os.Chmod(0o666) to bypass process umask.
//   - Verifies both pre-open and post-open checks accept 0600, reject overly open
//     modes (0077 for configs, 0022 for scripts), and that RestrictPrivateFile tightens to 0600.
//   - Platform notes: compiled and run on non-Windows targets only.
package fsutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- Unix Permission Check Tests ---

func TestUnixPermissionChecksAndRestrict(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	f, err := os.Open(cfgPath)
	if err != nil {
		t.Fatalf("open cfg: %v", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat cfg: %v", err)
	}
	if err := CheckConfigPreOpen(info, cfgPath); err != nil {
		t.Fatalf("CheckConfigPreOpen(0600): %v", err)
	}
	if err := CheckConfigFile(f, info, cfgPath); err != nil {
		t.Fatalf("CheckConfigFile(0600): %v", err)
	}
	if err := CheckScriptPreOpen(info, cfgPath); err != nil {
		t.Fatalf("CheckScriptPreOpen(0600): %v", err)
	}
	if err := CheckScriptFile(f, info, cfgPath); err != nil {
		t.Fatalf("CheckScriptFile(0600): %v", err)
	}

	// Open permissions must be rejected for both config (0077) and script (0022).
	openPath := filepath.Join(dir, "open.txt")
	if err := os.WriteFile(openPath, []byte("x"), 0o666); err != nil {
		t.Fatalf("write open: %v", err)
	}
	// Ensure exact mode despite process umask.
	if err := os.Chmod(openPath, 0o666); err != nil {
		t.Fatalf("chmod open: %v", err)
	}
	of, err := os.OpenFile(openPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open open.txt: %v", err)
	}
	defer func() { _ = of.Close() }()
	oinfo, err := of.Stat()
	if err != nil {
		t.Fatalf("stat open: %v", err)
	}
	if err := CheckConfigPreOpen(oinfo, openPath); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("CheckConfigPreOpen(0666): got %v", err)
	}
	if err := CheckConfigFile(of, oinfo, openPath); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("CheckConfigFile(0666): got %v", err)
	}
	if err := CheckScriptPreOpen(oinfo, openPath); err == nil || !strings.Contains(err.Error(), "go-w") {
		t.Fatalf("CheckScriptPreOpen(0666): got %v", err)
	}
	if err := CheckScriptFile(of, oinfo, openPath); err == nil || !strings.Contains(err.Error(), "go-w") {
		t.Fatalf("CheckScriptFile(0666): got %v", err)
	}

	// RestrictPrivateFile tightens 0666 down to 0600.
	if err := RestrictPrivateFile(of); err != nil {
		t.Fatalf("RestrictPrivateFile: %v", err)
	}
	rinfo, err := of.Stat()
	if err != nil {
		t.Fatalf("stat after restrict: %v", err)
	}
	if rinfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 after RestrictPrivateFile, got %04o", rinfo.Mode().Perm())
	}
}
