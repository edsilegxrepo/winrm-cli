// Tests for self-signed X.509 client certificate generation and atomic output safety.
//
// Strategy:
//   - Parses generated PEM pairs with tls.X509KeyPair and x509.ParseCertificate to
//     verify ECDSA curves, RSA key sizes, v3 ClientAuth EKU, UPN defaults, and NotBefore backdating.
//   - Isolates file output in t.TempDir() and uses testutil helpers to assert overwrite
//     protection, symlink/directory/same-path/hardlink refusal, rollback, and permission restoration.
//   - Platform notes: Unix checks 0644/0600 modes; Windows verifies NTFS DACLs via
//     fsutil.CheckConfigFile and skips unprivileged file symlink tests gracefully.
package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/fsutil"
	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

// --- Certificate Generation Tests ---

func TestGenerateECDSACurves(t *testing.T) {
	cases := []struct {
		curve Curve
		want  elliptic.Curve
	}{
		{CurveP256, elliptic.P256()},
		{CurveP384, elliptic.P384()},
		{CurveP521, elliptic.P521()},
	}

	for _, tc := range cases {
		t.Run(string(tc.curve), func(t *testing.T) {
			cfg := Defaults()
			cfg.Subject = pkix.Name{CommonName: "test-user@example.com"}
			cfg.KeyType = KeyTypeECDSA
			cfg.Curve = tc.curve
			cfg.ValidFor = 24 * time.Hour

			certPEM, keyPEM, err := Generate(cfg)
			if err != nil {
				t.Fatalf("Generate() error = %v", err)
			}

			tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatalf("X509KeyPair() error = %v", err)
			}
			key, ok := tlsCert.PrivateKey.(*ecdsa.PrivateKey)
			if !ok {
				t.Fatalf("key type = %T, want *ecdsa.PrivateKey", tlsCert.PrivateKey)
			}
			if key.Curve != tc.want {
				t.Fatalf("curve = %v, want %v", key.Curve, tc.want)
			}

			cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
			if err != nil {
				t.Fatalf("ParseCertificate() error = %v", err)
			}
			if cert.Version != 3 {
				t.Fatalf("cert.Version = %d, want 3", cert.Version)
			}
			if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
				t.Fatalf("ExtKeyUsage = %v, want [ClientAuth]", cert.ExtKeyUsage)
			}
		})
	}
}

func TestGenerateRSASizes(t *testing.T) {
	for _, bits := range ValidRSABits {
		cfg := Defaults()
		cfg.KeyType = KeyTypeRSA
		cfg.RSABits = bits
		certPEM, keyPEM, err := Generate(cfg)
		if err != nil {
			t.Fatalf("Generate(rsa %d) error = %v", bits, err)
		}
		tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("X509KeyPair() error = %v", err)
		}
		key, ok := tlsCert.PrivateKey.(*rsa.PrivateKey)
		if !ok {
			t.Fatalf("key type = %T, want *rsa.PrivateKey", tlsCert.PrivateKey)
		}
		if key.N.BitLen() != bits {
			t.Fatalf("RSA bit length = %d, want %d", key.N.BitLen(), bits)
		}
	}
}

func TestGenerateRejectsWeakOrInvalidConfig(t *testing.T) {
	weak := Defaults()
	weak.KeyType = KeyTypeRSA
	weak.RSABits = 1024
	if _, _, err := Generate(weak); err == nil {
		t.Fatal("expected error for 1024-bit RSA key")
	}

	badType := Defaults()
	badType.KeyType = "ed448"
	if _, _, err := Generate(badType); err == nil {
		t.Fatal("expected error for unsupported key type")
	}

	badCurve := Defaults()
	badCurve.Curve = "p224"
	if _, _, err := Generate(badCurve); err == nil {
		t.Fatal("expected error for unsupported curve")
	}

	badDur := Defaults()
	badDur.ValidFor = 0
	if _, _, err := Generate(badDur); err == nil {
		t.Fatal("expected error for zero validity")
	}

	emptyCN := Defaults()
	emptyCN.Subject.CommonName = "   "
	if _, _, err := Generate(emptyCN); err == nil {
		t.Fatal("expected error for empty CN")
	}
}

// --- File Output and Safety Tests ---

func TestWriteFilesPermissionsAndOverwriteProtection(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.cer")
	keyPath := filepath.Join(dir, "priv.pem")

	certPEM, keyPEM, err := Generate(Defaults())
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}

	if err := WriteFiles(certPath, keyPath, certPEM, keyPEM, false); err != nil {
		t.Fatalf("WriteFiles() error = %v", err)
	}

	certInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("stat cert: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := certInfo.Mode().Perm(); perm != 0o644 {
			t.Fatalf("cert perm = %o, want 0644", perm)
		}
	}

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := keyInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key perm = %o, want 0600", perm)
		}
	} else {
		kf, err := os.Open(keyPath)
		if err != nil {
			t.Fatalf("open key for ACL check: %v", err)
		}
		aclErr := fsutil.CheckConfigFile(kf, keyInfo, keyPath)
		_ = kf.Close()
		if aclErr != nil {
			t.Fatalf("private key failed Windows NTFS ACL check: %v", aclErr)
		}
	}

	if err := WriteFiles(certPath, keyPath, certPEM, keyPEM, false); err == nil {
		t.Fatal("expected overwrite refusal without force")
	}
	if err := WriteFiles(certPath, keyPath, certPEM, keyPEM, true); err != nil {
		t.Fatalf("WriteFiles(force=true) error = %v", err)
	}

	// Refuse to overwrite a symlink even with force=true.
	target := filepath.Join(dir, "target.pem")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPath := filepath.Join(dir, "link.pem")
	if err := os.Symlink(target, linkPath); err != nil {
		if runtime.GOOS == "windows" && testutil.IsSymlinkPrivError(err) {
			t.Logf("skipping file symlink overwrite check on unprivileged Windows: %v", err)
		} else {
			t.Fatalf("symlink: %v", err)
		}
	} else if err := WriteFiles(certPath, linkPath, certPEM, keyPEM, true); err == nil {
		t.Fatal("expected refusal when key path is a symlink")
	}

	// Refuse to overwrite a directory when force=true.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := WriteFiles(subDir, keyPath, certPEM, keyPEM, true); err == nil {
		t.Fatal("expected refusal when cert path is a directory")
	}

	// Pre-flight failure leaves no orphaned key on disk.
	freshKey := filepath.Join(dir, "fresh.pem")
	existingCert := filepath.Join(dir, "existing.cer")
	if err := os.WriteFile(existingCert, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write existing cert: %v", err)
	}
	if err := WriteFiles(existingCert, freshKey, certPEM, keyPEM, false); err == nil {
		t.Fatal("expected failure when cert already exists")
	}
	if _, err := os.Stat(freshKey); !os.IsNotExist(err) {
		t.Fatalf("expected no orphaned key at %s, stat err=%v", freshKey, err)
	}

	// Overwrite with force=true restores owner-only permissions on key even if previous file was broadened.
	if runtime.GOOS == "windows" {
		testutil.GrantUsersReadACE(t, keyPath)
	} else if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := WriteFiles(certPath, keyPath, certPEM, keyPEM, true); err != nil {
		t.Fatalf("WriteFiles(force=true) error = %v", err)
	}
	keyInfo, err = os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key after force: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := keyInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key perm after force = %o, want 0600", perm)
		}
	} else {
		kf, err := os.Open(keyPath)
		if err != nil {
			t.Fatalf("open key after force for ACL check: %v", err)
		}
		aclErr := fsutil.CheckConfigFile(kf, keyInfo, keyPath)
		_ = kf.Close()
		if aclErr != nil {
			t.Fatalf("private key after force failed Windows NTFS ACL check: %v", aclErr)
		}
	}

	// Reject identical certificate and private key paths even with force=true.
	if err := WriteFiles(keyPath, keyPath, certPEM, keyPEM, true); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("expected same-path rejection, got %v", err)
	}
	hardLink := filepath.Join(dir, "hard.cer")
	if err := os.Link(keyPath, hardLink); err != nil {
		t.Fatalf("hardlink alias: %v", err)
	}
	if err := WriteFiles(hardLink, keyPath, certPEM, keyPEM, true); err == nil || !strings.Contains(err.Error(), "same file") {
		t.Fatalf("expected same-file hardlink rejection, got %v", err)
	}
}

// --- Defaults and Helper Tests ---

func TestDefaultsUPNAndNotBeforeBackdate(t *testing.T) {
	cfg := Defaults()
	if !strings.Contains(cfg.Subject.CommonName, "@") {
		t.Fatalf("default CN %q should use UPN format (user@host)", cfg.Subject.CommonName)
	}
	base := time.Now().Truncate(time.Second)
	cfg.ValidFrom = base
	certPEM, keyPEM, err := Generate(cfg)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if !cert.NotBefore.Before(base.Add(-4 * time.Minute)) {
		t.Fatalf("expected NotBefore backdated ~5m before %v, got %v", base, cert.NotBefore)
	}
}

func TestGenerateAllKeyTypesAndCurvesAndRemoveScoped(t *testing.T) {
	cases := []struct {
		name string
		kt   KeyType
		c    Curve
		bits int
	}{
		{"ecdsa-p384", KeyTypeECDSA, CurveP384, 0},
		{"ecdsa-p521", KeyTypeECDSA, CurveP521, 0},
		{"rsa-2048", KeyTypeRSA, "", 2048},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.KeyType = tc.kt
			cfg.Curve = tc.c
			cfg.RSABits = tc.bits
			certPEM, keyPEM, err := Generate(cfg)
			if err != nil {
				t.Fatalf("Generate(%s): %v", tc.name, err)
			}
			if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
				t.Fatalf("X509KeyPair(%s): %v", tc.name, err)
			}
		})
	}

	// Verify removeScoped deletes an existing file without touching siblings.
	dir := t.TempDir()
	target := filepath.Join(dir, "tmp.pem")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := removeScoped(target); err != nil {
		t.Fatalf("removeScoped: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected removeScoped to remove %s, err=%v", target, err)
	}
}
