// Package certgen generates self-signed X.509 client certificates suitable for
// Windows WS-Man certificate mapping and writes them to disk with atomic,
// symlink-safe, owner-only permission hardening.
//
// Core components:
//   - Config / Defaults / Validate: enforces approved key algorithms (ECDSA P-256/
//     P-384/P-521, RSA 2048/4096), positive validity, and non-empty UPN CommonName.
//   - Generate: produces a self-signed v3 certificate with ExtKeyUsageClientAuth
//     and Microsoft's szOID_NT_PRINCIPAL_NAME SAN extension in PEM format.
//   - WriteFiles: pre-flights both output targets, rejects identical paths/hard links,
//     and writes private key (0600 / protected NTFS DACL) and cert (0644) atomically
//     via os.Root and fsutil.WriteAtomicScoped.
//
// Data flow: callers build or customize Defaults(), call Generate(cfg) to obtain
// PEM-encoded cert/key bytes in memory, then persist them with WriteFiles.
package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/fsutil"
)

// --- Key and Certificate Configuration ---

// KeyType identifies the asymmetric key algorithm used for client certificate generation.
type KeyType string

const (
	KeyTypeECDSA KeyType = "ecdsa"
	KeyTypeRSA   KeyType = "rsa"
)

// ValidKeyTypes lists accepted client certificate key algorithms.
var ValidKeyTypes = []KeyType{KeyTypeECDSA, KeyTypeRSA}

// Curve identifies the elliptic curve used for ECDSA certificates.
type Curve string

const (
	CurveP256 Curve = "p256"
	CurveP384 Curve = "p384"
	CurveP521 Curve = "p521"
)

// ValidCurves lists accepted ECDSA curves.
var ValidCurves = []Curve{CurveP256, CurveP384, CurveP521}

// ValidRSABits lists accepted RSA key sizes (weak 512/1024-bit keys are disallowed).
var ValidRSABits = []int{2048, 4096}

// Config configures self-signed X.509 client certificate generation.
type Config struct {
	Subject   pkix.Name
	ValidFrom time.Time
	ValidFor  time.Duration
	KeyType   KeyType
	Curve     Curve
	RSABits   int
}

// Defaults returns secure certificate generation defaults (ECDSA P-256, 1 year validity).
// CommonName uses UPN format (user@host) as required by Windows WS-Man client cert mapping.
func Defaults() Config {
	return Config{
		Subject:   pkix.Name{CommonName: "winrmtest@example.com"},
		ValidFrom: time.Now(),
		ValidFor:  365 * 24 * time.Hour,
		KeyType:   KeyTypeECDSA,
		Curve:     CurveP256,
		RSABits:   2048,
	}
}

// --- UPN SAN Extension Encoding ---

type otherName struct {
	A string `asn1:"utf8"`
}

type generalName struct {
	OID       asn1.ObjectIdentifier
	OtherName otherName `asn1:"tag:0"`
}

type generalNames struct {
	GeneralName generalName `asn1:"tag:0"`
}

var (
	// szOID_NT_PRINCIPAL_NAME: 1.3.6.1.4.1.311.20.2.3
	oidNTPrincipalName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	// subjectAltName: 2.5.29.17
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// upnExtensionValue ASN.1-encodes Subject.CommonName as a Subject Alternative Name
// otherName entry using szOID_NT_PRINCIPAL_NAME for Windows WS-Man client mapping.
func upnExtensionValue(subject pkix.Name) ([]byte, error) {
	return asn1.Marshal(generalNames{
		GeneralName: generalName{
			OID:       oidNTPrincipalName,
			OtherName: otherName{A: subject.CommonName},
		},
	})
}

// Validate checks certificate generation settings.
func (c Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.Subject.CommonName) == "" {
		errs = append(errs, errors.New("--cn must not be empty"))
	}
	if !slices.Contains(ValidKeyTypes, c.KeyType) {
		errs = append(errs, fmt.Errorf("unsupported --key-type %q (valid: ecdsa, rsa)", c.KeyType))
	}
	if c.KeyType == KeyTypeECDSA && !slices.Contains(ValidCurves, c.Curve) {
		errs = append(errs, fmt.Errorf("unsupported --curve %q (valid: p256, p384, p521)", c.Curve))
	}
	if c.KeyType == KeyTypeRSA && !slices.Contains(ValidRSABits, c.RSABits) {
		errs = append(errs, fmt.Errorf("unsupported --rsa-bits %d (valid: 2048, 4096)", c.RSABits))
	}
	if c.ValidFor <= 0 {
		errs = append(errs, fmt.Errorf("--valid-for must be positive, got %s", c.ValidFor))
	}
	return errors.Join(errs...)
}

// --- Key and Certificate Generation ---

// Generate creates a self-signed X.509 client certificate and private key in PEM format.
func Generate(cfg Config) (certPEM, keyPEM []byte, err error) {
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}

	validFrom := cfg.ValidFrom
	if validFrom.IsZero() {
		validFrom = time.Now()
	}
	// Backdate NotBefore slightly to tolerate minor NTP clock skew between hosts.
	notBefore := validFrom.Add(-5 * time.Minute)
	notAfter := validFrom.Add(cfg.ValidFor)

	var (
		privKey  any
		pubKey   any
		keyUsage x509.KeyUsage
	)

	switch cfg.KeyType {
	case KeyTypeECDSA:
		k, err := generateECDSA(cfg.Curve)
		if err != nil {
			return nil, nil, fmt.Errorf("generate ECDSA private key: %w", err)
		}
		privKey = k
		pubKey = k.Public()
		keyUsage = x509.KeyUsageDigitalSignature
	case KeyTypeRSA:
		k, err := rsa.GenerateKey(rand.Reader, cfg.RSABits)
		if err != nil {
			return nil, nil, fmt.Errorf("generate RSA private key: %w", err)
		}
		privKey = k
		pubKey = k.Public()
		keyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}

	sanValue, err := upnExtensionValue(cfg.Subject)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal UPN SAN extension: %w", err)
	}

	// Use a random 160-bit serial number per RFC 5280 collision-resistance guidance.
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 8*20)
	serialNum, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("generate certificate serial number: %w", err)
	}

	tmpl := x509.Certificate{
		SerialNumber: serialNum,
		Subject:      cfg.Subject,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     keyUsage,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{
			{
				Id:       oidSubjectAltName,
				Critical: false,
				Value:    sanValue,
			},
		},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pubKey, privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create X.509 certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	})

	keyPEM, err = marshalPrivateKeyPEM(privKey)
	if err != nil {
		return nil, nil, err
	}

	return certPEM, keyPEM, nil
}

// generateECDSA creates an ECDSA private key on the requested NIST curve.
func generateECDSA(curve Curve) (*ecdsa.PrivateKey, error) {
	switch curve {
	case CurveP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case CurveP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case CurveP521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		return nil, fmt.Errorf("unsupported curve %q", curve)
	}
}

// marshalPrivateKeyPEM encodes an RSA (PKCS#1) or ECDSA (SEC 1) private key as PEM.
func marshalPrivateKeyPEM(key any) ([]byte, error) {
	var block *pem.Block
	switch k := key.(type) {
	case *rsa.PrivateKey:
		block = &pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k),
		}
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("marshal ECDSA private key: %w", err)
		}
		block = &pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: der,
		}
	default:
		return nil, fmt.Errorf("unsupported private key type %T", key)
	}
	return pem.EncodeToMemory(block), nil
}

// --- Scoped Atomic Output ---

// WriteFiles writes the private key (0600) and certificate (0644) atomically inside
// os.Root to prevent symlink escapes and mode-race windows. When force is false it
// refuses to overwrite existing files and removes the newly created key if writing
// the certificate fails.
func WriteFiles(certPath, keyPath string, certPEM, keyPEM []byte, force bool) error {
	if certPath == "" || keyPath == "" {
		return errors.New("both certificate and key output paths are required")
	}
	if err := rejectSamePath(certPath, keyPath); err != nil {
		return err
	}

	// Pre-flight both targets before mutating disk so partial writes are avoided.
	if err := checkTarget(certPath, force); err != nil {
		return fmt.Errorf("certificate path: %w", err)
	}
	if err := checkTarget(keyPath, force); err != nil {
		return fmt.Errorf("private key path: %w", err)
	}

	if err := writeAtomicScoped(keyPath, keyPEM, 0o600, force); err != nil {
		return fmt.Errorf("write private key %q: %w", keyPath, err)
	}
	if err := writeAtomicScoped(certPath, certPEM, 0o644, force); err != nil {
		if !force {
			_ = removeScoped(keyPath)
		}
		return fmt.Errorf("write certificate %q: %w", certPath, err)
	}
	return nil
}

// rejectSamePath ensures certPath and keyPath do not point to the same cleaned path
// (case-insensitive on Windows) or existing inode/file (e.g., via hard link).
func rejectSamePath(certPath, keyPath string) error {
	absCert, err := filepath.Abs(certPath)
	if err != nil {
		return fmt.Errorf("resolve certificate path: %w", err)
	}
	absKey, err := filepath.Abs(keyPath)
	if err != nil {
		return fmt.Errorf("resolve private key path: %w", err)
	}
	cleanCert := filepath.Clean(absCert)
	cleanKey := filepath.Clean(absKey)
	samePath := cleanCert == cleanKey
	if runtime.GOOS == "windows" {
		samePath = strings.EqualFold(cleanCert, cleanKey)
	}
	if samePath {
		return fmt.Errorf("certificate and private key output paths must differ (both resolve to %q)", cleanCert)
	}
	cinfo, cerr := os.Stat(absCert)
	kinfo, kerr := os.Stat(absKey)
	if cerr == nil && kerr == nil && os.SameFile(cinfo, kinfo) {
		return fmt.Errorf("certificate path %q and private key path %q refer to the same file", certPath, keyPath)
	}
	return nil
}

// checkTarget verifies via os.Root.Lstat that an existing target is a regular file
// (not a symlink or directory) and enforces no-overwrite when force is false.
func checkTarget(path string, force bool) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return fmt.Errorf("open output directory %q: %w", filepath.Dir(absPath), err)
	}
	defer func() { _ = root.Close() }()

	base := filepath.Base(absPath)
	info, err := root.Lstat(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %q", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", path)
	}
	if !force {
		return fmt.Errorf("file %q already exists (pass --force to overwrite)", path)
	}
	return nil
}

// writeAtomicScoped opens path's parent directory via os.OpenRoot and delegates to
// fsutil.WriteAtomicScoped for durable, permission-enforced writes.
func writeAtomicScoped(path string, data []byte, perm os.FileMode, force bool) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open output directory %q: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	return fsutil.WriteAtomicScoped(root, base, data, perm, force)
}

// removeScoped removes path strictly through an os.OpenRoot handle on its parent directory.
func removeScoped(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return root.Remove(filepath.Base(absPath))
}
