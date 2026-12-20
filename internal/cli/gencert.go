// Implementation of offline utility subcommands: gencert (self-signed X.509
// client certificate and 0600 private key generation) and completion (bash, zsh,
// and fish shell completion script emission).
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/certgen"
	"github.com/edsilegxrepo/winrm-cli/internal/completion"
	"github.com/edsilegxrepo/winrm-cli/internal/config"
)

// --- gencert Subcommand ---

// runGenCert parses certificate generation flags, validates algorithm and key
// parameters, generates a self-signed PEM certificate/key pair, and writes both
// files (refusing overwrites unless --force is set).
func runGenCert(args []string, stdout io.Writer) error {
	cfg := certgen.Defaults()
	fs := flag.NewFlagSet("gencert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		keyType string
		curve   string
		cn      string
		outCert string
		outKey  string
		force   bool
	)

	fs.StringVar(&keyType, "key-type", string(cfg.KeyType), "Key algorithm: ecdsa, rsa")
	fs.StringVar(&curve, "curve", string(cfg.Curve), "ECDSA curve: p256, p384, p521")
	fs.IntVar(&cfg.RSABits, "rsa-bits", cfg.RSABits, "RSA key size: 2048, 4096")
	fs.StringVar(&cn, "cn", cfg.Subject.CommonName, "Certificate Common Name (UPN SAN)")
	fs.DurationVar(&cfg.ValidFor, "valid-for", cfg.ValidFor, "Certificate validity duration")
	fs.StringVar(&outCert, "out-cert", "cert.cer", "Output path for PEM certificate")
	fs.StringVar(&outKey, "out-key", "priv.pem", "Output path for PEM private key (mode 0600)")
	fs.BoolVar(&force, "force", false, "Allow overwriting existing output files")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(stdout)
			fs.Usage()
			return nil
		}
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	if fs.NArg() > 0 {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  fmt.Errorf("gencert does not accept positional arguments: %v", fs.Args()),
		}
	}

	cfg.KeyType = certgen.KeyType(strings.ToLower(strings.TrimSpace(keyType)))
	cfg.Curve = certgen.Curve(strings.ToLower(strings.TrimSpace(curve)))
	cfg.Subject.CommonName = cn
	cfg.ValidFrom = time.Now()

	if err := cfg.Validate(); err != nil {
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}

	certPEM, keyPEM, err := certgen.Generate(cfg)
	if err != nil {
		return &config.ExitError{Code: config.ExitRuntime, Err: err}
	}
	if err := certgen.WriteFiles(outCert, outKey, certPEM, keyPEM, force); err != nil {
		return &config.ExitError{Code: config.ExitLocalIO, Err: err}
	}

	_, _ = fmt.Fprintf(stdout, "Generated client certificate %s and private key %s (0600)\n", outCert, outKey)
	return nil
}

// --- completion Subcommand ---

// runCompletion validates the single shell argument and writes the generated
// completion script for bash, zsh, or fish to stdout.
func runCompletion(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  errors.New("completion requires exactly one shell argument: bash, zsh, or fish"),
		}
	}
	out, err := completion.Generate(args[0])
	if err != nil {
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	if _, err := io.WriteString(stdout, out); err != nil {
		return &config.ExitError{Code: config.ExitLocalIO, Err: err}
	}
	return nil
}
