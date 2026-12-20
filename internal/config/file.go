// file.go handles hardened loading and merging of JSON configuration files and
// WINRM_* environment variables into Config.
//
// Precedence order (lowest to highest):
//  1. Defaults() baseline values
//  2. ApplyFile(fc) from a strict 0600 / private-ACL JSON config file
//  3. ApplyEnv() from WINRM_* environment variables
//  4. Explicit CLI flags (applied by the caller)
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/fsutil"
)

// --- File Schema and Limits ---

// maxConfigBytes caps the JSON config file size to bound memory usage during loading.
const maxConfigBytes = 64 * 1024

// FileConfig defines allowed JSON configuration file keys.
// Plaintext passwords are intentionally forbidden in config files.
type FileConfig struct {
	Host              *string `json:"host"`
	Port              *int    `json:"port"`
	HTTPS             *bool   `json:"https"`
	RequireHTTPS      *bool   `json:"require_https"`
	Auth              *string `json:"auth"`
	Username          *string `json:"username"`
	PasswordEnv       *string `json:"password_env"`
	EncryptedPassword *string `json:"encrypted_password"`
	MasterKeyFile     *string `json:"master_key_file"`
	MasterKeyEnv      *string `json:"master_key_env"`
	Encrypt           *bool   `json:"encrypt"`
	NTLMMinKeyBits    *int    `json:"ntlm_min_key_bits"`
	CredSSPMinVersion *int    `json:"credssp_min_version"`
	Realm             *string `json:"realm"`
	CCache            *string `json:"ccache"`
	KrbConf           *string `json:"krb_conf"`
	SPN               *string `json:"spn"`
	ClientCert        *string `json:"client_cert"`
	ClientKey         *string `json:"client_key"`
	CACert            *string `json:"cacert"`
	Insecure          *bool   `json:"insecure"`
	TLSServerName     *string `json:"tls_server_name"`
	TLSMinVersion     *string `json:"tls_min_version"`
	Timeout           *string `json:"timeout"`
	OpTimeout         *string `json:"op_timeout"`
	CmdTimeout        *string `json:"cmd_timeout"`
	Locale            *string `json:"locale"`
	EnvelopeSize      *int    `json:"envelope_size"`
	Proxy             *string `json:"proxy"`
	EncryptedProxy    *string `json:"encrypted_proxy"`
	SOCKS5            *string `json:"socks5"`
	Retries           *int    `json:"retries"`
}

// --- Hardened File Loading ---

// LoadFile reads a strict 0600 JSON configuration file using os.Root,
// rejecting symlinks, non-regular files, group/other permissions, and unknown fields.
func LoadFile(path string) (FileConfig, error) {
	if strings.TrimSpace(path) == "" {
		return FileConfig{}, errors.New("config path must not be empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return FileConfig{}, fmt.Errorf("resolve config path %q: %w", path, err)
	}
	// Use os.OpenRoot anchored at the parent directory so traversal stays confined
	// and avoids following directory symlinks outside the resolved base path.
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return FileConfig{}, fmt.Errorf("open config directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	base := filepath.Base(absPath)
	linfo, err := root.Lstat(base)
	if err != nil {
		return FileConfig{}, fmt.Errorf("stat config %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return FileConfig{}, fmt.Errorf("refusing symlink config file %q", path)
	}
	if !linfo.Mode().IsRegular() {
		return FileConfig{}, fmt.Errorf("config %q must be a regular file", path)
	}
	if err := fsutil.CheckConfigPreOpen(linfo, path); err != nil {
		return FileConfig{}, err
	}
	if linfo.Size() > maxConfigBytes {
		return FileConfig{}, fmt.Errorf("config %q exceeds size limit of %d bytes", path, maxConfigBytes)
	}

	f, err := root.Open(base)
	if err != nil {
		return FileConfig{}, fmt.Errorf("open config %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	// Re-verify opened fd metadata to close any TOCTOU window.
	// Checking the open file descriptor ensures the file was not swapped
	// (e.g., replaced with a symlink, FIFO, or relaxed-mode file) between Lstat and Open.
	finfo, err := f.Stat()
	if err != nil {
		return FileConfig{}, fmt.Errorf("stat opened config %q: %w", path, err)
	}
	if !finfo.Mode().IsRegular() {
		return FileConfig{}, fmt.Errorf("config %q failed security checks after open", path)
	}
	if err := fsutil.CheckConfigFile(f, finfo, path); err != nil {
		return FileConfig{}, err
	}

	// Read at most maxConfigBytes+1 so growth between Stat and Read is still detected.
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return FileConfig{}, fmt.Errorf("read config %q: %w", path, err)
	}
	if len(raw) > maxConfigBytes {
		return FileConfig{}, fmt.Errorf("config %q exceeds size limit of %d bytes", path, maxConfigBytes)
	}

	// Reject unknown fields (including plaintext "password") and any trailing JSON tokens.
	var fc FileConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fc); err != nil {
		return FileConfig{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return FileConfig{}, fmt.Errorf("parse config %q: unexpected trailing content", path)
	}
	if fc.Proxy != nil && fc.EncryptedProxy != nil {
		return FileConfig{}, fmt.Errorf("parse config %q: proxy and encrypted_proxy cannot both be set in the same config file", path)
	}
	return fc, nil
}

// --- Layering Helpers ---

// applyPtr copies *src into *dst only when src is non-nil, preserving lower-precedence values.
func applyPtr[T any](src *T, dst *T) {
	if src != nil {
		*dst = *src
	}
}

// --- Config File Application ---

// ApplyFile overlays non-nil fields from fc onto c (lowest precedence above defaults).
func (c *Config) ApplyFile(fc FileConfig) error {
	applyPtr(fc.Host, &c.Host)
	applyPtr(fc.Port, &c.Port)
	applyPtr(fc.HTTPS, &c.HTTPS)
	applyPtr(fc.RequireHTTPS, &c.RequireHTTPS)
	if fc.Auth != nil {
		c.Auth = AuthMode(strings.ToLower(strings.TrimSpace(*fc.Auth)))
	}
	applyPtr(fc.Username, &c.Username)
	applyPtr(fc.PasswordEnv, &c.PasswordEnv)
	applyPtr(fc.EncryptedPassword, &c.EncryptedPassword)
	applyPtr(fc.MasterKeyFile, &c.MasterKeyFile)
	// Treat blank master_key_env strings in JSON as unset so they do not shadow default key resolution.
	if fc.MasterKeyEnv != nil && strings.TrimSpace(*fc.MasterKeyEnv) != "" {
		c.MasterKeyEnv = strings.TrimSpace(*fc.MasterKeyEnv)
		c.MasterKeyEnvSet = true
	}
	applyPtr(fc.Encrypt, &c.Encrypt)
	applyPtr(fc.NTLMMinKeyBits, &c.NTLMMinKeyBits)
	applyPtr(fc.CredSSPMinVersion, &c.CredSSPMinVersion)
	applyPtr(fc.Realm, &c.Realm)
	applyPtr(fc.CCache, &c.CCache)
	applyPtr(fc.KrbConf, &c.KrbConf)
	applyPtr(fc.SPN, &c.SPN)
	applyPtr(fc.ClientCert, &c.ClientCert)
	applyPtr(fc.ClientKey, &c.ClientKey)
	applyPtr(fc.CACert, &c.CACert)
	applyPtr(fc.Insecure, &c.Insecure)
	applyPtr(fc.TLSServerName, &c.TLSServerName)
	applyPtr(fc.TLSMinVersion, &c.TLSMinVersion)
	if fc.Timeout != nil {
		d, err := time.ParseDuration(*fc.Timeout)
		if err != nil {
			return fmt.Errorf("config timeout %q: %w", *fc.Timeout, err)
		}
		c.Timeout = d
	}
	applyPtr(fc.OpTimeout, &c.OpTimeout)
	if fc.CmdTimeout != nil {
		d, err := time.ParseDuration(*fc.CmdTimeout)
		if err != nil {
			return fmt.Errorf("config cmd_timeout %q: %w", *fc.CmdTimeout, err)
		}
		c.CmdTimeout = d
	}
	applyPtr(fc.Locale, &c.Locale)
	applyPtr(fc.EnvelopeSize, &c.EnvelopeSize)
	applyPtr(fc.Proxy, &c.Proxy)
	applyPtr(fc.EncryptedProxy, &c.EncryptedProxy)
	applyPtr(fc.SOCKS5, &c.SOCKS5)
	applyPtr(fc.Retries, &c.Retries)
	return nil
}

// --- Environment Variable Application ---

// ApplyEnv overlays WINRM_* environment variables onto c (higher precedence than config file,
// lower than explicit CLI flags).
func (c *Config) ApplyEnv() error {
	var errs []error
	get := func(key string) (string, bool) {
		v, ok := c.lookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return "", false
		}
		return strings.TrimSpace(v), true
	}
	setStr := func(key string, dst *string) {
		if v, ok := get(key); ok {
			*dst = v
		}
	}
	setInt := func(key string, dst *int) {
		if v, ok := get(key); ok {
			if n, err := strconv.Atoi(v); err != nil {
				errs = append(errs, fmt.Errorf("invalid %s %q: %w", key, v, err))
			} else {
				*dst = n
			}
		}
	}
	setBool := func(key string, dst *bool) {
		if v, ok := get(key); ok {
			if b, err := strconv.ParseBool(v); err != nil {
				errs = append(errs, fmt.Errorf("invalid %s %q: %w", key, v, err))
			} else {
				*dst = b
			}
		}
	}
	setDur := func(key string, dst *time.Duration) {
		if v, ok := get(key); ok {
			if d, err := time.ParseDuration(v); err != nil {
				errs = append(errs, fmt.Errorf("invalid %s %q: %w", key, v, err))
			} else {
				*dst = d
			}
		}
	}

	setStr("WINRM_HOST", &c.Host)
	setInt("WINRM_PORT", &c.Port)
	setBool("WINRM_HTTPS", &c.HTTPS)
	setBool("WINRM_REQUIRE_HTTPS", &c.RequireHTTPS)
	if v, ok := get("WINRM_AUTH"); ok {
		c.Auth = AuthMode(strings.ToLower(v))
	}
	setStr("WINRM_USERNAME", &c.Username)
	// Read WINRM_PASSWORD raw so leading/trailing whitespace in passwords is preserved.
	if v, ok := c.lookupEnv("WINRM_PASSWORD"); ok && v != "" {
		if c.PasswordEnv != "" && strings.TrimSpace(c.PasswordEnv) != "WINRM_PASSWORD" {
			errs = append(errs, errors.New("WINRM_PASSWORD conflicts with password_env from config file"))
		} else if c.EncryptedPassword != "" {
			errs = append(errs, errors.New("WINRM_PASSWORD conflicts with encrypted_password from config file"))
		} else {
			c.Password = v
			c.EnvPasswordSet = true
		}
	}
	// Preserve key-source precedence: an explicit WINRM_MASTER_KEY_FILE clears a
	// config-file master_key_env unless WINRM_MASTER_KEY_ENV is also provided.
	envKeyFile, hasEnvKeyFile := get("WINRM_MASTER_KEY_FILE")
	envKeyEnv, hasEnvKeyEnv := get("WINRM_MASTER_KEY_ENV")
	if hasEnvKeyFile {
		c.MasterKeyFile = envKeyFile
		c.MasterKeyFileSet = true
		if !hasEnvKeyEnv {
			c.MasterKeyEnv = ""
			c.MasterKeyEnvSet = false
		}
	}
	if hasEnvKeyEnv {
		c.MasterKeyEnv = envKeyEnv
		c.MasterKeyEnvSet = true
	}
	setBool("WINRM_ENCRYPT", &c.Encrypt)
	setInt("WINRM_NTLM_MIN_KEY_BITS", &c.NTLMMinKeyBits)
	setInt("WINRM_CREDSSP_MIN_VERSION", &c.CredSSPMinVersion)
	setStr("WINRM_REALM", &c.Realm)
	setStr("WINRM_CCACHE", &c.CCache)
	setStr("WINRM_KRB_CONF", &c.KrbConf)
	setStr("WINRM_SPN", &c.SPN)
	setStr("WINRM_CLIENT_CERT", &c.ClientCert)
	setStr("WINRM_CLIENT_KEY", &c.ClientKey)
	setStr("WINRM_CACERT", &c.CACert)
	setBool("WINRM_INSECURE", &c.Insecure)
	setStr("WINRM_TLS_SERVER_NAME", &c.TLSServerName)
	setStr("WINRM_TLS_MIN_VERSION", &c.TLSMinVersion)
	setDur("WINRM_TIMEOUT", &c.Timeout)
	setStr("WINRM_OP_TIMEOUT", &c.OpTimeout)
	setDur("WINRM_CMD_TIMEOUT", &c.CmdTimeout)
	setStr("WINRM_LOCALE", &c.Locale)
	setInt("WINRM_ENVELOPE_SIZE", &c.EnvelopeSize)
	if v, ok := get("WINRM_PROXY"); ok {
		c.Proxy = v
		c.EnvProxySet = true
	}
	setStr("WINRM_SOCKS5", &c.SOCKS5)
	setInt("WINRM_RETRIES", &c.Retries)
	return errors.Join(errs...)
}
