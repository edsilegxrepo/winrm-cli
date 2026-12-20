# winrm-cli

Modern, pure-Go command-line client for executing remote commands, running read-only diagnostics, executing sanitized batch scripts, generating mutual-TLS client certificates, and transferring small-to-medium files over WinRM/WinRS.

Built against [`github.com/masterzen/winrm`](https://github.com/masterzen/winrm) with **Go 1.27+**.

> **Documentation:** [ARCHITECTURE.md](ARCHITECTURE.md) · [TESTING.md](TESTING.md) · [docs/E2E_HOWTO.md](docs/E2E_HOWTO.md) · [docs/MODERNIZATION.md](docs/MODERNIZATION.md) · [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md)

---

## Application Overview and Objectives

`winrm-cli` replaces legacy, unmaintained WinRM CLI wrappers with a hardened, modular, automation-ready Go binary suited for Linux/Windows operations, CI/CD pipelines, and secure remote Windows administration.

### Key Objectives
- **Security by default:** Safe credential handling (no plaintext passwords in JSON config, interactive slice zeroization, secret redaction), TLS 1.2+/1.3 enforcement, CredSSP v5 downgrade floor (CVE-2018-0886), `os.Root` path confinement, strict input sanitization, and constant-time SHA-256 verification.
- **Full WinRM auth parity:** Supports `basic`, `ntlm` (with SOAP message encryption), `kerberos` (ccache/SPN/realm/encryption), `credssp`, and mutual TLS `cert`.
- **Operational reliability:** Granular exit codes (`2–9`) with matching `"error_code"` labels in `--json`, structured read-only probes (`check`), transient-error retries with bounded backoff/jitter, and command deadline cancellation (`--cmd-timeout`).
- **Performance & zero runtime footprint:** Static `CGO_ENABLED=0` binaries with zero external runtime dependencies, single-shell batch execution (`script`), single-`Send` envelope packing for uploads, and parallel byte-range downloads (`1–16` workers).
- **Clean portability:** Thin `cmd/winrm-cli` entrypoint over testable `internal/` packages targeting Linux and Windows with Unix `0600` / Windows NTFS DACL parity.

---

## Requirements

- **Go 1.27+** (for building from source; static binaries have zero runtime dependencies)
- For Kerberos authentication: a valid `krb5.conf` and either a TGT cache (`kinit`) or domain username/password/realm
- Target Windows host reachable on WinRM TCP `5985` (HTTP) or `5986` (HTTPS)

---

## Building

`Makefile` delegates to the external build engine (`BUILD_GO`, defaulting to `../../private/devops/build_tasks/build_go.sh`) and writes all build artifacts **outside the repository** — binaries to `BIN_DIR` (default `../bin` relative to the workspace `code/` root) and release packages to `DIST_DIR` (default `../distrib`):

```sh
make lint           # mod tidy, gofumpt, go vet, golangci-lint, govulncheck, gosec (alias: make vet)
make test           # go test -v -cover ./...
make e2e            # auto-builds temp binary (winrm-cli / .exe), runs 21 live E2E scenarios, cleans up
make build          # emits $BIN_DIR/winrm-cli (static Linux ELF, CGO_ENABLED=0)
make build-windows  # emits $BIN_DIR/winrm-cli.exe (PE32+)
make build-all      # builds both Linux and Windows binaries
make package        # builds release archives, RPM, and DEB into $DIST_DIR
make clean          # removes built winrm-cli artifacts from $BIN_DIR and $DIST_DIR
```

### Standalone Go Build (without `build_go.sh`)

```sh
go vet ./...
go test -trimpath -buildvcs=false -v ./...
CGO_ENABLED=0 GOOS=linux   go build -trimpath -buildvcs=false -buildmode=pie -ldflags "-s -w -X main.version=2.1.0" -o ../bin/winrm-cli ./cmd/winrm-cli
CGO_ENABLED=0 GOOS=windows go build -trimpath -buildvcs=false -buildmode=pie -ldflags "-s -w -X main.version=2.1.0" -o ../bin/winrm-cli.exe ./cmd/winrm-cli
```

---

## Security Assessment

See [ARCHITECTURE.md](ARCHITECTURE.md#5-security-architecture) for the full defense-in-depth diagram and [SECURITY.md](SECURITY.md) for vulnerability disclosure procedures.

### Encryption in Transit
- **HTTPS / TLS:** Enforces `--tls-min-version` (`1.2` default, `1.3` supported), custom CA bundles (`--cacert`), explicit SNI/SAN verification (`--tls-server-name`), and optional hard policy enforcement via `--require-https` (`WINRM_REQUIRE_HTTPS=1` / `"require_https": true`).
- **Application-layer encryption (`--encrypt`):** Supported on `ntlm` (MS-NLMP SOAP message encryption with `--ntlm-min-key-bits 128`) and `kerberos` (eliminates `AllowUnencrypted=true` over HTTP).
- **CredSSP:** Always encrypted inside its TLS tunnel and defaults to `--credssp-min-version 5` to block CVE-2018-0886 downgrade attacks. Non-interactive (stdin is always disabled).
- **Mutual TLS (`--auth cert`):** Requires `--https`; client certificate generation (`gencert`) defaults to ECDSA P-256 and disallows weak `512`/`1024`-bit RSA keys.

### Secret Management
- **No plaintext passwords in config files:** `LoadFile` rejects unknown JSON fields (including `"password"`), enforces regular non-symlink files, caps size (`64 KiB`), and rejects trailing content.
- **Preferred sources:** Use `WINRM_PASSWORD` (preserves leading/trailing whitespace), `--password-env <VAR>`, or interactive `--ask-pass` (zeroizes password bytes via `clear(pw)`). `--password` is supported for legacy scripting but emits a warning because argv is visible in process listings and shell history.
- **Conflict detection:** Conflicting password sources (e.g., `WINRM_PASSWORD` combined with `--password`, `--password-env`, `--ask-pass`, or `--ccache`) fail validation instead of silently overriding each other.
- **Log & error redaction:** `transport.RedactSecrets` scrubs raw and URL-encoded password/proxy credentials before emitting errors or `--debug` logs.

### Authentication Configuration (`--auth`)

| Mode | Encryption / Key Policy | Notes |
| :--- | :--- | :--- |
| `basic` | Pair with `--https` | Default; never send Basic credentials over plain HTTP. |
| `ntlm` | `--encrypt`, `--ntlm-min-key-bits 128` | Supports SOAP message encryption (MS-NLMP); pins 1 keep-alive connection. |
| `kerberos` | `--encrypt` (over HTTP), `--ccache` / `KRB5CCNAME` | Strips `FILE:` prefix, supports `--realm`, `--krb-conf`, `--spn`; eliminates `AllowUnencrypted=true`. |
| `credssp` | Always TLS-tunneled, `--credssp-min-version 5` | Blocks CVE-2018-0886 downgrade; stdin is always disabled. |
| `cert` | Mutual TLS (`--client-cert`, `--client-key`) | Requires `--https`; Windows expects UPN `--cn user@host`. |

### Access Control (RBAC)
- Authorization is enforced **server-side by Windows WinRM/WS-Man**:
  - Callers must be members of **Administrators** (`S-1-5-32-544`), **Remote Management Users**, or hold explicit WS-Man SDDL permissions.
  - Client certificate auth maps X.509 UPN subjects (`user@host`) via `WSMan:\localhost\ClientCertificate` on the target host.
  - Workgroup hosts require `LocalAccountTokenFilterPolicy = 1` for local admin accounts; domain-joined hosts should use least-privilege delegated accounts or Kerberos.
- Client-side pipelines can restrict transport policy with `--require-https` and pin scripts with `--script-sha256`.

### Current & Non-Vulnerable Libraries (`go.mod`, target `go 1.27`)

Verified **0 known vulnerabilities** and **0 leaked secrets** on `2026-12-19` via `code_audit.sh --auto --fix` (`grype`, `govulncheck`, `trufflehog v3.100.0`):

| Direct Dependency | Version | Purpose |
| :--- | :--- | :--- |
| `github.com/edsilegxrepo/secretprotector` | `v0.1.1` | Local secret encryption/decryption (`v1:gcm:` AES-256-GCM + AAD) and key-file hardening |
| `github.com/masterzen/winrm` | `v0.0.0-20261203182748-da935e8e1142` | WS-Man/WinRS SOAP client and auth transports |
| `github.com/jcmturner/gokrb5/v8` | `v8.4.4` | Kerberos `krb5.conf` and ccache diagnostics |
| `golang.org/x/net` | `v0.65.0` | SOCKS5 proxy dialer |
| `golang.org/x/sys` | `v0.51.0` | Windows NTFS DACL inspection/hardening |
| `golang.org/x/term` | `v0.49.0` | TTY detection and masked `--ask-pass` prompt |

### Unprivileged Execution Context
- `winrm-cli` is a **non-system user-space client** — it requires **no root/Administrator privileges** on the calling machine.
- Local file operations are confined via Go `os.Root` (`--script-root`, `--local-root`), rejecting `..` traversal, symlinks, hardlink aliases, and non-regular files.
- Config files must be owner-only (`0600` on Unix; no `Everyone`/`BUILTIN\Users`/`Authenticated Users` read/write ACEs on Windows). Scripts reject group/world-writable permissions (`mode & 0o022 != 0` on Unix; untrusted write ACEs on Windows).
- Generated private keys and downloaded files are written atomically with `0600` (Unix) or a protected owner-only NTFS DACL (Windows).

---

## Code Quality Assessment

Latest full 5-phase audit run via `code_audit.sh --auto --fix` (`2026-12-19`, **0 skipped tools**, `248s`):

| Phase | Tool | Result | Notes |
| :--- | :--- | :--- | :--- |
| **1. Syntax / Style** | `gofumpt` | **PASS** | Formatted 13 Go files to canonical style. |
| **1. Syntax / Style** | `golangci-lint` | **PASS** | `0 issues.` |
| **1. Syntax / Style** | `shlint` (Bash) | **PASS** | `scripts/e2e_winrm.sh` and `scripts/runtests.sh` compliant. |
| **1. Syntax / Style** | `pslint` (PSScriptAnalyzer v1.25.0) | **PASS** | Auto-fixed `scripts/winrm_env_setup.ps1` (1 style advisory: `PSAvoidUsingWriteHost`). |
| **2. Logic / Safety** | `ast-grep` (Go & Bash) | **PASS** | `0 issues` (`go-audit.yml`, `bash-audit.yml`). |
| **2. Logic / Safety** | `semgrep` | **TRIAGED (1)** | `internal/transport/transport.go:12` flags `math/rand/v2` — **intentional**, used strictly for non-cryptographic retry backoff jitter (`#nosec G404`). |
| **2. Logic / Safety** | `gosec v2.30.0` | **PASS** | `0 issues` (`#nosec G103` scoped to Win32 SID cast in `internal/fsutil/perm_windows.go`). |
| **4. Secrets** | `trufflehog v3.100.0` | **PASS** | `0` verified secrets, `0` unverified secrets (`294` chunks, `1.78 MB`). |
| **5. Supply Chain** | `grype` | **PASS** | `No vulnerabilities found`. |
| **5. Supply Chain** | `govulncheck` | **PASS** | `No vulnerabilities found.` |

### Test Coverage & Best Practices
- **Automated coverage (`go1.27.5`, `-race`):** **`83.0%` total (Linux/WSL)** · **`80.3%` total (Native Windows)** across **104 Go test functions** (`24` test files) — every `internal/*` package passes on both platforms (see [TESTING.md](TESTING.md)).
- **Live E2E verification:** 21 scripted scenarios in `scripts/e2e_winrm.sh` (`20 passed, 0 failed, 1 skipped` on workgroup VM via both WSL Linux binary and Cygwin Windows `.exe`; `21/21` on AD domain-joined Kerberos host; requires `jq`; see [docs/E2E_HOWTO.md](docs/E2E_HOWTO.md)).
- **Best practices enforced:** Per-subcommand `flag.NewFlagSet`, zero mutation of `winrm.DefaultParameters`, typed error matching (`errors.AsType`), `sync.WaitGroup.Go`, bounded retry backoff (`min(attempt, 6)`), UTF-8-safe buffer truncation (`LimitedBuffer`), Base64-encoded PowerShell remote paths (`psUTF8Literal`), and shell-completion flag parity verified by `TestCompletionFlagParity`.

---

## Subcommands

```text
winrm-cli exec           [flags] [--] <command> [args...]
winrm-cli check          [flags]
winrm-cli script         [flags] <file>
winrm-cli upload         [flags] <local> <remote>
winrm-cli download       [flags] <remote> <local>
winrm-cli gencert        [flags]
winrm-cli encrypt-secret [flags]
winrm-cli completion     <bash|zsh|fish>
winrm-cli version
winrm-cli --version
```

---

## Command-Line Arguments

### Common Flags (`exec`, `check`, `script`, `upload`, `download`)

| Flag | Type | Default | Env / JSON Key | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--config` | `string` | `""` | `WINRM_CONFIG` / — | Path to strict `0600` JSON config file. |
| `--host` | `string` | `""` | `WINRM_HOST` / `host` | Target hostname or IP address (**required**). |
| `--port` | `int` | `0` (`5985` HTTP / `5986` HTTPS) | `WINRM_PORT` / `port` | WinRM TCP port. |
| `--https` | `bool` | `false` | `WINRM_HTTPS` / `https` | Use HTTPS transport. |
| `--require-https` | `bool` | `false` | `WINRM_REQUIRE_HTTPS` / `require_https` | Fail validation unless `--https` is enabled. |
| `--auth` | `string` | `"basic"` | `WINRM_AUTH` / `auth` | Auth mode: `basic`, `ntlm`, `kerberos`, `credssp`, `cert`. |
| `--username` | `string` | `""` | `WINRM_USERNAME` / `username` | Account username. |
| `--password` | `string` | `""` | `WINRM_PASSWORD` / *(forbidden)* | Account password (discouraged; prefer `--password-env` or `--ask-pass`). |
| `--password-env` | `string` | `""` | — / `password_env` | Environment variable containing account password (auto-decrypts `v1:gcm:`). |
| `--master-key-file` | `string` | `""` | `WINRM_MASTER_KEY_FILE` / `master_key_file` | Path to `secretprotector` master key file (or `-` for stdin when unused). |
| `--master-key-env` | `string` | `""` *(fallback `SECRETPROTECTOR_MASTER_KEY`)* | `WINRM_MASTER_KEY_ENV` / `master_key_env` | Environment variable containing `secretprotector` master key. |
| `--ask-pass` | `bool` | `false` | — / — | Prompt interactively for account password. |
| `--encrypt` | `bool` | `false` | `WINRM_ENCRYPT` / `encrypt` | Enable SOAP message encryption (`ntlm` or `kerberos`). |
| `--ntlm-min-key-bits` | `int` | `0` | `WINRM_NTLM_MIN_KEY_BITS` / `ntlm_min_key_bits` | Minimum NTLM encryption key bits: `0`, `40`, `56`, `128`. |
| `--credssp-min-version` | `int` | `5` | `WINRM_CREDSSP_MIN_VERSION` / `credssp_min_version` | Minimum CredSSP version (`5` blocks CVE-2018-0886 downgrade). |
| `--realm` | `string` | `""` | `WINRM_REALM` / `realm` | Kerberos realm (required for password-based Kerberos). |
| `--ccache` | `string` | `""` | `WINRM_CCACHE` / `ccache` | Kerberos credential cache path (falls back to `KRB5CCNAME`). |
| `--krb-conf` | `string` | `"/etc/krb5.conf"` | `WINRM_KRB_CONF` / `krb_conf` | Path to `krb5.conf`. |
| `--spn` | `string` | `""` (`HTTP/<host>`) | `WINRM_SPN` / `spn` | Kerberos SPN override. |
| `--client-cert` | `string` | `""` | `WINRM_CLIENT_CERT` / `client_cert` | Path to PEM client certificate (required with `--auth cert`). |
| `--client-key` | `string` | `""` | `WINRM_CLIENT_KEY` / `client_key` | Path to PEM client private key (required with `--auth cert`). |
| `--cacert` | `string` | `""` | `WINRM_CACERT` / `cacert` | Path to PEM CA certificate bundle. |
| `--insecure` | `bool` | `false` | `WINRM_INSECURE` / `insecure` | Skip TLS certificate verification. |
| `--tls-server-name` | `string` | `""` | `WINRM_TLS_SERVER_NAME` / `tls_server_name` | Override TLS SNI / certificate verification hostname. |
| `--tls-min-version` | `string` | `"1.2"` | `WINRM_TLS_MIN_VERSION` / `tls_min_version` | Minimum TLS version: `1.2`, `1.3`. |
| `--timeout` | `duration` | `60s` | `WINRM_TIMEOUT` / `timeout` | HTTP response header timeout (e.g. `60s`). |
| `--op-timeout` | `string` | `"PT60S"` | `WINRM_OP_TIMEOUT` / `op_timeout` | WS-Man operation timeout (ISO-8601, e.g. `PT60S`). |
| `--cmd-timeout` | `duration` | `0s` *(none)* | `WINRM_CMD_TIMEOUT` / `cmd_timeout` | Overall command execution deadline (`0` = none). |
| `--locale` | `string` | `"en-US"` | `WINRM_LOCALE` / `locale` | WS-Man locale. |
| `--envelope-size` | `int` | `153600` | `WINRM_ENVELOPE_SIZE` / `envelope_size` | WS-Man max SOAP envelope size in bytes (min `16384`). |
| `--proxy` | `string` | `""` | `WINRM_PROXY` / `proxy` | HTTP/HTTPS proxy URL (`basic`, unencrypted `ntlm`, `credssp` only). |
| `--socks5` | `string` | `""` | `WINRM_SOCKS5` / `socks5` | SOCKS5 proxy `host:port` (`basic`, unencrypted `ntlm`, `credssp`, `cert` only). |
| `--retries` | `int` | `0` | `WINRM_RETRIES` / `retries` | Retry count (`0–5`) for transient network/`5xx` errors. |
| `--json` | `bool` | `false` | — / — | Emit structured JSON output. |
| `--debug` | `bool` | `false` | — / — | Emit redacted structured debug logs to stderr. |

### Subcommand-Specific Flags

#### `exec`
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--powershell` | `bool` | `false` | Wrap command via `winrm.Powershell` (UTF-16LE `-EncodedCommand`). |
| `--ps-file` | `string` | `""` | Read and sanitize a local PowerShell script file (max `512 KiB`). |
| `--script-root` | `string` | `""` *(cwd)* | Allowed base directory (`os.Root`) for `--ps-file`. |
| `--script-sha256` | `string` | `""` | Expected hex SHA-256 digest for `--ps-file`. |
| `--shell-id` | `string` | `""` | Reuse an existing remote WinRM shell ID (not closed on exit). |

#### `script`
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--script-root` | `string` | `""` *(cwd)* | Allowed base directory (`os.Root`) for batch script. |
| `--script-sha256` | `string` | `""` | Expected hex SHA-256 digest for batch script. |
| `--shell-id` | `string` | `""` | Reuse an existing remote WinRM shell ID (not closed on exit). |
| `--dry-run` | `bool` | `false` | Parse, sanitize, and print commands without executing. |

#### `upload` / `download`
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--local-root` | `string` | `""` *(cwd)* | Allowed local base directory (`os.Root`). |
| `--max-transfer-mb` | `int` | `10` | Maximum file size in MiB (`1–100`). |
| `--download-concurrency` | `int` | `4` | *(`download` only)* Parallel shells for downloads `>= 1 MiB` (`1–16`). |
| `--force` | `bool` | `false` | Allow overwriting existing destination file. |

#### `gencert`
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--key-type` | `string` | `"ecdsa"` | Key algorithm: `ecdsa`, `rsa`. |
| `--curve` | `string` | `"p256"` | ECDSA curve: `p256`, `p384`, `p521`. |
| `--rsa-bits` | `int` | `2048` | RSA key size: `2048`, `4096` (weak `512`/`1024`-bit disallowed). |
| `--cn` | `string` | `"winrmtest@example.com"` | Certificate Common Name (UPN SAN). |
| `--valid-for` | `duration` | `8760h0m0s` *(365d)* | Certificate validity duration. |
| `--out-cert` | `string` | `"cert.cer"` | Output path for PEM certificate. |
| `--out-key` | `string` | `"priv.pem"` | Output path for PEM private key (mode `0600`). |
| `--force` | `bool` | `false` | Allow overwriting existing output files. |

#### `encrypt-secret`
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--master-key-file` | `string` | `""` | Path to `secretprotector` master key file (or `-` when secret is prompted on TTY). |
| `--master-key-env` | `string` | `""` *(fallback `SECRETPROTECTOR_MASTER_KEY`)* | Environment variable containing `secretprotector` master key. |
| `--host` | `string` | `""` | Target hostname for canonical lowercase AAD binding (requires `--username`). |
| `--username` | `string` | `""` | Target username for canonical lowercase AAD binding (requires `--host`). |
| `--aad` | `string` | `""` | Explicit non-secret AAD override (mutually exclusive with `--host`/`--username`). |

### Config File & Environment Precedence

Precedence: **CLI flags > `WINRM_*` environment variables > `--config` JSON file > defaults**.

Config files (or `WINRM_CONFIG`) must be regular non-symlink files with mode `0600` (`mode & 0o077 == 0`). Plaintext `"password"` keys are rejected in JSON config files; use `"encrypted_password"` (bound to `winrm-cli:<lowercase-host>:<lowercase-username>` AAD), `"encrypted_proxy"` (`nil` AAD), `WINRM_PASSWORD`, `--password-env`, or `--ask-pass`.

### Protecting Local Secrets (`secretprotector`)

1. **Generate and lock down a master key** (outside any temp or shared directory):
   ```bash
   # Linux / macOS
   secretprotector -generate > ~/.config/winrm.key && chmod 0400 ~/.config/winrm.key
   ```
   ```powershell
   # Windows PowerShell
   secretprotector -generate > "$env:USERPROFILE\.config\winrm.key"
   icacls "$env:USERPROFILE\.config\winrm.key" /inheritance:r /grant:r "$($env:USERNAME):(R)"
   ```

2. **Encrypt credentials** — both workflows produce identical `v1:gcm:` ciphertexts compatible with `encrypted_password`:
   ```bash
   # Recommended — builds canonical lowercase host/user AAD automatically (reads from stdin or TTY prompt)
   winrm-cli encrypt-secret --master-key-file ~/.config/winrm.key --host host01 --username admin

   # Equivalent standalone secretprotector CLI (v0.1.1+)
   secretprotector -key-file ~/.config/winrm.key -aad "winrm-cli:host01:admin" -encrypt -

   # Proxy credentials use nil AAD (shared across fleet)
   winrm-cli encrypt-secret --master-key-file ~/.config/winrm.key
   ```

3. **Store in a `0600` JSON config file:**
   ```json
   {
     "host": "host01",
     "https": true,
     "require_https": true,
     "auth": "ntlm",
     "username": "admin",
     "encrypted_password": "v1:gcm:...",
     "encrypted_proxy": "v1:gcm:...",
     "master_key_file": "/home/ops/.config/winrm.key"
   }
   ```

Run `winrm-cli check --config winrm.json` (text or `--json`) to verify master-key permissions, decryption, and AAD binding before DNS/TCP/TLS probing begins.

- **Master-key precedence & proxy override:** No raw `--master-key` flag is exposed; precedence is `--master-key-file` > `--master-key-env` > config `master_key_file` > config `master_key_env` > `SECRETPROTECTOR_MASTER_KEY`. Defining both `"proxy"` and `"encrypted_proxy"` in the same JSON file is rejected; across layers, `--proxy` > `WINRM_PROXY` > config (skipping decryption when overridden).
- **Key rotation:** Decrypt and re-encrypt secrets under a new master key (`v1:gcm:` reserves room for future algorithm rotation).
- **Scope:** mTLS `--client-key` and Kerberos credential caches remain OS-permission protected and are not re-wrapped by `secretprotector`.

### HTTPS Enforcement

Pass `--require-https` (or `WINRM_REQUIRE_HTTPS=1` / `"require_https": true` in JSON config) to hard-fail any non-HTTPS WinRM invocation in CI or production pipelines.

### Proxy / SOCKS5 Limits

Due to upstream `masterzen/winrm` transport constructors:
- `--socks5` is supported for `basic`, unencrypted `ntlm`, `credssp`, and `cert`.
- `--proxy` is supported for `basic`, unencrypted `ntlm`, and `credssp`.

### Exit Codes

Pre-execution and transport failures use granular codes (`3–9`) and emit matching `"error_code"` strings in `--json` output. Completed remote commands on `exec` and `script` preserve the exact remote exit code.

| Code | `error_code` | Meaning |
| :---: | :--- | :--- |
| `0` | `ok` | Success |
| `1` | `runtime` | Generic / unclassified runtime error |
| `2` | `usage` | CLI usage, flag/config validation, or script policy rejection |
| `3` | `network` | DNS, TCP unreachable, proxy/SOCKS5 dial error |
| `4` | `tls` | TLS handshake, untrusted CA, SAN mismatch, expired/not-yet-valid cert |
| `5` | `auth` | HTTP 401/403, bad credentials, Kerberos/CredSSP/cert auth failure, or missing/invalid master key |
| `6` | `timeout` | `--cmd-timeout` deadline exceeded or `SIGINT`/`SIGTERM` cancellation |
| `7` | `integrity` | SHA-256 mismatch (transfer / `--script-sha256` pin), tampered ciphertext, wrong key, or AAD mismatch |
| `8` | `local_io` | Local file I/O, permission/ACL, symlink/TOCTOU, insecure key-file location, overwrite guard |
| `9` | `wsman_fault` | Structured `*winrm.ExecuteCommandError` SOAP fault |
| *N* | `remote_exit` | Exact non-zero remote exit code (`exec`, `script`) |

**Auth error diagnostics:** On exit `5` (`auth`), `check`, `exec` (text `hint:` line and optional JSON `"hint"` field), `script`, `upload`, and `download` decode CredSSP NTSTATUS codes (e.g., `0xC0000234` account locked out, `0xC000006A` wrong password, `0xC0000072` disabled), Kerberos KDC/AP errors, client-cert/TLS failures, and HTTP `401` vs `403`. *(Note: over NTLM/Basic, Windows WinRM omits NTSTATUS detail from HTTP `401` responses; check Event Log IDs `4625`/`4740` or probe with CredSSP.)*

---

## Examples and Deployment

### Diagnostic Probe (`check`)

Read-only 4-stage probe (DNS, TCP, TLS cert/cipher/SNI/expiry, Kerberos/CredSSP checks, and WinRM shell open+close — zero payload execution):

```sh
winrm-cli check --host win01.example.com --https --auth kerberos --encrypt
winrm-cli check --host win01.example.com --https --auth credssp --json
```

Sample text output:
```text
WinRM Diagnostic Probe [OK] win01.example.com:5986 (https=true, auth=kerberos, 142ms)
  [PASS] dns         (4ms)
         addresses: 192.168.200.43
  [PASS] tcp         (9ms)
         target: 192.168.200.43:5986
  [PASS] tls         (31ms)
         cipher: TLS_AES_128_GCM_SHA256
         version: TLS 1.3
  [PASS] auth_shell  (98ms)
         auth: kerberos
         message_encryption: true
         shell_open_close: ok
```

### Command & PowerShell Execution (`exec`)

```sh
# Trailing arguments are preserved via WinRS <Arguments>
winrm-cli exec --host win01.example.com --https --auth ntlm --username admin --password-env WINRM_PASS -- dir 'C:\Windows' /b

# PowerShell one-liner (UTF-16LE -EncodedCommand)
winrm-cli exec --host win01.example.com --https --auth kerberos --powershell 'Get-Service WinRM'

# Sanitized local PowerShell script file (confined via os.Root)
winrm-cli exec --host win01.example.com --https --auth kerberos --ps-file deploy.ps1 --script-root ./scripts --script-sha256 <hex>

# Structured JSON output
winrm-cli exec --host win01.example.com --https --auth ntlm --username admin --password-env WINRM_PASS --json -- cmd /c echo ok
```

Sample `--json` output:
```json
{
  "host": "win01.example.com",
  "port": 5986,
  "auth": "ntlm",
  "exit_code": 0,
  "error_code": "ok",
  "stdout": "ok\r\n",
  "stderr": "",
  "duration_ms": 184
}
```

### Batch Script Execution (`script`)

Runs commands sequentially over a single WinRM shell, stopping on the first non-zero exit code.

```sh
winrm-cli script --script-root ./scripts --dry-run --json maintenance.txt
winrm-cli script --host win01.example.com --https --auth kerberos --script-root ./scripts maintenance.txt
```

Sample `--dry-run` text output:
```text
Dry run: scripts/maintenance.txt (sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08, 2 commands)
    1: hostname
    2: whoami
```

**Security policy (`script` and `--ps-file`):**
- Path confined via Go `os.Root` under `--script-root` (default: cwd); rejects `..` traversal, symlinks, non-regular files, and group/world-writable files (`mode & 0o022 != 0`).
- Enforces size caps (`1 MiB` / `500` commands / `8 KiB` per line for `script`; `512 KiB` for `--ps-file`).
- Validates strict UTF-8, strips optional leading BOM, normalizes CRLF to LF, and rejects NUL, bare CR, ASCII control chars, and Unicode bidi-override/zero-width characters.
- Optional constant-time SHA-256 verification via `--script-sha256`.

### Small-File Transfer (`upload` / `download`)

Chunked Base64 over PowerShell with end-to-end SHA-256 verification and Base64-encoded remote paths (never interpolated raw into PowerShell):

```sh
winrm-cli upload --host win01.example.com --https --auth kerberos --local-root ./out config.json 'C:\ProgramData\app\config.json'
winrm-cli download --host win01.example.com --https --auth kerberos --local-root ./out --download-concurrency 8 'C:\Logs\app.log' app.log
```

Sample output:
```text
upload complete: 4096 bytes, sha256=<64-hex-sha256>, verified=true (215ms)
```

Default size limit is `10 MiB` (`--max-transfer-mb`, max `100 MiB`). Downloads `>= 1 MiB` automatically switch to parallel byte-range workers (`--download-concurrency`, default `4`, max `16`). Overwrites are refused unless `--force` is passed. Downloaded files are written with owner-only permissions (`0600` on Unix; protected owner-only NTFS DACL on Windows).

### Client Certificate Generation (`gencert`)

Defaults to ECDSA P-256 (RSA supports `2048`/`4096` only; weak `512`/`1024`-bit keys are disallowed). Writes private keys atomically inside `os.Root` with mode `0600` and refuses to overwrite existing files or symlinks unless `--force` is set.

```sh
winrm-cli gencert --key-type ecdsa --curve p256 --cn admin@example.com --out-cert client.cer --out-key client.key
```

Sample output:
```text
Generated client certificate client.cer and private key client.key (0600)
```

> **Windows note:** Windows `WSMan:\localhost\ClientCertificate` requires `--cn` in UPN format containing `@` (e.g. `winrmtest@WINHOST`).

### Deployment with Strict Config File (CI / Production)

```sh
# 1. Build static binary outside the repository (or install RPM/DEB via `make package`)
make build
sudo install -m 0755 ../../../bin/winrm-cli /usr/bin/winrm-cli

# 2. Create owner-only config (no plaintext password allowed)
cat <<'EOF' > ~/.config/winrm-cli.json
{
  "host": "win01.example.com",
  "https": true,
  "require_https": true,
  "auth": "ntlm",
  "username": "svc-deploy",
  "password_env": "WINRM_PASSWORD",
  "cacert": "/etc/ssl/certs/corp-ca.pem",
  "tls_min_version": "1.2",
  "timeout": "30s",
  "retries": 2
}
EOF
chmod 0600 ~/.config/winrm-cli.json

# 3. Verify connectivity and run deployment command
export WINRM_CONFIG=~/.config/winrm-cli.json
winrm-cli check
winrm-cli exec --ps-file deploy.ps1 --script-root /opt/deploy/scripts --script-sha256 <hex>
```

### Shell Completions

```sh
winrm-cli completion bash > /usr/share/bash-completion/completions/winrm-cli
winrm-cli completion zsh  > /usr/share/zsh/site-functions/_winrm-cli
winrm-cli completion fish > /usr/share/fish/vendor_completions.d/winrm-cli.fish
```

### End-to-End Testing

See [docs/E2E_HOWTO.md](docs/E2E_HOWTO.md) for the scripted Windows + Linux end-to-end test workflow (`scripts/winrm_env_setup.ps1` and `scripts/e2e_winrm.sh`).

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Architecture diagrams, data flow, concurrency model, package dependency DAG, and security architecture
- [TESTING.md](TESTING.md) — Test suite design, 104 unit tests + 21 E2E scenarios, verified coverage report (`83.0%` Linux / `80.3%` Windows), and troubleshooting
- [docs/E2E_HOWTO.md](docs/E2E_HOWTO.md) — Scripted Windows lab VM setup and live E2E / stress testing guide
- [docs/MODERNIZATION.md](docs/MODERNIZATION.md) — Go 1.27 modernization gap matrix and design notes
- [CHANGELOG.md](CHANGELOG.md) — Version history and Apache 2.0 upstream attribution (`masterzen/winrm-cli`)
- [SECURITY.md](SECURITY.md) — Security policy and vulnerability reporting

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
