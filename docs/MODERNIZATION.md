# `winrm-cli` Modernization Analysis & Implementation Plan

> Date: 2026-12-18  
> Target Go Version: **`go 1.27`** (`go_min_ver 1.27`)  
> Scope: Bringing `masterzen/winrm-cli` to full feature, security, and maintainability parity with `masterzen/winrm`.

---

## 1. Repository Baseline & Context

| Repository | Local Path | Commit | Date | `go.mod` Baseline | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `masterzen/winrm` (library) | `/usr/src/packages/BUILD/winrm` | `da935e8` | Dec 2026 | `go 1.24.0` | Active, well-maintained |
| `masterzen/winrm-cli` (upstream CLI) | `/usr/src/packages/BUILD/winrm-cli` | `af1d5d0` | May 2020 | `go 1.13`, `winrm v0.0.0-20190308153735-1d17eaf15943` | Dormant (no Kerberos) |
| `yo000/winrm-cli` (reference fork) | Removed from `BUILD/` (legacy ref) | `596db55` | Dec 2021 | `go 1.13`, `winrm v0.0.0-20190308153735-1d17eaf15943` | Dormant (basic Kerberos only) |

### Key Takeaways
- **Zero breaking API changes:** Legacy `winrm-cli` already compiles cleanly against `masterzen/winrm` at `da935e8` under `go1.27.5`.
- **Clean base & breaking CLI allowed:** Build directly on **`masterzen/winrm-cli` (`af1d5d0`)** without preserving legacy CLI quirks or `yo000` stopgap flags. Replace overloaded boolean flags with clean subcommands (`exec`, `check`, `script`, `upload`, `download`, `gencert`, `completion`, `version`).
- **Modular Go architecture:** Organize as a thin `cmd/winrm-cli` entrypoint over cohesive `internal/` packages with strict dependency boundaries, zero package-global mutable state, and interfaces at I/O/transport seams for unit testing.
- **Target module floor:** **`go 1.27`** (unlocks Go 1.24–1.27 stdlib features cleanly; note that `masterzen/winrm` stays compatible at its `go 1.24.0` floor).
- **Drop obsolete dependencies:**
  - Replace `github.com/mattn/go-isatty` with `golang.org/x/term.IsTerminal` (already required for `-ask-pass`).
  - Replace unmaintained `gopkg.in/check.v1` in `certgen_test.go` with standard library `testing`.
- **Estimated effort:**
  - Phase 1 (Core parity, security, `flag.NewFlagSet`, Go 1.27 refactor): ~3–5 hours
  - Phase 2 (Configurability, secret hygiene, dialer/proxy support): ~2–3 hours
  - Phase 3 (Comprehensive tests, docs & repo hygiene): ~2–4 hours

---

## 2. Feature & API Gap Matrix (`winrm` `da935e8` vs `winrm-cli` `af1d5d0`)

| Feature / Area | `masterzen/winrm` (`da935e8`) | `winrm-cli` (`af1d5d0`) | Notes / Source-Verified Nuances |
| :--- | :--- | :--- | :--- |
| **Basic Auth** | `clientRequest` (default) | Supported | `Post()` uses `context.Background()` (`http.go:88`) |
| **NTLM Auth** | `ClientNTLM` | `-ntlm` | Pins 1 keep-alive TCP connection (`ntlm.go:24-29`) |
| **NTLM Message Encryption** | `NewEncryptionWithSettings("ntlm", &Settings{NTLMKeyExchangeOptions})` | Missing | No custom dialer or proxy constructor (`dial`/`proxyfunc` unexported) |
| **NTLM Min Key Strength** | `NTLMKeyExchangeOptions.MinimumKeyBits` (`0`, `40`, `56`, `128`) | Missing | Also applies to CredSSP pubKeyAuth inner NTLM exchange (`credssp.go:263-267`) |
| **Kerberos Auth** | `NewClientKerberos(&Settings{...})` | Missing | Does **not** read `KRB5CCNAME`; does **not** derive `SPN` or `Realm` (`kerberos.go:117-160`). `NewEncryptionWithSettings("kerberos", ...)` just wraps `NewClientKerberos` — use one code path |
| **Kerberos Message Encryption** | `Settings.WinRMMessageEncryption` | Missing | Eliminates `AllowUnencrypted=true` over HTTP |
| **Kerberos Dialer / Proxy** | Not supported | Missing | `ClientKerberos` has no `*WithDial` / `*WithProxyFunc` constructor (`kerberos.go:49-82`) |
| **CredSSP Auth** | `NewClientCredSSP()` | Missing | Serialized single connection; **no interactive stdin**. `MinimumVersion` defaults to `0` (protocol floor v2, **vulnerable to CVE-2018-0886 downgrade** unless set to **`5`**; `credssp.go:256-261`) |
| **Mutual TLS / Client Cert Auth** | `ClientAuthRequest` (`Endpoint.Cert`, `Endpoint.Key`) | `-gencert` only; cannot load certs | Requires `-https` (`auth.go:23-65`); supports `NewClientAuthRequestWithDial` (no proxy func constructor) |
| **TLS Server Name (SNI/SAN)** | `Endpoint.TLSServerName` | Missing | Set on `Endpoint` struct field (not a `NewEndpoint` arg) |
| **Custom `tls.Config`** | `Endpoint.TLSConfig` | Missing | Cloned per connection (`endpoint.go:42-52`); Go 1.24+ negotiates `X25519MLKEM768` by default. Does **not** apply to CredSSP's inner tunneled TLS |
| **PowerShell Execution** | `winrm.Powershell(psCmd)` | Missing | Silently returns `""` on encoding error (`powershell.go:11-27`) — CLI **must** check and fail |
| **Context Cancellation** | `RunWithContext` / `RunWithContextWithInput` | Missing (`Run` / `RunWithInput`) | Sends remote `command.Stop()`; does **not** cancel an in-flight HTTP read (`http.go:88`, `kerberos.go:153`) |
| **WinRM Request Parameters** | `Parameters.{Timeout,Locale,EnvelopeSize}` | Hardcoded `DefaultParameters` | Must copy `*winrm.DefaultParameters` before mutating |
| **Custom Dialer (`Parameters.Dial`)** | **Ignored** when `TransportDecorator != nil` (`client.go:51-57`) | Missing | Must pass dialer via transport-specific `*WithDial` constructors, and reject `-socks5` for transports that lack one (`kerberos`, encrypted `ntlm`) |
| **Output Writer Error Propagation** | Returned by response parsers (`da935e8`) | Automatic after dep bump | — |
| **Shell Arguments (`ExecuteWithContext(ctx, cmd, args...)`)** | `Shell.ExecuteWithContext(ctx, command, arguments...)` (`shell.go:19`) | Missing — `flag.Arg(0)` **silently drops `flag.Args()[1:]`** | Pass trailing args as WinRS `<Arguments>` elements (or reject extra args with `-powershell`) |
| **Multi-Command Shell Reuse** | `Client.CreateShell()` / `Client.NewShell(id)` (`client.go:79-99`) | Missing (1 shell per command) | Optional `-shell-id` / batch mode avoids shell setup overhead per command |
| **Structured WS-Man Faults** | `*winrm.ExecuteCommandError` (`response.go:16-34`) | Missing | Inspect via Go 1.26 `errors.AsType[*winrm.ExecuteCommandError](err)` for clear diagnostics |
| **Proxy Function Override** | `NewClientWithProxyFunc`, `NewClientNTLMWithProxyFunc`, `NewClientCredSSPWithProxyFunc` | Missing (`ProxyFromEnvironment` only) | Supported for `basic`, unencrypted `ntlm`, `credssp` only (`kerberos`, encrypted `ntlm`, `cert` lack constructors) |
| **ECDSA Client Cert Generation** | N/A (already coded in `certgen.go:126-130,199-213`) | Hardcoded `Method: RSA` in `winrm.go` | Expose `-key-type rsa\|ecdsa` and `-curve p256\|p384\|p521` |
| **CLI Version Flag** | N/A | Missing | Inject via `-X main.version=...`; fall back to `debug.ReadBuildInfo()` |
| **Shell Completions** | N/A | Missing | `completion bash\|zsh\|fish` subcommand; integrates with RPM `%global completion_cmd` |
| **Diagnostic Probe** | `CreateShell()` + `Close()` | Missing | `-check`: TCP, TLS cert/cipher/SNI, auth, shell open/close, latency breakdown — zero payload execution |
| **Batch Script Mode** | `CreateShell()` + loop `ExecuteWithContext` | Missing | `-script <file>` with strict `os.Root` path confinement, control-char/bidi sanitization, size/line caps, optional SHA-256 pin & `-dry-run` |
| **Structured JSON Output** | N/A | Missing | `-json`: emit `{exit_code, stdout, stderr, duration_ms, ...}` for CI/automation |
| **Small-File Transfer** | Via `winrm.Powershell` | Missing | `-upload` / `-download`: chunked base64 + SHA-256 verification, `os.Root` local confinement, size cap |
| **Env / Config Defaults** | N/A | Missing | `WINRM_*` env vars & optional `-config <file>` (enforces strict `0600` file perms when holding non-public defaults; CLI flags always override) |
| **Transient Retries** | N/A | Missing | Opt-in `-retries` with exponential backoff + jitter for idempotent commands/probes |

---

## 3. Existing Bugs, Security & Hygiene Findings

### `winrm.go`
1. **World-readable private key:** `-gencert` writes `priv.pem` with mode `0644` instead of `0600`.
2. **Silent file overwrite:** `-gencert` unconditionally overwrites `cert.cer` / `priv.pem` with no `-out-cert`/`-out-key` flags or overwrite guard.
3. **Deprecated APIs:** Uses `io/ioutil` (`ReadFile`/`WriteFile`) instead of `os.ReadFile`/`os.WriteFile`.
4. **Global state mutation:** `params := winrm.DefaultParameters` mutates package-global state; copy via `params := *winrm.DefaultParameters`.
5. **Untestable `main()` & skipped defers:** Parses global `flag.CommandLine` and calls `os.Exit(1)` inside `check()`, bypassing `defer cancel()` and cleanup.
6. **Errors written to stdout:** `check()` prints errors with `fmt.Println` instead of `os.Stderr`.
7. **Unbuffered piped stdin:** `winrm/client.go:199-201` notes 1 byte read from stdin sends 1 SOAP HTTP packet. Wrap non-TTY `os.Stdin` in `bufio.NewReaderSize(os.Stdin, 32*1024)`.
8. **HTTPS default port footgun:** `-port` defaults to `5985` even when `-https` is set.
9. **Secrets on argv:** `-password` is only accepted on the command line (visible in `ps` and shell history).
10. **Mutual exclusion missing:** Auth mode flags must be explicitly validated so conflicting selections fail instead of silently overriding each other.
11. **Weak RSA fallback:** `pickSizeCert` silently falls back to `2048` on typos instead of returning an error, and allows `512`/`1024`-bit RSA keys.
12. **Trailing command arguments silently dropped:** `cmd = flag.Arg(0)` ignores `flag.Args()[1:]` without error (e.g., `winrm-cli ... dir C:\` runs `dir` only).
13. **Unused ECDSA code in `certgen.go`:** `genKeyEcdsa` (`P224`/`P256`/`P384`/`P521`) is implemented and tested, yet never exposed by any CLI flag.

### `certgen.go` & `certgen_test.go`
1. Uses `interface{}` instead of `any` (`certgen.go:111,187,216`).
2. Drops underlying errors instead of wrapping with `%w` (`certgen.go:122,129,170,180,229`).
3. Sets `Version: 2` (`certgen.go:155`), which `x509.CreateCertificate` ignores (it always emits X.509v3).
4. `RSA KeyType = iota` (`certgen.go:54`) shares the `const` block with `P224..P521`, coupling `RSA == 4` and `ECDSA == 5`. Separate curve and key-type `const` blocks.
5. `NewCert` returns `(string, string, error)` instead of `([]byte, []byte, error)`.
6. `certgen_test.go` depends on unmaintained `gopkg.in/check.v1` instead of stdlib `testing`.

### Repository / Build Metadata
1. `go.mod` targets `go 1.13` and 2019 `masterzen/winrm`.
2. `README.md` cites Go `1.5+`, `AllowUnencrypted=true` for Kerberos, and omits encryption/CredSSP/cert-auth docs.
3. `Makefile` builds `$(GOPATH)/bin/winrm` instead of `winrm-cli`.
4. `.travis.yml` is obsolete; no CI workflow or CLI unit tests exist.

---

## 4. Target Go 1.27 Features & Patterns

| Feature | Min Go | Concrete Usage in `winrm-cli` |
| :--- | :---: | :--- |
| `cmp.Or` | 1.22 | Default chains: `cmp.Or(cfg.KrbCCache, trimFilePrefix(os.Getenv("KRB5CCNAME")))`, `cmp.Or(cfg.SPN, "HTTP/"+cfg.Hostname)` |
| `slices.Contains` | 1.21 | Validate `--auth`, `--ntlm-min-key-bits`, `--tls-min-version`, `--rsa-bits`, `--curve` |
| `strings.CutPrefix` | 1.20 | Strip optional `FILE:` prefix from `KRB5CCNAME` |
| `net/netip.ParseAddr` | 1.18 | Detect IPv4/IPv6 literals for Kerberos SPN warning |
| `flag.NewFlagSet` + `errors.Join` | 1.20 | Testable flag parsing; report all validation errors together |
| `os.Root` | 1.24 | Scoped, symlink-safe I/O for `-gencert` (`cert.cer` / `priv.pem`), `-script` (confinement root), and `-upload`/`-download` local files |
| `crypto/subtle` | 1.18+ | Constant-time SHA-256 pin comparison (`-script-sha256`) |
| `unicode/utf8` | 1.18+ | Strict UTF-8 validation and control/bidi-override stripping in `-script` |
| `encoding/json` | 1.18+ | Deterministic `-json` output for command results and `-check` diagnostics |
| `testing.T.Context()` | 1.24 | Cancellation tests without manual `WithCancel` + `t.Cleanup` |
| `testing.T.Setenv` / `TempDir` / `Chdir` | 1.24 | Isolated tests for `-password-env`, `KRB5CCNAME`, `-cacert`, `-client-cert`, `-gencert` |
| `sync.WaitGroup.Go` | 1.25 | Cleaner goroutine launching in concurrent tests/helpers |
| `errors.AsType[E](err)` | 1.26 | Clean typed error checks — e.g., `errors.AsType[*winrm.ExecuteCommandError](err)` for WS-Man SOAP faults |
| `log/slog` | 1.21 | Optional `-debug` structured stderr diagnostics (secrets redacted) |
| `runtime/debug.ReadBuildInfo()` | 1.18 | Fallback version info when built without `-X main.version` |
| `crypto/tls` (PQ default) | 1.24+ | `MinVersion: tls.VersionTLS12` / `VersionTLS13` (negotiates `X25519MLKEM768` automatically) |
| `golang.org/x/term.IsTerminal` | — | Replaces `github.com/mattn/go-isatty` (reuses dep needed for `-ask-pass`) |
| `any`, `%w`, `os.ReadFile`/`WriteFile` | 1.18+ | Clean up `winrm.go` and `certgen.go` |

> **Do not use `runtime/secret`:** on `go1.27.5` it is gated behind build constraints (`GOEXPERIMENT=runtimesecret`) and unavailable in standard builds.

---

## 5. Target CLI Design & Behavior Contract (Clean Break)

Legacy CLI compatibility is **not** required. Replace overloaded boolean mode flags (`-ntlm`, `-kerberos`, `-credssp`, `-encoded`, `-gencert`, `-check`, `-script`, `-upload`, `-download`) with explicit subcommands and consistent `--flag` syntax:

```text
winrm-cli exec     [connection/auth flags] [exec flags] [--] <command> [args...]
winrm-cli check    [connection/auth flags] [--json]
winrm-cli script   [connection/auth flags] [script flags] <file>
winrm-cli upload   [connection/auth flags] [transfer flags] <local> <remote>
winrm-cli download [connection/auth flags] [transfer flags] <remote> <local>
winrm-cli gencert  [cert flags]
winrm-cli completion <bash|zsh|fish>
winrm-cli version  (and top-level --version for pkg-verify.sh)
```

> **Removed legacy clutter:** `-ntlm`, `-kerberos`, `-credssp` boolean aliases (replaced by `--auth`), `-encoded` (base64 plaintext password on argv — use `--password-env` or `--ask-pass`), weak `512`/`1024`-bit RSA keys, and silent `2048` fallback on invalid `--rsa-bits`.

### Common Connection, Auth & TLS Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host` | `""` (required) | Target hostname or IP address |
| `--port` | `0` (auto: `5985` HTTP / `5986` HTTPS) | WinRM TCP port |
| `--https` | `false` | Use HTTPS transport |
| `--auth` | `basic` | Explicit auth mode: `basic`, `ntlm`, `kerberos`, `credssp`, `cert` |
| `--username` | `""` | Account username (not used for `cert` or ccache-only `kerberos`) |
| `--password` | `""` | Plaintext password (discouraged — warns on stderr; prefer `--password-env` or `--ask-pass`) |
| `--password-env` | `""` | Env var holding password (mutually exclusive with `--password` / `--ask-pass`) |
| `--ask-pass` | `false` | Interactive prompt via `golang.org/x/term.ReadPassword` |
| `--encrypt` | `false` | Enable SOAP message encryption for `ntlm` or `kerberos` |
| `--ntlm-min-key-bits` | `0` | Minimum NTLM key strength (`0`, `40`, `56`, `128`) for encrypted NTLM **and** CredSSP pubKeyAuth |
| `--credssp-min-version` | `5` | Minimum CredSSP version (`ClientCredSSP.MinimumVersion`; `5` blocks CVE-2018-0886 downgrade; `2`–`4` only for legacy targets) |
| `--realm` | `""` | Kerberos realm (required for password-based Kerberos) |
| `--ccache` | `""` | Kerberos ccache path (falls back to `KRB5CCNAME`, stripping `FILE:`) |
| `--krb-conf` | `/etc/krb5.conf` | Path to `krb5.conf` |
| `--spn` | `HTTP/<host>` | Kerberos SPN override |
| `--client-cert` | `""` | PEM client certificate (required with `--auth cert`) |
| `--client-key` | `""` | PEM client private key (required with `--auth cert`) |
| `--insecure` | `false` | Skip TLS certificate verification |
| `--cacert` | `""` | PEM CA certificate bundle |
| `--tls-server-name` | `""` | Override TLS SNI / hostname check (`Endpoint.TLSServerName`) |
| `--tls-min-version` | `1.2` | Minimum TLS version (`1.2` or `1.3`) via `Endpoint.TLSConfig` |
| `--timeout` | `60s` | HTTP `ResponseHeaderTimeout` (`Endpoint.Timeout`) |
| `--op-timeout` | `PT60S` | WS-Man `OperationTimeout` (`Parameters.Timeout`, ISO-8601) |
| `--cmd-timeout` | `0s` (none) | Overall Go `context.WithTimeout` deadline; sends remote `command.Stop()` on expiry |
| `--locale` | `en-US` | WinRM locale (`Parameters.Locale`) |
| `--envelope-size` | `153600` | WinRM max SOAP envelope size (`Parameters.EnvelopeSize`) |
| `--proxy` | `""` | HTTP/HTTPS proxy URL via `*WithProxyFunc` (`basic`, unencrypted `ntlm`, `credssp` only) |
| `--socks5` | `""` | SOCKS5 proxy `host:port` (`basic`, unencrypted `ntlm`, `credssp`, `cert` only) |
| `--retries` | `0` | Opt-in retry count (`0`–`5`) with exponential backoff + jitter for transient network/5xx errors |
| `--config` | `""` | Optional strict JSON config file (`encoding/json`; rejects mode `& 0o077 != 0`; precedence: flags > `WINRM_*` > config > defaults) |
| `--json` | `false` | Emit structured JSON output (`exec`, `check`, `script`, `upload`, `download`) |
| `--debug` | `false` | Structured `log/slog` diagnostics on `os.Stderr` (secrets redacted) |

### Subcommand-Specific Flags

| Subcommand | Flags | Description |
| :--- | :--- | :--- |
| `exec` | `--powershell`, `--ps-file <path>`, `--script-root <dir>`, `--script-sha256 <hex>`, `--shell-id <id>` | Run command + trailing args via `ExecuteWithContext`, or wrap via `winrm.Powershell` |
| `check` | *(common flags + `--json`)* | Read-only diagnostic probe (zero payload): DNS, TCP, TLS cert/expiry/cipher/SNI, auth & shell open/close |
| `script` | `--script-root <dir>`, `--script-sha256 <hex>`, `--dry-run`, `--shell-id <id>` | Execute sanitized command batch over one WinRM shell |
| `upload` / `download` | `--local-root <dir>`, `--max-transfer-mb 10`, `--force` | Chunked base64 PowerShell transfer, SHA-256 verified |
| `gencert` | `--key-type ecdsa\|rsa` (default `ecdsa`), `--curve p256\|p384\|p521`, `--rsa-bits 2048\|4096`, `--out-cert cert.cer`, `--out-key priv.pem`, `--force` | Generate self-signed X.509 client cert & key (`priv.pem` mode `0600` via `os.Root`) |
| `completion` | `<bash\|zsh\|fish>` | Emit shell completion script (pairs with RPM `%global completion_cmd completion`) |
| `version` | *(none)* | Print version (`-X main.version` or `debug.ReadBuildInfo()`) |

### Strict Path & Script Sanitization Policy (`-script`, `-ps-file`, `-upload`, `-download`)

1. **Path confinement (zero traversal / symlink escape):**
   - Resolve `-script-root` (default: current working directory) via `filepath.Abs` + `filepath.EvalSymlinks`; reject if it is not an existing directory.
   - Require the script/file path to be relative to `-script-root` (or canonicalize and verify containment with `filepath.Rel` not starting with `..`).
   - Open strictly through Go 1.24 **`os.Root`** (`root.Stat` / `root.Open`) so symlink swaps (TOCTOU) and `..` escapes fail at the OS/path level.
   - Reject symlinks (`mode&os.ModeSymlink != 0`), directories, FIFOs, sockets, and device nodes (`!mode.IsRegular()`).
   - Reject group- or world-writable script/config files (`mode&0o022 != 0`; config files require `mode&0o077 == 0`).
2. **Size & resource caps:**
   - `-script`: max file size `1 MiB`, max `500` executable commands, max `8 KiB` per command line (fail fast before opening any remote connection).
   - `-ps-file`: max file size `512 KiB` (respecting WinRM envelope/argv limits).
   - `-upload` / `-download`: default max `10 MiB` (`-max-transfer-mb`, capped), SHA-256 verified end-to-end, refuse local/remote overwrite unless `-force`.
3. **Content sanitization & injection prevention (`-script` / `-ps-file`):**
   - Require valid UTF-8 (`utf8.Valid`); allow optional leading UTF-8 BOM only by stripping it explicitly.
   - Reject NUL bytes (`\x00`), ASCII control chars (`\x01`–`\x08`, `\x0b`, `\x0c`, `\x0e`–`\x1f`, `\x7f`), and dangerous Unicode formatting/bidi-override characters (U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, U+2060) that can spoof reviewed scripts.
   - Normalize CRLF → LF; trim blank lines and `#`-comment lines for `-script`; reject empty scripts.
   - Enforce `-script-sha256` (when set) using `crypto/subtle.ConstantTimeCompare` on the raw file bytes before parsing.
   - Always treat remote PowerShell paths/arguments in `-upload`/`-download` as **data**, never raw interpolated script strings (encode paths via Base64 UTF-8 or strict single-quote escaping, and reject control chars/NULs in `-remote-path`).
   - Provide `-dry-run` so operators can inspect the exact sanitized command list (with indices and SHA-256 digest) before execution.
   - *Security boundary note:* sanitization prevents binary smuggling, path traversal, symlink/TOCTOU attacks, and hidden Unicode/control-character spoofing; it does not restrict authorized operator commands inside a verified script.

### Strong Diagnostic Probe (`-check`)

When `-check` is passed (zero remote payload execution):
1. **DNS & Address Resolution:** resolve hostname, log IPv4/IPv6 results, flag IP literals under Kerberos when `-spn` is unset.
2. **TCP Reachability:** dial `host:port` (honoring `-timeout` / `-socks5` / `-proxy`) and measure TCP connect latency.
3. **TLS Inspection (when `-https`):** report negotiated TLS version, cipher suite, ALPN, SNI (`TLSServerName`), peer cert subject/issuer/SANs, `NotBefore`/`NotAfter`, days remaining (warn `< 30` days), and whether `-insecure` bypassed verification.
4. **Auth & WinRM Shell Handshake:** validate Kerberos config/ccache presence & ticket expiry (if applicable), check CredSSP `MinimumVersion` (warn if `< 5`), check NTLM min key bits, call `CreateShell()` and immediately `Close()`.
5. **Summary Output:** human-readable pass/fail per stage (with timings and actionable remediation hints) or machine-readable JSON when combined with `-json`. Exit `0` only if every stage succeeds; exit `1` on probe failure (never prints passwords, tokens, or private keys).

### Validation & Exit-Code Contract
- Use `errors.Join` to report all invalid flag combinations at once.
- **Exit codes:** `0` success / `-version`, `1` runtime/transport error, `2` CLI usage/validation error, or the exact remote command exit code when execution completes.
- **Validation rules:**
  - Reject invalid `--auth` values and require matching credentials (`--realm` for password Kerberos, `--client-cert` + `--client-key` + `--https` for `cert`).
  - Require `-client-cert` and `-client-key` together, and require `-https` for `cert` auth.
  - Reject `-encrypt` with `basic`, `cert`, or `credssp` (HTTPS/CredSSP already encrypt transport).
  - Reject `-ntlm-min-key-bits` outside `{0, 40, 56, 128}`.
  - Reject `-credssp-min-version` outside `2..5`.
  - Reject `-tls-min-version` outside `{"1.2", "1.3"}`.
  - Reject `-socks5` with `kerberos` or encrypted `ntlm` (library lacks `*WithDial` constructors).
  - Reject `-proxy` with `kerberos`, encrypted `ntlm`, or `cert` (library lacks `*WithProxyFunc` constructors), and reject combining `-proxy` with `-socks5`.
  - Reject extra positional args with `-powershell` / `-ps-file`; reject combining `-ps-file` with positional command args.
  - Pass trailing args (`flag.Args()[1:]`) via `shell.ExecuteWithContext(ctx, cmd, args...)` so arguments are never silently dropped.
  - Inspect `*winrm.ExecuteCommandError` via `errors.AsType` for clear WS-Man SOAP fault reporting.
  - Require `-realm` for Kerberos password auth (when neither `-ccache` nor `KRB5CCNAME` is set).
  - Warn on stderr when `-kerberos` targets an IP literal (`netip.ParseAddr`) with no explicit `-spn`.
  - Reject `--password` combined with `--password-env` or `--ask-pass` (and warn on stderr when `--password` is used).
  - Reject empty result from `winrm.Powershell(cmd)`.
  - Refuse to overwrite existing `-out-cert`/`-out-key` unless `-force` is set.
  - Write all CLI errors and warnings to `os.Stderr`.
  - Wrap execution in `signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)`.
  - Always pass `stdin = nil` for `credssp`; wrap non-TTY `os.Stdin` in `bufio.NewReaderSize(os.Stdin, 32*1024)` for all other transports.

---

## 6. Modular Architecture & Package Layout

Follow standard Go project layout with thin `cmd/` wiring, cohesive single-responsibility `internal/` packages, unidirectional dependencies (`cli` → domain packages → `config`/`transport`), and interfaces at I/O/network boundaries for deterministic unit tests:

```text
winrm-cli/
├── cmd/
│   └── winrm-cli/
│       └── main.go               # Thin entrypoint: signal.NotifyContext, exit codes, version var
├── internal/
│   ├── cli/                      # Subcommand router, flag.NewFlagSet parsing, text/JSON presenters
│   ├── config/                   # Config struct, WINRM_* & 0600 file loader, errors.Join validation
│   ├── transport/                # Endpoint, Parameters, TLSConfig, auth builders, dialer/proxy, retry
│   ├── probe/                    # Read-only diagnostic probe (DNS, TCP, TLS, auth/shell handshake)
│   ├── script/                   # os.Root confinement, UTF-8/ctrl/bidi sanitizer, SHA-256 pin, batch runner
│   ├── transfer/                 # Chunked base64 PowerShell upload/download, SHA-256, safe path encoding
│   ├── certgen/                  # Self-signed X.509 ECDSA/RSA generator ([]byte, os.Root, 0600 key)
│   └── completion/               # bash / zsh / fish completion script generators
├── docs/MODERNIZATION.md
├── go.mod                        # go 1.27
├── Makefile                      # build ./cmd/winrm-cli, build-windows, vet, test
└── README.md                     # Updated Go 1.27+, subcommands, security & diagnostic docs
```

**Modularity Rules:**
- Zero package-global mutable state (no global `flag.CommandLine`, no mutating `winrm.DefaultParameters`).
- No `os.Exit()` inside `internal/` packages — return typed errors (or exit-code errors) up to `cmd/winrm-cli/main.go` so `defer` cleanup always executes.
- Every `internal/` package ships co-located `*_test.go` unit tests using stdlib `testing` (`t.Context()`, `t.Setenv()`, `t.TempDir()`, `t.Chdir()`).
- Keep functions small and single-purpose; accept `io.Reader`/`io.Writer`/`context.Context` explicitly rather than reading `os.Stdin`/`os.Stdout`/`os.Stderr` inside library logic.
- Redact secrets consistently (passwords, tokens, private keys) across `slog` debug output, errors, and `-json` results.

---

## 7. Phased Implementation Plan

### Phase 1 — Core Parity, Security & Go 1.27 Refactor (~3–5 hrs)
1. Set `go.mod` to `go 1.27`, upgrade `github.com/masterzen/winrm` to `da935e8`+, drop `github.com/mattn/go-isatty` and `gopkg.in/check.v1`, run `go mod tidy`.
2. **Create `cmd/winrm-cli` + `internal/{cli,config,transport,certgen}`:**
   - Thin `cmd/winrm-cli/main.go` (no `os.Exit` inside `internal/`; deferred cancels always run).
   - `internal/config`: `flag.NewFlagSet` + `errors.Join` validation + `cmp.Or` / `slices.Contains` / `strings.CutPrefix` / `netip.ParseAddr`; clean subcommand syntax (`--auth`, no legacy aliases or `-encoded`).
   - `internal/transport`: single `NewClientKerberos` path with `KRB5CCNAME` fallback (`FILE:` stripped), `--krb-conf`, `--spn`, `--encrypt`; NTLM with `--encrypt` and `--ntlm-min-key-bits`; CredSSP with `--credssp-min-version` (default `5` for CVE-2018-0886), `NTLMKeyExchangeOptions`, and no-stdin execution; `ClientAuthRequest` (HTTPS required); `--tls-server-name`; copy `*winrm.DefaultParameters`; buffered piped stdin (`bufio.NewReaderSize`).
   - `internal/certgen`: `os.Root` + `--out-cert`/`--out-key`/`--force`, `priv.pem` mode `0600`, `any`, `%w`, separated `const` blocks, remove ignored `Version: 2`, drop weak `512`/`1024`-bit RSA, default ECDSA `p256`, return `([]byte, []byte, error)`.
   - `version` subcommand + top-level `--version` with `debug.ReadBuildInfo()` fallback.
3. Verify cross-builds:
   - `CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=..." -o bin/winrm-cli ./cmd/winrm-cli`
   - `CGO_ENABLED=0 GOOS=windows go build -buildmode=pie -trimpath -buildvcs=false -ldflags "-s -w -X main.version=..." -o bin/windows/winrm-cli.exe ./cmd/winrm-cli`

### Phase 2 — Configurability, Diagnostics & Secret Hygiene (~3–4 hrs)
1. Wire `-op-timeout`, `-cmd-timeout`, `-locale`, `-envelope-size`.
2. Implement **`-check` diagnostic probe** (DNS, TCP, TLS cert/expiry/cipher/SNI, auth/ticket/CredSSP checks, `CreateShell()` + `Close()`, timing breakdown, `-json` support).
3. Wire `-json` structured output for command execution and `-check`.
4. Wire `-retries` (`0`–`5`) with exponential backoff + jitter for transient network/5xx errors.
5. Wire `-ps-file` (strict `os.Root` + UTF-8/control/bidi sanitization + optional `-script-sha256`).
6. Wire `-password-env` and `-ask-pass` (via `golang.org/x/term.ReadPassword`).
7. Wire `-tls-min-version` (`1.2` / `1.3`) via `Endpoint.TLSConfig`.
8. Implement implicit port `5986` when `-https` is set and `-port` was not passed (`flag.Visit`).
9. Wire `-proxy` via `*WithProxyFunc` and `-socks5` via `golang.org/x/net/proxy` + `*WithDial` (explicitly rejecting unsupported transports and `-proxy` + `-socks5`).
10. Expose `-key-type rsa|ecdsa` and `-curve p256|p384|p521` for `-gencert`.
11. Wire `-debug` using `log/slog` (redacted stderr output).

### Phase 3 — Batch Scripts, Transfers, Completions, Tests & Docs (~3–5 hrs)
1. Implement **`-script`** (`os.Root`, `-script-root`, regular-file/perm checks, size/line caps, UTF-8/control/bidi sanitization, optional `-script-sha256`, `-dry-run`, single-shell execution).
2. Implement **`-upload` / `-download`** (chunked base64 PowerShell, `os.Root` local confinement, safe encoded `-remote-path`, size cap, SHA-256 verification, `-force` overwrite guard).
3. Implement **`-config` & `WINRM_*` env defaults** (strict `0600` config file check; flags > env > config > defaults).
4. Implement **`completion bash|zsh|fish`** subcommand (wired to RPM `%global completion_cmd completion`).
5. Migrate `certgen_test.go` into `internal/certgen/certgen_test.go` using stdlib `testing` (and `t.TempDir()`).
6. Add co-located `internal/*/*_test.go` unit tests using `t.Context()`, `t.Setenv()`, `t.TempDir()`, `t.Chdir()`, covering:
   - Full auth mutual-exclusion matrix and `errors.Join` reporting.
   - `KRB5CCNAME` (`FILE:` prefix and bare path) fallback & `-realm` validation.
   - CredSSP `MinimumVersion` default `5`, downgrade bounds, and no-stdin dispatch.
   - `-socks5` rejection on `kerberos` and encrypted `ntlm`; `-proxy` rejection on `kerberos`, encrypted `ntlm`, and `cert`.
   - `-cert` HTTPS requirement and paired cert/key check.
   - `-gencert` `0600` key permission, overwrite refusal without `-force`, and `os.Root` scoping.
   - `-script` / `-ps-file` security suite: path traversal (`..`), symlink escape outside `-script-root`, FIFO/dir rejection, group/world-writable rejection, oversize/too-many-lines rejection, invalid UTF-8, NUL/control chars, Unicode bidi-override smuggling, `-script-sha256` match/mismatch, and `-dry-run`.
   - `-check` probe stages (text and `-json` output against `httptest.NewTLSServer`, ensuring redacted secrets).
   - `-upload`/`-download` path escaping and SHA-256 mismatch detection.
   - HTTPS implicit `5986` vs explicit `-port`, `Powershell` wrapping/empty check, `-config` permission rejection, `-retries` backoff, `-version` / `ReadBuildInfo` fallback, and exit codes (`0`/`1`/`2`).
7. Update `README.md` (Go `1.27+`, all auth/encryption modes, Kerberos without `AllowUnencrypted=true`, CredSSP CVE-2018-0886 & stdin limits, `-check` usage, `-script` security policy, `-upload`/`-download` limits).
8. Update `Makefile` (build `winrm-cli`, `build-windows`, `vet`, `test`) and remove obsolete `.travis.yml` (no GitHub Actions workflow needed).

---

## 8. Verification Checklist

> *Historical snapshot (`2026-12-18`, v2.0 baseline): for current post-v2.1.0 coverage, `secretprotector`, `auth_diag.go`, and 21-scenario E2E results, see [TESTING.md](../TESTING.md) and [ARCHITECTURE.md](../ARCHITECTURE.md).*

- [x] `go vet ./...` passes cleanly.
- [x] `go test ./...` passes cleanly (all migrated + new tests; `scripts/runtests.sh` runs `go vet` for Linux & Windows, `-race -coverprofile` enforcing `>=80%`, `golangci-lint`, `staticcheck`, `gosec`, `nilness`, and `shellcheck` — **`82.3%` total statement coverage**, all 5 linters `0 issues`, `govulncheck`: `No vulnerabilities found`).
- [x] `winrm-cli --version` prints injected version string matching `%{pkgver}`.
- [x] Linux static binary has no `PT_INTERP` (`pkg-verify.sh check`).
- [x] Windows PE32+ binary passes `pkg-verify.sh check-win`.
- [x] `-gencert` creates private key with mode `0600` and refuses overwrite without `-force`.
- [x] CredSSP defaults to `MinimumVersion: 5` and passes `stdin = nil`.
- [x] `-socks5` cleanly rejects `kerberos` and encrypted `ntlm`; `-proxy` cleanly rejects `kerberos`, encrypted `ntlm`, and `cert`.
- [x] Trailing positional command arguments pass through via `ExecuteWithContext` (never silently dropped).
- [x] `-ps-file` executes a local `.ps1` script cleanly without argv quoting issues.
- [x] `-cmd-timeout` triggers remote `command.Stop()` on expiry *(live verified: `--cmd-timeout 3s` cancelled `Start-Sleep 30` in `3s`, exit `91`; `transport.ApplyCmdTimeout` caps `OpTimeout`/`Timeout` so `winrm` polls observe `ctx.Done()` promptly)*.
- [x] `-check` passes/fails each stage accurately (DNS, TCP, TLS cert/expiry/CA, auth/ccache, shell open/close) in text and `-json` modes with zero secrets leaked.
- [x] `-script` / `-ps-file` reject `..` traversal, symlink escapes outside `-script-root`, non-regular files, writable permissions (`0o022`), oversize files, invalid UTF-8, NUL/control chars, and Unicode bidi overrides; `-script-sha256` matches constant-time.
- [x] `-upload` / `-download` verify SHA-256 end-to-end, enforce `os.Root` local confinement, and safely encode `-remote-path`.
- [x] `-config` rejects files with mode `& 0o077 != 0`; precedence `flags > WINRM_* > config > defaults` verified.
- [x] `completion bash|zsh|fish` emits valid non-empty completion scripts.
- [x] `-gencert -key-type ecdsa -curve p256` creates valid ECDSA cert/key (`0600`).
- [x] `KRB5CCNAME=FILE:/path` fallback works when `-ccache` is unset.
- [x] Remote non-zero exit codes propagate accurately (including `--json` output); CLI flag errors exit `2`.
- [x] Integration smoke tests against live Windows workgroup host (`CS-MAIN-VM208`, `192.168.200.43`, 1 Gbps LAN, `scripts/e2e_winrm.sh` — **`17 passed, 0 failed, 2 skipped`**): Basic/HTTPS (implicit `5986`, `-tls-server-name`, TLS 1.3), NTLM+`-encrypt`+`128`, CredSSP v5 (non-interactive, `--insecure` for lab SSP cert), X.509 ECDSA P-256 cert auth (TLS 1.3), `--powershell`, `--ps-file`, `script` single-shell batch + `--json`, `../` traversal (`exit 2`), bad `--script-sha256` (`exit 7`), `upload`/`download` JSON + overwrite guard + `0 B` + `2 MiB` parallel (`4` shells), `cmd /c exit 42` (`remote_exit`), granular exit codes (`2`/`3`/`4`), strict `--config` JSON (`0600` ok, `0644` exit `2`), `--cmd-timeout 3s` cancellation (`3s`, exit `91`). *Live `100 MiB` parallel transfer benchmark (SHA-256 verified): upload `6,546–7,086 ms` (~`14–15 MiB/s`); download `54,009 ms` (`1` shell, `1.85 MiB/s`) → `15,540 ms` (`4` shells default, `6.44 MiB/s`) → `11,763–11,846 ms` (`6` shells) → `10,345–10,426 ms` (`8` shells peak, `9.67 MiB/s`) → `11,334 ms` (`16` shells). Note: latest two `e2e_winrm.sh` additions (valid `--script-sha256` on `--ps-file` and large `>16 KiB` `.ps1`) pass `bash -n` and `shellcheck` (`0` issues), pending next live E2E run.*
- [ ] Integration smoke tests (AD domain-joined host required): Kerberos+`-encrypt` (`-ccache` & password).

---

## 9. Granular Exit-Code Contract

Defined in `internal/config/exit.go` (`config.Exit*` and `config.ErrorCodeLabel`):

| Code | Constant (`internal/config`) | JSON `error_code` | Meaning | Subcommands |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `ExitOK` | `"ok"` | Success (all stages / commands / transfer verified) | all |
| `1` | `ExitRuntime` | `"runtime"` | Generic / unclassified runtime error | all |
| `2` | `ExitUsage` | `"usage"` | CLI usage, flag parsing, config/env validation, or script policy rejection | all |
| `3` | `ExitNetwork` | `"network"` | DNS resolution failure, TCP unreachable, connection refused, proxy/SOCKS5 dial error | `check`, `script`, `upload`, `download`, `exec`* |
| `4` | `ExitTLS` | `"tls"` | TLS handshake failure, untrusted CA, SAN mismatch, expired cert, `--tls-min-version` | `check`, `script`, `upload`, `download`, `exec`* |
| `5` | `ExitAuth` | `"auth"` | HTTP 401/403, bad credentials, Kerberos config/ticket/ccache error, CredSSP/cert auth failure | `check`, `script`, `upload`, `download`, `exec`* |
| `6` | `ExitTimeout` | `"timeout"` | `--cmd-timeout` deadline exceeded or `SIGINT`/`SIGTERM` cancellation | `check`, `script`, `upload`, `download`, `exec`* |
| `7` | `ExitIntegrity` | `"integrity"` | SHA-256 mismatch (transfer or `--script-sha256` pin) | `script`, `upload`, `download`, `exec`* |
| `8` | `ExitLocalIO` | `"local_io"` | Local file I/O, permission (`0600`/`0o022`), symlink/TOCTOU, overwrite guard | `gencert`, `script`, `upload`, `download`, `exec`* |
| `9` | `ExitWSManFault` | `"wsman_fault"` | Structured `*winrm.ExecuteCommandError` SOAP fault | `check`, `script`, `upload`, `download`, `exec`* |
| *N* | *(remote)* | `"remote_exit"` | Exact non-zero remote exit code (`exec` / `script` when remote process completes) | `exec`, `script` |

> **Remote exit-code collision note (`*` on `exec` / `script`):** A remote Windows command can legitimately exit with `3`, `4`, `5`, etc. (e.g. `ERROR_PATH_NOT_FOUND = 3`, `ERROR_ACCESS_DENIED = 5`). Automation should inspect the JSON `"error_code"` and `"remote_exit_code"` fields rather than relying on integer exit codes alone. Pre-execution / transport failures return codes `3–9`; completed remote commands preserve the exact remote exit code. For `check`, `upload`, `download`, and `gencert`, codes `0, 2, 3–9` are unambiguous.

---

## 10. Known Upstream `masterzen/winrm` (`da935e8`) Limits & Workarounds

| Upstream Location | Behavior / Limitation | Workaround in `winrm-cli` |
| :--- | :--- | :--- |
| `http.go:106-112` | Unnamed return drops non-200 HTTP errors when `Content-Type` is `application/soap+xml`. | `internal/transport/raw.go` (`RawClient`) surfaces real HTTP/SOAP errors directly; tests note `text/plain` for synthetic 503 mocks against upstream client paths. |
| `command.go:88-109` | `ctx.Done()` is only checked between WS-Man `Receive` polls, delaying cancellation up to `OperationTimeout`. | `transport.ApplyCmdTimeout` caps `OpTimeout`/`Timeout` to the remaining deadline so polls observe cancellation promptly. |
| `command.go:242` | `n := min(EnvelopeSize-1000, len(data))` panics for `EnvelopeSize < 1000` and loops forever at `== 1000`. | `config.MinEnvelopeSize = 16384` enforced during config validation. |
| `command.go:243` | `if err := w.sendInput(...)` shadows `err` and returns `io.ErrShortWrite` instead of the underlying transport error. | Bypassed by `transport.RawClient` during streaming transfers; fallback paths retry via `transport.DoWithRetryIf`. |
| `ntlm.go:26` | `ClientNTLM` pins `MaxConnsPerHost = 1`, causing background `Receive` polling to block concurrent `Send` calls until timeout (15s/60s stalls). | `transport.RawClient` executes synchronous `Send`/`Receive` over a single shared `winrm.Transporter`. |
| `client.go:51-57` & constructors | `Parameters.Dial` is ignored; encrypted NTLM and Kerberos lack `*WithDial`/`*WithProxyFunc`, and cert auth lacks `*WithProxyFunc`. | `config.Validate()` explicitly rejects unsupported `--socks5` / `--proxy` + auth combinations instead of silently bypassing the proxy. |
| Windows `winrshost.exe` *(protocol)* | Single-shell WS-Man `ReceiveResponse` caps throughput at ~`96 KiB` per poll (~`50 ms`, ~`1.9 MiB/s`) regardless of `EnvelopeSize`. | `internal/transfer/parallel.go` uses parallel byte-range downloads (`--download-concurrency`, default `4`, range `1–16`) across concurrent `RawClient` shells. |

---

## 11. RPM Packaging Impact (`/usr/src/redhat/SPECS/winrm-cli-xg.spec`)

1. Set **`%global go_min_ver 1.27`** *before* `%include %{_sourcedir}/go-toolchain.inc`.
2. Set **`%global go_cmd_path ./cmd/winrm-cli`** to match the modular layout.
3. Update `URL:`, `Version:`, `gh_tag`, and `Source0:` to the modernized repo snapshot (`winrm-cli-main/` prefix).
4. Retire `winrm-cli_versioning.patch` (`Patch0`) and `winrm-cli_hardening.patch` (`Patch1`) once merged.
5. Keep `%global check_version %{pkgver}`, `%global go_version_ldflags -X main.version=%{pkgver}`, and enable **`%global completion_cmd completion`** once the subcommand is added.
6. Note: `go-toolchain.inc`'s `go_update_tree` runs `go get -u ./...`, which updates `go.mod` dependencies automatically (already compatible with `go 1.27`).
7. Run `rpmbuild --with windows --with archive --with deb --with testsuite --with lint -ba SPECS/winrm-cli-xg.spec` to verify all targets, lint, and tests.
