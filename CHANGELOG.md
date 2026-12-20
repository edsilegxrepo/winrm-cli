# Changelog

All notable changes to `github.com/edsilegxrepo/winrm-cli` are documented in this file.

## Attribution & License Notice

This project is an independently modernized fork and major redesign of
[`masterzen/winrm-cli`](https://github.com/masterzen/winrm-cli) (last upstream
commit `af1d5d0`, 2020-05-15), built on top of the actively maintained
[`masterzen/winrm`](https://github.com/masterzen/winrm) library (`da935e8`).
Original repository history (2016–2020) contains no Git tags and is preserved
below by commit date and revision.

Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).
In accordance with Section 4(b) of Apache 2.0, all modifications relative to
upstream `masterzen/winrm-cli` are summarized under `v2.0.0` below.

---

## v2.1.0 - 2026-12-19

### Added
- **Local Secret Protection via `secretprotector v0.1.1` (`internal/secrets`)**:
  - Added direct dependency `github.com/edsilegxrepo/secretprotector v0.1.1` (reuses existing `golang.org/x/sys v0.51.0`; zero new third-party modules).
  - Added JSON config fields `encrypted_password` (bound to canonical lowercased `winrm-cli:<host>:<user>` AAD), `encrypted_proxy` (`nil` AAD; overridden cleanly across layers by `--proxy` / `WINRM_PROXY`, rejected if both appear in the same JSON file), `master_key_file`, and `master_key_env`, plus `WINRM_MASTER_KEY_FILE` and `WINRM_MASTER_KEY_ENV`.
  - Auto-decrypts `v1:gcm:` values in `WINRM_PASSWORD` and `--password-env` (`nil` AAD); fails fast with exit `5` (`auth`) if no master key resolves (never sends literal ciphertext over WinRM).
  - Added `--master-key-file` and `--master-key-env` flags (no raw `--master-key` flag) and deterministic master-key precedence (`--master-key-file` > `--master-key-env` > config file > ambient `SECRETPROTECTOR_MASTER_KEY`).
  - Added `winrm-cli encrypt-secret` subcommand (stdin or hidden TTY prompt only, requires `--host` + `--username` together, `--aad` override mutually exclusive, rejects empty secrets and `--master-key-file -` stdin collision) and full bash/zsh/fish completions.
  - Added structured `secrets` preflight stage and actionable hints in `winrm-cli check` (text & `--json`) via `probe.SecretFailureReport`, `probe.SecretHint`, and `probe.IsSecretError`, honoring `--cmd-timeout` before secret resolution.
  - Mapped secret sentinels **before** substring matching in `transport.ClassifyError` (`ErrKeyAuth` → `5`, `ErrIntegrity` → `7`, `ErrKeyIO` → `8`).
  - Extended `scripts/e2e_winrm.sh` with `secretprotector` positive, AAD-mismatch, tampering, permission, and missing-key scenarios (plus optional standalone `secretprotector -aad` interop).

### Changed
- Renamed `scripts/test.sh` to `scripts/runtests.sh` and hardened it for Linux/WSL and native Windows Git Bash (`CALLER_PWD` resolution for `BIN=`, `cygpath -m` + `.exe` support, `has_c_compiler` check before `-race`, `MIN_COVERAGE` validation, `INT`/`TERM` exit traps, and temp `go build` for `RUN_E2E=1` when `BIN` is unset).
- Added compiler-isolated `internal/testutil` helpers (`MakePrivateTempDir`, `MakePrivateTempDirInWD`, `RestrictDirOwnerOnly`, `GrantUsersReadACE`, `GrantUsersWriteACE`, `MakeDirJunction`, `IsSymlinkPrivError`) and updated tests so **all 10 `internal/*` packages pass `-race` natively on both Windows (`80.0%`) and Linux/WSL (`82.8%`)**.

### Fixed
- **Windows `RestrictPrivateFile` (`internal/fsutil/perm_windows.go`)**: Fixed `Access is denied` failures in `gencert`, `download`, `WriteNewFile`, `WriteAtomicScoped`, and `StreamAtomicScoped` on Windows by reopening a `READ_CONTROL|WRITE_DAC` handle via `kernel32.dll` `ReOpenFile` directly from `f.Fd()` (100% handle-based, zero TOCTOU); replaced deprecated `GetCurrentProcessToken()` with `OpenProcessToken`, cached well-known SIDs via `sync.Once`, and added `#nosec G103` (clearing the pre-existing `gosec` warning).
- Redacted raw proxy URLs on `url.Parse` failures in `internal/config`, `internal/probe`, and `internal/transport` (preventing credential leaks on malformed `--proxy` values).
- Un-ignored `internal/secrets/` in `.gitignore` (`!internal/secrets/`) while keeping all other `secrets/` directories ignored.

---

## v2.0.0 - 2026-12-18

Major Go 1.27 modernization, breaking subcommand CLI redesign, security hardening,
modular architecture, Windows/Linux portability, high-throughput streaming file
transfers, and live Windows end-to-end verification (consolidated in
[`docs/MODERNIZATION.md`](docs/MODERNIZATION.md)).

### Module & Project Structure
- Renamed Go module path from `github.com/masterzen/winrm-cli` to
  `github.com/edsilegxrepo/winrm-cli` (keeping `github.com/masterzen/winrm`
  unchanged as the underlying library dependency).
- Upgraded module target to **`go 1.27`** (`errors.AsType`, `os.Root`,
  `sync.WaitGroup.Go`, `cmp.Or`, `slices.Contains`, `net/netip`, `log/slog`,
  `runtime/debug.ReadBuildInfo`, `testing.T.Context`/`Chdir`/`Setenv`,
  `clear(pw)`).
- Refactored into a thin `cmd/winrm-cli` entrypoint over cohesive `internal/`
  packages: `cli` (split into `cli.go`, `flags.go`, `exec.go`, `script.go`,
  `transfer.go`, `gencert.go`), `config`, `transport`, `probe`, `script`,
  `transfer`, `certgen`, `completion`, and `fsutil` (with Unix/Windows build tags).
- Dropped obsolete dependencies (`github.com/mattn/go-isatty`,
  `gopkg.in/check.v1`) and removed `.travis.yml` and GitHub Actions workflows.
- Upgraded `golang.org/x/net` (`v0.65.0`), `golang.org/x/text` (`v0.45.0`), and
  `golang.org/x/crypto` (`v0.62.0`) (`govulncheck`: `No vulnerabilities found`).

### Added (Modernization Phases 1–3)
- Clean subcommand CLI: `exec`, `check`, `script`, `upload`, `download`,
  `gencert`, `completion` (`bash`/`zsh`/`fish`), `version`, and `help`
  (no legacy flag compatibility).
- Full `masterzen/winrm` auth parity: `basic`, `ntlm` (plain and `--encrypt`
  with `--ntlm-min-key-bits`), `kerberos` (plain and `--encrypt`, `--realm`,
  `--ccache`/`KRB5CCNAME`, `--krb-conf`, `--spn`), `credssp`
  (`--credssp-min-version`, default `5` blocking CVE-2018-0886 downgrade), and
  mutual TLS `cert` (`--client-cert`, `--client-key`).
- TLS & endpoint controls: `--https` (defaults to port `5986`), `--require-https`,
  `--cacert`, `--insecure`, `--tls-server-name`, `--tls-min-version` (`1.2`/`1.3`).
- WS-Man & transport controls: `--op-timeout`, `--cmd-timeout`
  (`transport.ApplyCmdTimeout` workaround), `--locale`, `--envelope-size`
  (enforces `MinEnvelopeSize = 16384`), `--proxy`, `--socks5`, `--retries`
  (`0–5`, capped exponential backoff with jitter), `--shell-id` reuse, trailing
  command arguments (`ExecuteWithContext(ctx, cmd, args...)`), `--powershell`,
  and `--ps-file`.
- Diagnostic probe (`check`): read-only DNS, TCP, TLS (cipher, protocol, DNS/IP
  SANs, expiry via `math.Floor`), and WinRM auth/shell open-close timing with
  actionable hints and text/JSON output.
- Strict script & file confinement: `os.Root` scoping, symlink/regular-file and
  post-open TOCTOU checks, Unicode control/C1/bidi-override sanitization,
  constant-time `--script-sha256` pinning, `--dry-run`, and single-shell batch
  execution (`script`).
- Configuration precedence: CLI flags > `WINRM_*` env vars > strict `0600` JSON
  `--config` file > defaults; `--password-env` and `--ask-pass` secret input;
  raw `WINRM_PASSWORD` preservation (allows matching `--password-env WINRM_PASSWORD`).
- Certificate generator (`gencert`): ECDSA (`p256`/`p384`/`p521`) and RSA
  (`2048`/`4096`), `--cn` (UPN SAN), `--valid-for` (backdated `5m` for clock
  skew), `--out-cert`, `--out-key` (mode `0600` + Windows protected NTFS DACL),
  `--force`, and same-path / hardlink rejection.
- Shell completion generator (`completion bash|zsh|fish`) with 1:1 subcommand
  flag parity tests (`TestCompletionFlagParity`).
- Structured `--json` output (with `SetEscapeHTML(false)` and `LimitedBuffer`
  O(1) UTF-8-safe truncation + `truncated` flag) and redacted `--debug` `slog`
  diagnostics.
- Live Windows E2E tooling: `scripts/winrm_env_setup.ps1` (PowerShell 5.1),
  `scripts/e2e_winrm.sh` (default `16 MiB` benchmark, `BENCH_MB`/`BENCH_ENVELOPE`/
  `BENCH_CONCURRENCY`), and `docs/E2E_HOWTO.md`.

### Security, Reliability & Exit Codes (Review Phases A–D)
- Granular exit codes (`internal/config/exit.go`) and JSON `error_code`:
  `0` OK, `1` runtime, `2` usage, `3` network, `4` TLS, `5` auth, `6` timeout,
  `7` integrity, `8` local I/O, `9` WS-Man fault; exact remote exit code
  preserved when a remote command completes.
- Cross-platform file permissions (`internal/fsutil`): POSIX checks on Unix and
  NTFS handle DACL verification/restriction (`golang.org/x/sys/windows` SDDL) on
  Windows, including `0600` downloaded files and `fsync` + Unix parent-dir sync
  in `WriteNewFile` / `WriteAtomicScoped` / `StreamAtomicScoped`.
- Secret hygiene: `clear(pw)` zeroing in `main`, proxy/password redaction in
  logs and error strings (`transport.RedactSecrets`), shared TLS base config in
  `probe` (including HTTP proxy tunneling with `bufferedConn`), and non-EOF
  read-error propagation in `transport.copyStream` without pipe deadlocks.
- Shared `internal/fsutil` helpers, `transport.LimitedBuffer`, and `openClientSession` /
  `openTransferSession`; resolved all `golangci-lint`, `gosec`, `staticcheck`,
  `nilness`, and `shellcheck` findings (`0 issues`).

### Performance & File Transfers (Review Phase E + Parallel Downloads)
- Replaced per-chunk PowerShell spawning and double-Base64 encoding with
  **persistent single-PowerShell raw binary streaming** (`OpenStandardInput` /
  `OpenStandardOutput` `.CopyTo`, single WS-Man Base64 pass, constant `< 1 MiB`
  RAM, atomic SHA-256 verification, TTY progress line with `\x1b[K` EOL clear).
- Added `transport.RawClient` (single shared `winrm.Transporter`) eliminating
  `masterzen/winrm`'s `ClientNTLM` `MaxConnsPerHost = 1` Receive/Send stall and
  `commandWriter.Write` shadowed `io.ErrShortWrite` bug (`command.go:243`).
- Added dynamic chunk sizing (`ChunkSizeForEnvelope`: `100 KiB` at default
  `153600` envelope, up to `256 KiB` at `512000`).
- Added **parallel byte-range downloads** (`--download-concurrency`, default
  `4`, range `1–16`, `download`-only) using concurrent `RawClient` shells with
  `FileShare::Read` and lock-free `WriteAt`; `< 1 MiB` downloads stay in one
  combined metadata+stream shell (`buildMetaOrSmallScript`).
- Reliable `rc.Signal` cancellation on consumer parse error (`atomic.Bool`) and
  `rangeWriter` overflow, plus `rc.Receive` stderr probing on early upload exit.
- Verified on live Windows Server (`CS-MAIN-VM208`, 1 Gbps LAN, `17 passed, 0 failed, 2 skipped`
  + `upload + exec` large `.ps1` + valid `--script-sha256` pin):
  - `34 B`: upload `656 ms`, download `655 ms`.
  - `10 MiB`: upload `1,134–1,251 ms`, download `5,762–5,788 ms` (`1` shell).
  - `16 MiB` (default `4` workers): upload `1,613 ms`, download `4,225 ms`.
  - `100 MiB`: upload **`6,546–7,086 ms` (~14–15 MiB/s)**; download
    `54,009 ms` (`1` shell, `1.85 MiB/s`) → **`15,540 ms` (`4` shells, `6.44 MiB/s`)**
    → `11,763–11,846 ms` (`6` shells) → **`10,345–10,426 ms` (`8` shells, `9.67 MiB/s`)**
    → `11,334 ms` (`16` shells).

### Known Upstream Limitations (`masterzen/winrm` `da935e8`)
- `http.go:106-112` unnamed return hides non-200 HTTP errors when response
  `Content-Type` is `application/soap+xml`.
- `command.go:88-109` checks `ctx.Done()` only between `Receive` polls
  (mitigated by `transport.ApplyCmdTimeout`).
- `command.go:243` shadows `sendInput` error with `io.ErrShortWrite` (bypassed
  by `transport.RawClient`; fallback path retries via `DoWithRetryIf`).
- Custom dialer/proxy constructors are absent upstream for encrypted NTLM and
  Kerberos, and HTTP proxy constructors are absent for cert auth.

---

## Upstream History (`masterzen/winrm-cli`, untagged)

### Revision `af1d5d0` - 2020-05-15
- `af1d5d0` Merge PR #9 (`masterzen/fix/101-winrm-cli-blocking-at-stdin`).
- `d033f70` Fix #101 — `winrm-cli` blocking while reading stdin.

### Revision `b03ddf8` - 2020-02-07
- `b03ddf8` Merge PR #7 (`tim-dawson-nv/master`).
- `2147ab1` Added `-ntlm` option to enable NTLM authentication and updated `winrm` library version.

### Revision `6924e6a` - 2020-02-05
- `6924e6a` Merge PR #8 (`tristanmorgan/build-update`).
- `3d32213` Enabled Go modules (`go.mod`).
- `d814aa3` Updated `Makefile` to work with Go modules.

### Revision `f12d18b` - 2020-01-31
- `f12d18b` Updated Docker build to work with Go modules.

### Revision `6f0c57d` - 2019-01-28
- `6f0c57d` Merge PR #6 (`song-jiang/base64-pass`).
- `f1479e0` (2019-01-27) Added argument supporting Base64-encoded password.

### Revision `c85a68e` - 2018-04-26
- `c85a68e` Merge PR #5 (`rgl/master`).
- `0392f89` Only execute when a command is provided on the command line.

### Revision `54bde3a` - 2017-09-15
- `54bde3a` Merge PR #4 (`netflash/master`).
- `e175c99` (2016-09-07) Added `Dockerfile`.

### Revision `9336d58` - 2016-06-07
- `9336d58` Merge PR #3 (`hoenirvili/small-fix-gencert`).
- `5ee7b6a` (2016-06-06) Removed `KeyUsageKeyEncipherment` extension from generated certificates.

### Revision `f064704` - 2016-05-23
- `f064704` Merge PR #1 (`masterzen/feature/use-split-library`).
- `e0f0ee4` Fixed build target path.
- `13f92e4` Added Travis CI build config.
- `03e236b` Managed dependencies with Godep.
- `b42cf9d` Switched to split `masterzen/winrm` library.
- `772a438` Initial implementation.
- `369bf07` Initial commit.
