# Testing Documentation (`winrm-cli`)

Comprehensive reference for the automated unit/mock test suite, static quality gates, code coverage policy, and live Windows end-to-end (E2E) integration test suite for `github.com/edsilegxrepo/winrm-cli`.

> **Coverage gate:** Total statement coverage must be **≥ 80.0%** (enforced by `scripts/runtests.sh` via `MIN_COVERAGE`).  
> **Current verified baselines (`go1.27.5`, `-race`):** **Linux/WSL `83.0%` total** · **Native Windows `80.3%` total** — all 10 `internal/*` packages pass on **both** platforms (live Windows VM E2E: `20 passed, 0 failed, 1 skipped`).

---

## 1. Architecture, Design, and Principles

The test suite follows a **four-tier verification pyramid** designed around deterministic local tests, zero global mutable state, explicit I/O and transport seams, and mandatory live WinRM/WinRS validation before release:

1. **Pure unit & security-policy tests:** Table-driven tests using Go standard library `testing` (no external test framework), covering validation matrices, config/env precedence, error classification, secret redaction, `os.Root` confinement, UTF-8/bidi sanitization, X.509 generation, and shell completion parity.
2. **In-process SOAP/TLS mock listener tests (`httptest`):** Mock WinRM HTTP/HTTPS/proxy servers validate WS-Man XML actions (`transfer/Create`, `shell/Command`, `shell/Send`, `shell/Receive`, `shell/Signal`, `transfer/Delete`), TLS SAN/expiry/CA checks, parallel byte-range downloads, retries, timeouts, and cancellation — fast, offline, and race-tested (`-race`).
3. **Static analysis & coverage gate (`scripts/runtests.sh` / `make lint`):** Cross-OS `go vet` (Linux & Windows), `gofumpt`, `golangci-lint`, `staticcheck`, `gosec`, `nilness`, `shellcheck`, and enforced `>= 80.0%` coverage.
4. **Live Windows E2E & stress suite (`scripts/e2e_winrm.sh`):** Executes the compiled `winrm-cli` binary against a real Windows WinRM listener (TCP `5985` / `5986`) covering Basic, NTLM (`--encrypt 128`), CredSSP v5, mutual TLS client cert (`ECDSA P-256`), optional AD Kerberos, batch scripts, PowerShell `-File`, streaming/parallel transfers, granular exit codes, and `1–100 MiB` benchmarks.

### Core Principles
- **Zero global state & clean isolation:** Each test uses `t.TempDir()`, `t.Context()`, `t.Setenv()`, `t.Chdir()`, and ephemeral `httptest` ports. No shared mutable fixtures or lingering temp files.
- **Security-first negative testing:** Path traversal, symlink/hardlink aliasing, permissive file modes (`0666`/`0644`), weak crypto (`RSA-1024`, unsupported curves), plaintext JSON passwords, secret redaction, CVE-2018-0886 CredSSP downgrade floor, and SHA-256 mismatch are explicitly asserted.
- **Race safety:** Linux CI runs with `CGO_ENABLED=1` and `-race` across all packages, including concurrent parallel download workers.
- **Cross-platform parity:** Unix permission checks run under `//go:build !windows`; Windows builds are vetted via `GOOS=windows go vet ./...`.

```mermaid
flowchart TD
    Dev["Developer / CI Trigger"] --> Static["Tier 3: Static & Quality Gates"]
    Static --> VetL["go vet (linux)"]
    Static --> VetW["GOOS=windows go vet"]
    Static --> Lint["golangci-lint / staticcheck / gosec / nilness / shellcheck"]

    Dev --> Unit["Tier 1 & 2: Go Test Suite (-race -coverprofile)"]
    Unit --> Policy["Pure Unit Tests (config, certgen, completion, fsutil, script, classify)"]
    Unit --> Mock["In-Process httptest SOAP/TLS/Proxy Mocks (probe, script, transfer, transport, cli)"]
    Policy --> Cov["Coverage Gate (go tool cover -func >= 80.0%)"]
    Mock --> Cov

    Cov --> Build["Build Binary (make build -> $BIN_DIR/winrm-cli)"]
    Build --> E2E["Tier 4: Live Windows E2E (scripts/e2e_winrm.sh)"]
    E2E --> Setup["Lab Setup (scripts/winrm_env_setup.ps1, PS 5.1)"]
    Setup --> WinRM["Live WinRM Listeners (HTTP 5985 / HTTPS 5986)"]
    WinRM --> Auth["Auth: Basic, NTLM+Enc, CredSSP v5, mTLS Cert, Kerberos*"]
    WinRM --> Ops["Ops: check, exec, ps-file, script, upload/download, timeout, exit codes"]
    WinRM --> Bench["Stress: 0 B..100 MiB, concurrency 1..16, envelopes 16K..512K"]

    Cov --> Report["Pass / Fail Summary"]
    Static --> Report
    Auth --> Report
    Ops --> Report
    Bench --> Report
```

---

## 2. Logic Flow of the Tests

Tests are organized into **positive (happy-path)** and **negative (failure/security-rejection)** flows across every layer, ensuring both functional correctness and deterministic failure handling with granular exit codes (`2–9`).

- **Positive paths:** Valid defaults and flags, config/env precedence, BOM/CRLF normalization, valid SHA-256 pins, TLS 1.3 SAN/SNI verification, single-shell batch reuse, streaming and parallel byte-range round-trips, retry recovery after transient `503`/I/O faults, and exact remote exit-code propagation.
- **Negative paths:** Missing/conflicting flags and password sources (`exit 2`), weak keys/curves, symlink/traversal escapes (`exit 8`/`2`), permissive file modes (`0644`/`0666`), plaintext password in JSON config, invalid/expired/wrong-CA TLS certs (`exit 4`), expired Kerberos ccache, `401`/`403` auth errors (`exit 5`), SHA-256 mismatches (`exit 7`), aborted streams signaling remote `Terminate`, oversized/control-char scripts, command timeout cancellation (`exit 6` / remote abort), and overwrite refusal without `--force`.

```mermaid
sequenceDiagram
    actor Runner as Test Runner (go test / e2e_winrm.sh)
    participant CLI as cli / config / script / fsutil
    participant Trans as transport / probe / transfer
    participant Mock as httptest SOAP/TLS Mock or Live Windows WinRM

    Runner->>CLI: Positive: valid flags, 0600 config, confined path, valid SHA-256
    CLI->>Trans: BuildEndpoint + BuildDecorator + BuildParameters
    Trans->>Mock: DNS/TCP/TLS -> CreateShell -> Command/Send/Receive
    Mock-->>Trans: 200 OK SOAP XML (ExitCode 0, verified payload & SHA-256)
    Trans->>Mock: DeleteShell (clean teardown)
    Trans-->>Runner: PASS (exit 0, JSON ok:true / verified:true, no secrets leaked)

    Runner->>CLI: Negative: bad flags, password conflict, traversal, symlink, open ACL, weak RSA-1024
    CLI-->>Runner: PASS if rejected immediately with expected error / exit code (2, 7, or 8)

    Runner->>Trans: Negative: closed port, expired/wrong-CA cert, 401/403, transient 503, timeout
    Trans->>Mock: Connect / Send / Receive (with retry & context deadline)
    Mock-->>Trans: Fault / 503 / TLS error / hang / early exit 3
    opt Context canceled or consumer aborts
        Trans->>Mock: shell/Signal (Terminate)
    end
    Trans-->>Runner: PASS if classified to expected code (3, 4, 5, 6, 7, 9), secrets redacted, temp files rolled back
```

---

## 3. Technical Requirements and Setup

### Dependencies & Tooling

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Go toolchain** | **Go 1.27+** (tested with `go1.27.5 linux/amd64`) | Required by `go.mod` (`go 1.27`). |
| **C compiler (`gcc`/WSL)** | Required for `go test -race` | Without `CGO_ENABLED=1`, `scripts/runtests.sh` warns and skips `-race`. |
| **Shell / CLI utilities** | `bash`, `jq`, `awk`, `mktemp`, `openssl`, `cmp` | Used by `scripts/runtests.sh` and `scripts/e2e_winrm.sh` (`jq` is required for E2E JSON config generation and assertions). |
| **Optional linters** | `golangci-lint`, `staticcheck`, `gosec`, `nilness`, `shellcheck`, `gofumpt` | Skipped with `[SKIP]` unless `REQUIRE_LINT=1`. Checked in `PATH` and `/u01/tools/`. |
| **Live E2E Windows VM** | Windows Server 2022/2025 or Windows 10/11 Pro/Enterprise | Reachable on TCP `5985` / `5986`; configure with **Windows PowerShell 5.1 (`powershell.exe`)**, **not** `pwsh.exe`. |
| **Clock sync** | `< 5 min` skew between Linux and Windows | Required for client cert validity (`CERT_TRUST_IS_NOT_TIME_VALID`) and Kerberos. |

### Environment Variables

#### Unit / CI Gate (`scripts/runtests.sh`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `MIN_COVERAGE` | `80.0` | Minimum required total statement coverage percentage. |
| `REQUIRE_LINT` | `0` | Set `1` to fail if optional linters are not installed. |
| `RUN_E2E` | `0` | Set `1` to invoke `scripts/e2e_winrm.sh` after unit tests and linters pass. |
| `CREDSSP_INSECURE` | `1` *(when `RUN_E2E=1`)* | Forwarded to `e2e_winrm.sh` for workgroup CredSSP SSP lab cert. |

#### Live E2E Suite (`scripts/e2e_winrm.sh`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `BIN` | *(auto-built temp binary)* | Optional path to compiled `winrm-cli` binary; auto-built into temp dir and removed on exit when unset. |
| `HOST` | `192.168.200.43` | Target Windows IP or hostname. |
| `TLS_NAME` | `CS-MAIN-VM208` *(when `HOST` is default)* | `--tls-server-name` override for TLS SAN/SNI. |
| `CA` | `test/winrm-ca.crt` | PEM CA/server certificate (fetched in `docs/E2E_HOWTO.md` Step 4). |
| `WINRM_USER` | `winrmtest` | Windows account username (avoids shadowing `$USER`). |
| `WINRM_PASSWORD` | *(prompted securely)* | Account password (never passed on argv). |
| `TIMEOUT` | `15s` | HTTP response timeout. |
| `REMOTE_TMP` | `C:\Temp` | Remote scratch directory for transfer tests. |
| `CLIENT_CERT` / `CLIENT_KEY` | `test/client.{cer,pem}` *(auto-detected)* | Client cert/key pair for `--auth cert` (mTLS). |
| `KRB_HOST` / `KRB_CCACHE` / `KRB_REALM` | *(unset)* | Enables optional Kerberos test against an AD domain-joined host. |
| `CREDSSP_INSECURE` | `0` | Set `1` to pass `--insecure` for workgroup CredSSP SSP cert (lab only). |
| `SKIP_HTTP_ENC` | `0` | Set `1` to skip port `5985` NTLM `--encrypt 128` test. |
| `SKIP_CREDSSP` | `0` | Set `1` to skip CredSSP v5 test. |
| `SKIP_TIMEOUT` | `0` | Set `1` to skip `--cmd-timeout 3s` cancellation test. |
| `BENCH_MB` | `16` | MiB size for transfer round-trip benchmark (`0` to skip, `1–100`). |
| `BENCH_ENVELOPE` | *(CLI default `153600`)* | Optional `--envelope-size` override (`16384`–`512000`). |
| `BENCH_CONCURRENCY` | `4` | Optional `--download-concurrency` override (`1–16`). |

### Constraints
- **Lab hosts only for E2E setup:** `scripts/winrm_env_setup.ps1` enables Basic/CredSSP, sets `LocalAccountTokenFilterPolicy = 1` on workgroup hosts, and trusts a self-signed client cert in `LocalMachine\Root`. Never run on production hosts.
- **Kerberos requires AD:** Cannot be verified on a workgroup VM; reported as `skipped` unless `KRB_HOST` + `KRB_CCACHE`/`KRB_REALM` are supplied.
- **Native Windows unit-test caveats:** See Section 9 (`Maintenance and Troubleshooting`) for `F:\TEMP` inherited NTFS ACLs and unprivileged symlink restrictions on native Windows hosts.
- **Artifacts stay outside the repo:** `Makefile` delegates to `build_go.sh` and emits binaries to `BIN_DIR` (default `../bin` relative to the workspace `code/` root). `make e2e` / `scripts/e2e_winrm.sh` auto-builds a temp binary when `BIN` is unset; pass `BIN=/path/to/winrm-cli` to test a specific prebuilt binary.
- **Ignored lab files:** `test/` (certs, keys, scratch files) and `*.prof` are listed in `.gitignore` and must never be committed.

---

## 4. Test Package Tree Structure

```text
winrm-cli/
├── cmd/
│   └── winrm-cli/
│       └── main.go                       # Thin entrypoint (0.0%; delegates to internal/cli)
├── internal/
│   ├── certgen/
│   │   ├── certgen.go
│   │   └── certgen_test.go               # 6 test functions (ECDSA, RSA, validation, file perms, UPN)
│   ├── cli/
│   │   ├── cli.go / encrypt_secret.go / exec.go / flags.go / gencert.go / script.go / transfer.go
│   │   ├── cli_test.go                   # 11 test functions (subcommands, JSON, exit codes, hints, parity)
│   │   ├── encrypt_secret_test.go        # 3 test functions (encrypt-secret, key precedence, check report)
│   │   └── transfer_test.go              # 4 test functions (formatting, version, transfer/script CLI)
│   ├── completion/
│   │   ├── completion.go
│   │   └── completion_test.go            # 1 test function (bash/zsh/fish + unsupported shell)
│   ├── config/
│   │   ├── config.go / exit.go / file.go
│   │   ├── config_test.go                # 8 test functions (ports, CCache/SPN, validation matrix, HTTPS)
│   │   ├── file_test.go                  # 1 test function (0600, symlink, password rejection, env override)
│   │   └── secrets_config_test.go        # 4 test functions (encrypted fields, proxy rules, precedence, AAD)
│   ├── fsutil/
│   │   ├── path.go / perm_unix.go / perm_windows.go / sync_unix.go / sync_windows.go
│   │   ├── path_test.go                  # 6 test functions (ConfinePath, RandomHex8, atomic writes/rollback)
│   │   └── perm_unix_test.go             # 1 test function (//go:build !windows: 0600/0022 checks & restrict)
│   ├── probe/
│   │   ├── probe.go
│   │   ├── probe_test.go                 # 12 test functions (HTTPS, closed port, proxy, TLS, Kerberos, hints)
│   │   └── secrets_hint_test.go          # 1 test function (SecretHint, IsSecretError, SecretFailureReport)
│   ├── script/
│   │   ├── batch.go / loader.go
│   │   ├── batch_test.go                 # 3 test functions (ParseCommands, single/reused shell, UTF-8 buffer)
│   │   └── loader_test.go                # 4 test functions (BOM/CRLF/SHA-256, symlinked root, rejections)
│   ├── secrets/
│   │   ├── secrets.go
│   │   ├── secrets_test.go               # 4 test functions (AAD, IsEncrypted/ZeroBuffer, sources, error/no-leak)
│   │   ├── testhelper_unix_test.go       # Unix temp dir & 0644 helper
│   │   └── testhelper_windows_test.go    # Windows owner-only & broad-ACL helpers (delegating to internal/testutil)
│   ├── testutil/
│   │   ├── acl_unix.go                   # Unix no-op test ACL/junction stubs (compiler-isolated to tests)
│   │   └── acl_windows.go                # Windows owner-only DACL, BUILTIN\Users ACE & mklink /J helpers
│   ├── transfer/
│   │   ├── parallel.go / transfer.go
│   │   ├── edge_test.go                  # 5 test functions (meta parser, early exit, abort signal, cancel)
│   │   ├── parallel_test.go              # 3 test functions (concurrency bounds, parallel download/retry/errors)
│   │   └── transfer_test.go              # 7 test functions (path literal, chunking, streaming, retries, raw)
│   └── transport/
│       ├── auth_diag.go / classify.go / limited_buffer.go / raw.go / transport.go
│       ├── auth_diag_test.go             # 1 test function (NTSTATUS, Kerberos, TLS/cert, HTTP 401/403 hints)
│       ├── classify_test.go              # 3 test functions (ClassifyError, RedactSecrets, shift guard)
│       ├── raw_test.go                   # 3 test functions (LimitedBuffer, RawClient lifecycle, strict stdin)
│       └── transport_test.go             # 13 test functions (decorators, params, TLS, retry, streaming, timeout)
└── scripts/
    ├── runtests.sh                       # Portable vet + race + coverage (>=80%) + linters + optional E2E
    ├── e2e_winrm.sh                      # 21-scenario live Windows E2E & benchmark suite
    └── winrm_env_setup.ps1               # Windows PowerShell 5.1 lab VM provisioning script
```

**Totals:** 24 `*_test.go` files, **104 Go test functions**, 1 portable CI runner (`scripts/runtests.sh`), and 21 live E2E scenarios (`scripts/e2e_winrm.sh`).

---

## 5. List of Tests

### 5.1 Automated Go Test Suite

| Logical Group | Test Name | Technical Purpose / Description | Success Criteria (PASS / FAIL) |
| :--- | :--- | :--- | :--- |
| `internal/certgen` | `TestGenerateECDSACurves` | Generates ECDSA client certs for P-256, P-384, and P-521. | **PASS:** Valid X.509v3 key pair, matching curve, `ExtKeyUsage == [ClientAuth]`. **FAIL:** Generation/parse error or wrong curve/EKU. |
| `internal/certgen` | `TestGenerateRSASizes` | Generates RSA client certs for all `ValidRSABits` (`2048`, `4096`). | **PASS:** Valid key pair with exact modulus bit length. **FAIL:** Error or mismatched bit length. |
| `internal/certgen` | `TestGenerateRejectsWeakOrInvalidConfig` | Negative checks for RSA-1024, unsupported key type (`ed448`), curve (`p224`), zero validity, and blank CN. | **PASS:** Every invalid config returns non-nil error. **FAIL:** Any invalid config succeeds. |
| `internal/certgen` | `TestWriteFilesPermissionsAndOverwriteProtection` | Tests `WriteFiles` modes, overwrite refusal, force overwrite restoring `0600`, symlink/dir/same-path/hardlink rejection, and no orphaned key on pre-flight failure. | **PASS:** Cert `0644`, key `0600`, all unsafe overwrites rejected, no orphan key left. **FAIL:** Wrong mode, symlink/alias overwritten, or orphan created. |
| `internal/certgen` | `TestDefaultsUPNAndNotBeforeBackdate` | Checks default CN contains `@` (UPN for Windows) and `NotBefore` is backdated ~5 min for clock skew. | **PASS:** CN has `@`; `NotBefore` < `base - 4m`. **FAIL:** Missing `@` or insufficient backdate. |
| `internal/certgen` | `TestGenerateAllKeyTypesAndCurvesAndRemoveScoped` | Verifies P-384, P-521, RSA-2048 key pairs and `removeScoped` single-file deletion. | **PASS:** Key pairs validate and target file is removed cleanly. **FAIL:** Parse failure or target still exists. |
| `internal/cli` | `TestVersionAndHelp` | Tests `version`, `--version`, `-version`, and `help` subcommands. | **PASS:** Prints `winrm-cli <version>` or usage text with `nil` error. **FAIL:** Error or mismatched output. |
| `internal/cli` | `TestInvalidSubcommandAndValidationExitCode2` | Matrix of empty args, unknown subcommand, extra args, and invalid flag combos (`cert` without HTTPS, weak RSA-1024, invalid NTLM bits/realm). | **PASS:** Returns `*config.ExitError` with `Code == 2`. **FAIL:** Wrong exit code or nil error. |
| `internal/cli` | `TestGenCertSubcommand` | Executes `gencert` subcommand writing cert and key to temp dir. | **PASS:** Exit `0` and valid cert/key files emitted with expected perms. **FAIL:** Error or invalid output files. |
| `internal/cli` | `TestHelpFlagsExitZero` | Checks `--help`/`-h` across subcommands. | **PASS:** Prints usage and returns `nil` error. **FAIL:** Non-zero exit or missing usage. |
| `internal/cli` | `TestFlagParseErrorDoesNotPrintToStderr` | Ensures flag parsing errors return structured errors rather than double-printing raw stderr text. | **PASS:** Non-nil error returned with clean stderr handling. **FAIL:** Unwanted raw flag stderr leak. |
| `internal/cli` | `TestExecJSONAndCheckSubcommandAndAskPass` | Tests `exec --json`, `check`, and `--ask-pass` prompt seam against local mock WinRM server. | **PASS:** Valid JSON output, prompt invoked securely, clean exit `0`. **FAIL:** Parse/schema error or missing prompt. |
| `internal/cli` | `TestScriptDryRunCompletionAndConfigPrecedence` | Verifies `script --dry-run`, `completion`, and `CLI > env > config > defaults` precedence. | **PASS:** Dry-run skips network; precedence order honored. **FAIL:** Network attempted or wrong precedence. |
| `internal/cli` | `TestExecPSFileJSONNonZeroAndCheckTextFail` | Exercises `exec --ps-file --json` with non-zero exit and `check` text output on failure. | **PASS:** Non-zero exit preserved in JSON; `check` reports readable failure. **FAIL:** Exit masked or malformed output. |
| `internal/cli` | `TestLimitedBufferTruncatesCleanly` | Verifies CLI output buffer capping without panics or broken output. | **PASS:** Truncates cleanly and sets truncation flag. **FAIL:** Overflow or error. |
| `internal/cli` | `TestCompletionFlagParity` | Cross-checks generated shell completions against real `flag.FlagSet` flags. | **PASS:** All registered CLI flags appear in completion output. **FAIL:** Missing/drifted flag name. |
| `internal/cli` | `TestFormatBytes` | Checks human-readable byte formatting helper. | **PASS:** Matches expected unit strings. **FAIL:** Misformatted size. |
| `internal/cli` | `TestResolveVersionAndCompletion` | Tests `ResolveVersion` fallback order and `completion` subcommand execution. | **PASS:** Injected version overrides fallback; completion emits valid script. **FAIL:** Wrong version or error. |
| `internal/cli` | `TestRunTransferSubcommands` | Runs `upload` and `download` CLI flows (text and JSON) against mock server. | **PASS:** Verified transfer results, SHA-256 match, clean exit. **FAIL:** I/O, verification, or exit mismatch. |
| `internal/cli` | `TestRunScriptJSONAndExitCodes` | Runs `script --json` including traversal rejection and SHA-256 pin mismatch. | **PASS:** JSON schema valid; exact exit codes (`2`/`7`/remote). **FAIL:** Wrong exit code or schema. |
| `internal/cli` | `TestWrapAuthHint` | Ensures `wrapAuthHint` appends decoded auth hints on `ExitAuth`, redacts secrets, leaves non-auth errors untouched, and defers `secrets.ErrKeyAuth`. | **PASS:** Contains `STATUS_ACCOUNT_LOCKED_OUT` and `[REDACTED]`; no leak or spurious hint. **FAIL:** Leak, missing hint, or wrong deferral. |
| `internal/cli` | `TestEncryptSecretSubcommand`, `TestValidateAndResolveMasterKeyPrecedenceAndExitCodes`, `TestCheckSecretFailureReportJSONAndText` | Verifies `encrypt-secret` stdin/TTY/`--aad`/empty/collision errors, master-key precedence, `--json --debug` no-leak, and `check` structured `secrets` failure report (`5`/`7`/`8`). | **PASS:** Exact exit codes, canonical AAD round-trip, zero secret leakage. **FAIL:** Wrong exit code, leak, or bad precedence. |
| `internal/completion` | `TestGenerateAllShells` | Tests `bash`, `zsh`, `fish` completion output for all subcommands/key flags plus unsupported `powershell` rejection. | **PASS:** Header, all 7 subcommands, and 9 key flags present; `powershell` returns error. **FAIL:** Missing token or accepted invalid shell. |
| `internal/config` | `TestEffectivePortAndProto` | Checks HTTP (`5985`), HTTPS (`5986`), and explicit port override logic. | **PASS:** Exact port and protocol returned for each mode. **FAIL:** Wrong default port/proto. |
| `internal/config` | `TestEffectiveCCacheAndSPN` | Checks `KRB5CCNAME` `FILE:`/`file:` stripping, explicit `--ccache`, default `HTTP/<host>` SPN, and override. | **PASS:** Prefixes stripped and explicit values win. **FAIL:** Unstripped prefix or wrong SPN. |
| `internal/config` | `TestValidateMatrix` | Comprehensive validation matrix across auth modes, ports, encryption, NTLM key bits, CredSSP version floor, mutual exclusions. | **PASS:** Valid configs pass; invalid configs return all expected error substrings. **FAIL:** Missed validation or false rejection. |
| `internal/config` | `TestResolvePassword` | Tests password resolution from direct value, env var, and interactive prompt hook. | **PASS:** Resolves expected secret without leaking/mutating unrelated fields. **FAIL:** Wrong source or error. |
| `internal/config` | `TestWarnings` | Verifies security warnings (e.g., Basic over plain HTTP, insecure TLS, CredSSP floor). | **PASS:** Expected warnings emitted for risky configs. **FAIL:** Missing security warning. |
| `internal/config` | `TestIsIPHostIPv4AndIPv6` | Checks IP literal detection (IPv4, IPv6, bracketed IPv6, hostnames). | **PASS:** Accurate boolean classification. **FAIL:** Misclassified host. |
| `internal/config` | `TestParseISO8601Duration` | Tests ISO-8601 WinRM timeout parsing (valid and invalid strings). | **PASS:** Exact `time.Duration` for valid input; error for malformed input. **FAIL:** Parse mismatch. |
| `internal/config` | `TestRequireHTTPSValidation` | Verifies `--require-https` rejects non-HTTPS configs. | **PASS:** Plain HTTP fails validation; HTTPS passes. **FAIL:** Plain HTTP allowed. |
| `internal/config` | `TestLoadFileSecurityAndParsing` | Tests valid `0600` JSON config, env override, rejection of `0644`, plaintext `"password"` field, symlink, trailing garbage, and `WINRM_PASSWORD` whitespace preservation / conflicts with `--ask-pass`, `--password-env`, `--password`, `--ccache`, and `KRB5CCNAME` suppression. | **PASS:** Valid file loads cleanly; every security/conflict violation rejected. **FAIL:** Unsafe file accepted or whitespace lost. |
| `internal/config` | `TestLoadFileSecretsFieldsAndConflicts`, `TestApplyEnvSecretsPrecedence`, `TestValidateSecretsConstraints`, `TestResolveSecretsLifecycle` | Tests `encrypted_password`, `encrypted_proxy` (same-file conflict vs cross-layer override), `master_key_file`/`master_key_env`, `WINRM_PASSWORD` auto-decrypt, redacted proxy errors, and case-insensitive `HostUserAAD`. | **PASS:** Exact precedence, decryption, redaction, and conflict rejection. **FAIL:** Leak, wrong error, or skipped decrypt. |
| `internal/fsutil` | `TestConfinePath` | Tests relative/absolute paths inside root, rejection of `..`, absolute escape, root itself, NUL byte, non-dir root, symlinked root resolution, leaf symlink preservation, and empty-root cwd default. | **PASS:** Safe paths confined; all escapes rejected with expected errors. **FAIL:** Escape allowed or valid path rejected. |
| `internal/fsutil` | `TestRandomHex8` | Verifies 8-hex-char cryptographic random generator format and uniqueness. | **PASS:** Valid hex length and distinct outputs. **FAIL:** Error, wrong format, or collision. |
| `internal/fsutil` | `TestWriteNewFileAndAtomicScoped` | Verifies exclusive `0600` creation and atomic scoped file writes inside `os.Root`. | **PASS:** Atomic write succeeds with `0600`; overwrite guards respected. **FAIL:** Wrong mode or failed guard. |
| `internal/fsutil` | `TestWriteNewFileRollbackRemovesPartialOnError` | Simulates write failure midway through `WriteNewFile`. | **PASS:** Error returned and partial file removed from disk. **FAIL:** Orphan partial file remains. |
| `internal/fsutil` | `TestWriteAtomicScopedNestedSubdir` | Tests atomic scoped write targeting a nested subdirectory. | **PASS:** File created atomically in nested dir without escaping root. **FAIL:** Write error or wrong path. |
| `internal/fsutil` | `TestStreamAtomicScopedForceFalseAndRollback` | Tests streaming atomic write overwrite refusal (`force=false`) and rollback on stream error. | **PASS:** Existing file preserved; failed stream cleans up temp file. **FAIL:** Overwrite or leftover temp file. |
| `internal/fsutil` | `TestUnixPermissionChecksAndRestrict` | Unix-only (`!windows`): validates `CheckConfigPreOpen`/`CheckConfigFile` (`0600`), `CheckScriptPreOpen`/`CheckScriptFile` (`go-w`), rejection of `0666`, and `RestrictPrivateFile` tightening to `0600`. | **PASS:** `0600` accepted, `0666` rejected with clear error, restrict yields `0600`. **FAIL:** Unsafe mode accepted or restrict failed. |
| `internal/probe` | `TestProbeHTTPSSuccessAndNoSecretLeak` | Runs full 4-stage probe against `httptest.NewTLSServer` mock WinRM handler. | **PASS:** All stages ok; secret password absent from JSON/text report. **FAIL:** Stage failure or secret leak. |
| `internal/probe` | `TestProbeClosedPortSkipsTLSAndAuth` | Probes an unreachable TCP port. | **PASS:** Fails at TCP stage and skips TLS/auth stages. **FAIL:** Attempts TLS/auth on dead port. |
| `internal/probe` | `TestProbeWithCACert` | Validates TLS probe using explicit CA PEM certificate. | **PASS:** TLS verification succeeds against provided CA. **FAIL:** Trust error. |
| `internal/probe` | `TestProbeHTTPProxyCONNECTAndDNSSkip` | Tests HTTP `CONNECT` proxy tunneling and skipping local DNS when proxied. | **PASS:** Proxy tunnel established; DNS stage skipped cleanly. **FAIL:** Local DNS failure or broken tunnel. |
| `internal/probe` | `TestProbeKerberosInvalidConfigAndCredSSPWarn` | Checks probe failure on invalid `krb5.conf` and warning emitted for CredSSP config. | **PASS:** Kerberos stage fails cleanly; CredSSP warning present. **FAIL:** Silent pass or missing warning. |
| `internal/probe` | `TestProbeExpiringCertWarnsAndWrongCAFails` | Tests near-expiry TLS certificate warning and wrong-CA trust failure. | **PASS:** Warning on expiring cert; hard fail on wrong CA. **FAIL:** Missed warning or false TLS pass. |
| `internal/probe` | `TestProbeExpiredKerberosCCache` | Tests diagnostic detection of an expired Kerberos credential cache. | **PASS:** Reports expired ccache clearly. **FAIL:** Ignores expiry. |
| `internal/probe` | `TestBuildBaseTLSConfigHonorsSettings` | Verifies custom SNI, CA pool, min TLS version, and `InsecureSkipVerify` flags. | **PASS:** Returned `*tls.Config` matches all requested settings. **FAIL:** Dropped/inverted TLS option. |
| `internal/probe` | `TestProbeTLSIncludesIPSANAndFailsExpiredCert` | Checks IP SAN validation and rejection of expired server cert. | **PASS:** IP SAN succeeds; expired cert fails TLS stage. **FAIL:** SAN mismatch or expired cert accepted. |
| `internal/probe` | `TestBufferedConnDrainsPrebufferedBytes` | Ensures buffered proxy-CONNECT wrapper drains pre-read bytes before reading raw conn. | **PASS:** Exact byte stream order preserved. **FAIL:** Lost/reordered bytes. |
| `internal/probe` | `TestDialViaHTTPProxyAndFormatText` | Tests proxy `CONNECT` dialer and human-readable text report formatting. | **PASS:** Tunnel connects and text output includes stage results. **FAIL:** Dial error or malformed text. |
| `internal/probe` | `TestAuthHintsRedactProxyAndDialFailures` | Checks auth hint generation redacts proxy credentials and formats dial failures cleanly. | **PASS:** Proxy password redacted; actionable hint returned. **FAIL:** Credential leak. |
| `internal/probe` | `TestSecretHintAndFailureReport` | Verifies `SecretHint` (incl. `os.ErrNotExist`), `IsSecretError`, `SecretFailureReport` exit codes (`5`/`7`/`8`/`6`), skipped network stages, and redaction. | **PASS:** Exact exit codes, hints, skipped stages, and zero secret leak. **FAIL:** Wrong code or leak. |
| `internal/secrets` | `TestHostUserAAD`, `TestIsEncryptedAndZeroBuffer`, `TestEncryptDecryptRoundTripSources`, `TestErrorClassificationAndNoLeak` | Tests canonical lowercased AAD, `v1:gcm:` prefix, `ZeroBuffer`, hex/raw/env/file key precedence, sentinel classification, `context.Canceled`/`DeadlineExceeded`, and Windows broad NTFS ACL rejection. | **PASS:** Round-trips clean, exact sentinel errors, zero leaks. **FAIL:** Weak check, bad precedence, or leak. |
| `internal/script` | `TestParseCommands` | Strips comments/blank lines and rejects empty batches, oversized lines (`>8 KiB`), and `>500` commands. | **PASS:** Returns trimmed commands; all 3 limit violations error. **FAIL:** Accepted invalid batch. |
| `internal/script` | `TestRunBatchSingleShellAndReusedShellID` | Uses mock WinRM server to confirm 1 `CreateShell`/`DeleteShell` for batch, stop on exit `5`, 0 create/delete for reused `ShellId`, and immediate stop on canceled context. | **PASS:** Exact SOAP call counts, stopped at cmd #2 with code `5`, canceled before dispatch. **FAIL:** Extra shell lifecycle calls or continued after failure. |
| `internal/script` | `TestBatchLimitedBufferUTF8` | Checks UTF-8 boundary-safe truncation in batch output buffer. | **PASS:** Does not split multibyte UTF-8 rune. **FAIL:** Corrupted rune or error. |
| `internal/script` | `TestLoadFileHappyPathBOMCRLFAndSHA256` | Loads `.ps1` with UTF-8 BOM, CRLF, tab, and uppercase `--script-sha256` pin. | **PASS:** BOM stripped, CRLF→LF, lowercase SHA-256 matches raw file. **FAIL:** Hash mismatch or bad normalization. |
| `internal/script` | `TestLoadFileAbsolutePathThroughSymlinkedRoot` | Allows absolute script path inside symlinked `--script-root` while still rejecting leaf symlink script. | **PASS:** Regular file inside symlinked root loads; leaf symlink rejected. **FAIL:** False rejection or leaf symlink accepted. |
| `internal/script` | `TestLoadFileSecurityRejections` | Rejects `..` traversal, absolute outside root, symlinks, group-writable (`0664`), oversized file, directory, and SHA-256 mismatch. | **PASS:** Every case fails with expected security error substring. **FAIL:** Any unsafe file loaded. |
| `internal/script` | `TestSanitizeTextRejectsDangerousBytes` | Rejects NUL, bare CR, ASCII control chars, Unicode bidi-override, and zero-width characters. | **PASS:** All dangerous byte/rune sequences rejected. **FAIL:** Any dangerous char accepted. |
| `internal/transfer` | `TestRemoteErrMessageAndParseRemoteMeta` | Checks stderr/stdout fallback formatting and strict size+SHA-256 metadata parsing. | **PASS:** Valid meta parsed; malformed/oversized/bad-hex strings rejected. **FAIL:** Accepted invalid metadata. |
| `internal/transfer` | `TestStreamUploadRawEarlyExitAndCancel` | Simulates PowerShell exiting `3` before reading stdin (e.g., dest exists) and verifies clean error surfacing. | **PASS:** Surfaces remote exit message without hanging. **FAIL:** Hang or masked error. |
| `internal/transfer` | `TestDownloadSmallSingleShellAndParallelHandoff` | Checks single-shell fast path for small downloads and parallel range handoff for larger files. | **PASS:** Small file uses `cmdCount=1`; large file dispatches parallel workers. **FAIL:** Wrong path or corrupt data. |
| `internal/transfer` | `TestStreamDownloadAbortSignalsRemote` | Verifies consumer abort triggers `rc.Signal` (`Terminate`) on remote WinRM command. | **PASS:** Remote `Signal` invoked cleanly on abort. **FAIL:** Remote command leaked. |
| `internal/transfer` | `TestStreamUploadRawContextCancelAndOpTimeout` | Checks upload stops cleanly on context cancel or per-operation timeout. | **PASS:** Returns cancel/timeout error promptly without hanging. **FAIL:** Hang or wrong error. |
| `internal/transfer` | `TestValidateDownloadConcurrency` | Checks bounds `0, 1, 4, MaxDownloadConcurrency` vs `-1, Max+1`. | **PASS:** Valid accepted; out-of-range rejected. **FAIL:** Invalid bound accepted. |
| `internal/transfer` | `TestParallelDownloadVerifiedAndRetry` | Mocks parallel byte-range `-EncodedCommand` reads with injected transient failure and SHA-256 check. | **PASS:** Retries failed range, reassembles exact bytes, verifies SHA-256. **FAIL:** Corrupt bytes or failed retry. |
| `internal/transfer` | `TestParallelDownloadWorkerErrorsAndLogger` | Tests overflow, truncated range, and remote exit-fail worker error cases with `slog` logger. | **PASS:** Each error case returns expected diagnostic message. **FAIL:** Swallowed or misreported error. |
| `internal/transfer` | `TestValidateRemotePathAndSafeLiteral` | Rejects blank/control-char remote paths; ensures `psUTF8Literal` Base64-encodes injection payloads. | **PASS:** Bad paths rejected; raw PowerShell injection text never appears in literal. **FAIL:** Injection risk or bad path allowed. |
| `internal/transfer` | `TestChunkSizeForEnvelope` | Maps envelope sizes (`0`, `-1`, `16384`, `20000`, `32768`, `153600`, `512000`) to bounded raw chunk sizes. | **PASS:** Exact expected chunk size returned per envelope. **FAIL:** Out-of-bounds chunk size. |
| `internal/transfer` | `TestStreamingUploadSingleProcessAndGuards` | Verifies streaming upload executes in one PowerShell process and honors local/remote guards. | **PASS:** Single process upload, SHA-256 verified, guards enforced. **FAIL:** Multiple spawns or bypassed guard. |
| `internal/transfer` | `TestUpload100KiBUsesSingleSendRequest` | Checks 100 KiB upload fits inside one SOAP `shell/Send` envelope. | **PASS:** Exactly 1 Send request emitted. **FAIL:** Unnecessary fragmentation. |
| `internal/transfer` | `TestUploadAndDownloadRetries` | Injects transient `503` failures during upload/download `Command` step. | **PASS:** Succeeds after retry with verified payload. **FAIL:** Fails on first transient error. |
| `internal/transfer` | `TestStreamingDownloadVerifiedAndGuards` | End-to-end mock streaming download with SHA-256 check and overwrite/size guards. | **PASS:** Verified output bytes; guards reject unsafe overwrite/oversize. **FAIL:** Hash mismatch or bypassed guard. |
| `internal/transfer` | `TestRawClientUploadAndDownload` | Full upload + download round-trip via `transport.RawClient` against mock server. | **PASS:** Exact payload and SHA-256 match in both directions. **FAIL:** Corruption or protocol error. |
| `internal/transport` | `TestDiagnoseAuthError` | Verifies `DiagnoseAuthError` across 15 NTSTATUS codes (CredSSP), 7 Kerberos KDC/AP codes, client-cert/TLS errors, HTTP `401` vs `403`, `secrets.*` deferral, and per-auth fallbacks. | **PASS:** Every case returns the expected diagnostic hint (or empty string for `secrets.*`). **FAIL:** Missing/wrong hint or unexpected deferral. |
| `internal/transport` | `TestClassifyError` | Maps 18 error types (`nil`, deadline, cancel, WS-Man fault, x509, TLS string, integrity, 401, krb5, credssp net timeout, DNS, conn refused, `os.ErrPermission`, `secrets.*` sentinels incl. substring precedence, fallback) to exit codes/labels. | **PASS:** All 18 match exact `(code, label)` tuple. **FAIL:** Misclassified exit code/label. |
| `internal/transport` | `TestRedactSecrets` | Verifies raw and URL-encoded proxy credentials are replaced with `[REDACTED]`. | **PASS:** Neither raw nor `%21`-encoded secret appears. **FAIL:** Any secret substring leaks. |
| `internal/transport` | `TestDoWithRetryShiftGuard` | Passes `maxRetries=100` to ensure bit-shift overflow cannot collapse backoff delay to zero. | **PASS:** Hits context deadline instead of spinning instantaneously. **FAIL:** Zero-delay spin or panic. |
| `internal/transport` | `TestLimitedBufferWriteEdgeCases` | Tests unlimited (`Max<=0`), ASCII cut, 4-byte emoji cut, 3-byte euro cut, invalid continuation bytes, and draining writes. | **PASS:** Exact UTF-8-safe truncated output and drain writes return no error. **FAIL:** Broken rune or write error. |
| `internal/transport` | `TestRawClientLifecycleAndErrors` | Exercises `RawClient` Create/Command/Send/Receive/Signal/Delete including transient send failure and cleanup. | **PASS:** Lifecycle messages match SOAP spec; errors propagated cleanly. **FAIL:** Leak or missed error. |
| `internal/transport` | `TestNewClientRunAndStrictStdin` | Tests client construction and strict non-hanging stdin handling. | **PASS:** Runs cleanly with controlled stdin EOF. **FAIL:** Hangs or errors unexpectedly. |
| `internal/transport` | `TestBuildDecoratorDispatch` | Tests decorator selection for `basic` (nil, SOCKS5, proxy), `ntlm`, encrypted `ntlm`, `kerberos`, `credssp`, and `cert`. | **PASS:** Correct transport decorator returned for each auth/proxy combo. **FAIL:** Wrong decorator or unexpected error. |
| `internal/transport` | `TestBuildParametersCopiesAndSetsPhase2Fields` | Ensures `winrm.DefaultParameters` is copied (never mutated globally) and applies timeout/locale/envelope settings. | **PASS:** Global defaults unchanged; returned params carry configured values. **FAIL:** Global mutation or dropped field. |
| `internal/transport` | `TestBuildEndpointLoadsCertsSNIAndTLSMinVersion` | Loads generated client cert/key, sets `TLSServerName`, and enforces `tls.Config.MinVersion`. | **PASS:** Endpoint carries cert, SNI, and TLS floor cleanly. **FAIL:** Missing cert/SNI or wrong TLS version. |
| `internal/transport` | `TestPrepareCommandIncludingPSFile` | Tests command string formatting, trailing args, `--powershell`, and `--ps-file` encoding. | **PASS:** Valid encoded/prepared command and args. **FAIL:** Dropped args or encoding error. |
| `internal/transport` | `TestDoWithRetry` | Verifies retry count, transient recovery, and permanent error stop behavior. | **PASS:** Retries transient errors and stops immediately on permanent errors. **FAIL:** Wrong attempt count. |
| `internal/transport` | `TestRunCommandRetriesOnlyCreateShellAndDoesNotDuplicateOutput` | Ensures retries only wrap `CreateShell` (never duplicating side-effecting command output). | **PASS:** Retries shell create only; stdout written once. **FAIL:** Command re-executed or duplicated stdout. |
| `internal/transport` | `TestRunCommandStreamingArgsExitCodeAndNoSignalOnCleanExit` | Verifies streaming output, trailing `<Arguments>`, exact exit code, and no spurious `Signal` on clean exit. | **PASS:** Exact args/output/exit code; `Signal` count is `0`. **FAIL:** Spurious signal or lost output/arg. |
| `internal/transport` | `TestRunCommandDoesNotHangOnOpenStdinPipe` | Passes an open stdin pipe that never sends EOF when stdin isn't used. | **PASS:** Command completes promptly without blocking. **FAIL:** Deadlock/timeout. |
| `internal/transport` | `TestRunCommandReportsStdoutWriteError` | Injects failing `io.Writer` for stdout. | **PASS:** Non-nil write error surfaced to caller. **FAIL:** Error silently discarded. |
| `internal/transport` | `TestWrapWinRMErrorUsesAsType` | Checks `errors.AsType[*winrm.ExecuteCommandError]` wrapping. | **PASS:** Preserves typed SOAP fault for exit-code `9` classification. **FAIL:** Type information lost. |
| `internal/transport` | `TestBuildSOCKS5ContextDialerAndProxyFunc` | Tests SOCKS5 dialer and HTTP proxy func construction. | **PASS:** Valid non-nil dialer/proxy func returned for valid URLs; invalid rejected. **FAIL:** Panic or accepted bad URL. |
| `internal/transport` | `TestApplyCmdTimeout` | Verifies `--cmd-timeout` context deadline derivation. | **PASS:** Deadline matches configured timeout (or unchanged when disabled). **FAIL:** Wrong/missing deadline. |
| `internal/transport` | `TestCopyStreamPropagatesNonEOFReadError` | Injects non-EOF read error into stream copy helper. | **PASS:** Read error returned verbatim. **FAIL:** Swallowed read error. |

### 5.2 Live Windows E2E Integration & Stress Suite (`scripts/e2e_winrm.sh` — 21 Scenarios)

Expected workgroup result (default `BENCH_MB=16`): **`20 passed, 0 failed, 1 skipped`** (`21/21` on an AD domain-joined Kerberos target). Test #1 fails fast on exit `5` (`auth`) to avoid firing ~15 more requests and triggering Windows account lockout (`STATUS_ACCOUNT_LOCKED_OUT`).

| Logical Group | Test Name | Technical Purpose / Description | Success Criteria (PASS / FAIL) |
| :--- | :--- | :--- | :--- |
| Diagnostic | `1. check HTTPS/NTLM (text)` | Live DNS, TCP, TLS 1.3 cert/SAN/SNI, NTLM shell open/close. | **PASS:** Exit `0`, all 4 stages ok. **FAIL:** Any stage failure. |
| Diagnostic | `2. check HTTPS/Basic (json)` | JSON probe output over HTTPS/Basic. | **PASS:** Exit `0`, valid JSON with `ok: true`. **FAIL:** Non-zero or invalid JSON. |
| Auth & Exec | `3. exec HTTPS/Basic trailing args (json)` | `cmd /c echo ...` preserving WinRS `<Arguments>`. | **PASS:** Exit `0`, JSON `exit_code: 0`, exact trailing args echoed. **FAIL:** Dropped args. |
| Auth & Exec | `4. exec HTTP/NTLM --encrypt 128` | SOAP message encryption on TCP `5985`, 128-bit min key. | **PASS:** Exit `0` with `AllowUnencrypted=false`. **FAIL:** Refused or wrong output. |
| Auth & Exec | `5. exec HTTPS/CredSSP (v5)` | Non-interactive CredSSP v5 (`CREDSSP_INSECURE=1` for lab SSP cert). | **PASS:** Exit `0`, remote output returned. **FAIL:** Downgrade/handshake/auth failure. |
| PowerShell | `6. exec --powershell` | Inline UTF-16LE `-EncodedCommand`. | **PASS:** Exit `0`, expected PowerShell output. **FAIL:** Encoding or exec failure. |
| PowerShell | `7. exec --ps-file (valid --script-sha256 pin)` | `os.Root` confinement, CRLF/UTF-8 sanitization, SHA-256 pin match. | **PASS:** Exit `0`, output matches. **FAIL:** False rejection or exec error. |
| PowerShell | `8. upload + exec large .ps1 (>16 KiB via -File)` | Bypasses `cmd.exe` 8191-char limit via upload + `-File`. | **PASS:** Exit `0`, script executes cleanly. **FAIL:** Length truncation or failure. |
| Batch Script | `9. script --dry-run` | Batch parsing & SHA-256 preview without connecting. | **PASS:** Exit `0`, commands/hash printed. **FAIL:** Network dial or error. |
| Batch Script | `10. script (single shell)` | Multi-command batch over one reused WinRM shell. | **PASS:** Exit `0`, all commands run in sequence. **FAIL:** Wrong exit or output. |
| Transfer | `11. upload/download round-trip (JSON, SHA-256, overwrite guard)` | Streaming transfer, JSON `verified: true`, refuse overwrite without `--force`. | **PASS:** Identical bytes, `verified: true`, overwrite refused without `--force`. **FAIL:** Mismatch or overwrite. |
| Transfer | `12. upload/download 0 B and 2 MiB parallel (4 shells)` | Empty-file edge case + parallel byte-range download. | **PASS:** Exact 0 B and 2 MiB SHA-256 match. **FAIL:** Truncation, race, or mismatch. |
| Policy / Errors | `13. script --json, traversal guard, and bad SHA-256 pin` | Validates JSON schema, `../` rejection (`exit 2`), bad pin (`exit 7`). | **PASS:** Exact exit codes `2` and `7`. **FAIL:** Wrong exit code or accepted bad input. |
| Policy / Errors | `14. remote exit 42 and granular exit codes (2/3/4)` | Verifies remote exit `42` propagation and `--require-https`/`network`/`tls` codes. | **PASS:** Exact codes `42`, `2`, `3`, `4`. **FAIL:** Masked exit code. |
| Policy / Errors | `15. strict --config JSON (0600 ok, 0644 rejected)` | Strict JSON config loading and permission check. | **PASS:** `0600` accepted; `0644` rejected. **FAIL:** Permissive config accepted. |
| Timeout | `16. exec --cmd-timeout 3s cancels long command` | `ApplyCmdTimeout` + remote `Signal/Terminate` (`~3s`, exit `91`). | **PASS:** Cancels around `3s` with expected cancellation status. **FAIL:** Hangs past deadline. |
| Mutual TLS | `17. check HTTPS/cert` | Mutual TLS 1.3 diagnostic probe (ECDSA P-256). | **PASS:** Exit `0`, mTLS handshake verified. **FAIL:** Cert/negotiation failure. |
| Mutual TLS | `18. exec HTTPS/cert` | Mutual TLS command execution (`whoami`). | **PASS:** Exit `0`, mapped Windows user returned. **FAIL:** Auth/503 error. |
| Kerberos | `19. exec HTTP/Kerberos --encrypt` | Optional AD domain-joined target only (`KRB_HOST` + `KRB_CCACHE`/`KRB_REALM`). | **PASS:** Exit `0` on domain host; **SKIP** on workgroup VM. **FAIL:** Auth/SPN/clock error. |
| Secrets | `19b. secretprotector encrypted_password, AAD & negative exit codes (5/7/8)` | Generates `0400`/`0644` key files, encrypts via `encrypt-secret`, verifies `check`/`exec`, tampering/wrong key/AAD mismatch (`7`), open key (`8`), missing key (`5`), and optional standalone `secretprotector -aad` interop. | **PASS:** Positive `check`/`exec` succeed and negative codes match `5`/`7`/`8`. **FAIL:** Wrong exit code or auth failure. |
| Stress / Bench | `20. transfer benchmark (16 MiB default, 1–100 MiB)` | Round-trip with `--retries 2`, SHA-256, `cmp -s`, throughput (`KiB/s`). | **PASS:** Exit `0`, `cmp -s` clean, throughput printed. **FAIL:** Hash/byte mismatch or timeout. |

---

## 6. Code Coverage Report

**Measured:** `2026-12-19` via `bash scripts/runtests.sh` (`-race -trimpath -buildvcs=false`) on **`go1.27.5`** — **Linux/WSL (`83.0%`)** and **Native Windows Git Bash (`80.3%`)**  
**Policy:** **≥ 80.0% total statement coverage required** (enforced by `scripts/runtests.sh`).

| Package | Linux / WSL (`-race`) | Native Windows (`-race`) | Gate | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `github.com/edsilegxrepo/winrm-cli/cmd/winrm-cli` | `0.0%` | `0.0%` | N/A *(entrypoint)* | Thin OS signal/TTY wrapper delegating to `internal/cli.RunWithOptions`. |
| `github.com/edsilegxrepo/winrm-cli/internal/certgen` | **`82.0%`** | **`81.3%`** | PASS | ECDSA/RSA generation, perms/NTFS DACL, symlink/hardlink guards. |
| `github.com/edsilegxrepo/winrm-cli/internal/cli` | **`82.7%`** | **`82.7%`** | PASS | Subcommands (incl. `encrypt-secret`), JSON output, `wrapAuthHint`, completion parity. |
| `github.com/edsilegxrepo/winrm-cli/internal/completion` | **`100.0%`** | **`100.0%`** | PASS | `bash`, `zsh`, `fish`, invalid shell rejection. |
| `github.com/edsilegxrepo/winrm-cli/internal/config` | **`86.5%`** | **`86.3%`** | PASS | Validation matrix, env/file precedence, encrypted secret/proxy rules. |
| `github.com/edsilegxrepo/winrm-cli/internal/fsutil` | **`86.1%`** | **`62.1%`** | PASS | `os.Root` confinement, atomic writes, Unix perms / Windows `ReOpenFile` DACL. |
| `github.com/edsilegxrepo/winrm-cli/internal/probe` | **`81.4%`** | **`81.1%`** | PASS | 4-stage probe + `secrets` failure report, TLS/proxy/Kerberos/hint checks. |
| `github.com/edsilegxrepo/winrm-cli/internal/script` | **`89.8%`** | **`89.1%`** | PASS | Batch parsing/execution, BOM/CRLF/bidi/SHA-256, junction/symlink guards. |
| `github.com/edsilegxrepo/winrm-cli/internal/secrets` | **`90.0%`** | **`90.0%`** | PASS | `secretprotector v0.1.1` adapter, `HostUserAAD`, key precedence, no-leak checks. |
| `github.com/edsilegxrepo/winrm-cli/internal/testutil` | `0.0%` | `0.0%` | N/A *(test helper)* | Compiler-isolated ACL and junction helpers imported only by `*_test.go`. |
| `github.com/edsilegxrepo/winrm-cli/internal/transfer` | **`81.4%`** | **`81.4%`** | PASS | Streaming & parallel downloads, retries, abort signals. |
| `github.com/edsilegxrepo/winrm-cli/internal/transport` | **`85.2%`** | **`85.2%`** | PASS | Decorators, `DiagnoseAuthError`, sentinel-first error classification, redaction, timeouts. |
| **Total (weighted statements)** | **`83.0%`** | **`80.3%`** | **PASS (`≥ 80.0%`)** | All 10 `internal/*` packages pass on both platforms. |

**Latest live Windows VM E2E (`192.168.200.43`, `2026-12-19`):**
- **Linux binary (WSL `scripts/e2e_winrm.sh`):** `20 passed, 0 failed, 1 skipped` (`16 MiB` upload `8192 KiB/s`, 4-worker parallel download `3276 KiB/s`).
- **Windows binary (Cygwin `make e2e` → `winrm-cli.exe`):** `20 passed, 0 failed, 1 skipped` (`16 MiB` upload `8192 KiB/s`, 4-worker parallel download `4096 KiB/s`).
*(Only `Kerberos` skipped on workgroup VM.)*

### How to Refresh Coverage Statistics

**Bash (Linux / WSL / macOS / Windows Git Bash):**
```bash
# Full gate (vet linux+windows, -race, coverage >= 80%, linters)
bash scripts/runtests.sh

# Quick coverage refresh only (cleans up temp file)
cov="$(mktemp)"
go test -race -trimpath -buildvcs=false -coverprofile="$cov" ./...
go tool cover -func="$cov" | tail -n 1
# Optional HTML view: go tool cover -html="$cov" -o /tmp/coverage.html
rm -f "$cov"
```

**PowerShell (Windows — native or via WSL):**
```powershell
# Native Windows via Git Bash
bash scripts/runtests.sh

# Linux via WSL (adds gcc-toolset-14 for -race when needed)
wsl -e bash -lc "cd /mnt/e/data/devel/build/code/public/winrm-cli && bash scripts/runtests.sh"
```

---

## 7. Realistic Data Simulation & Mandatory Live Integration Testing

In-process mocks (`httptest`) validate SOAP XML framing, error paths, retries, and concurrency deterministically, **but they do not replace real Windows WinRM/HTTP.sys/CredSSP/mTLS behavior**. Before cutting a release, live integration tests against real listeners are **mandatory** to verify 100% of functionality end-to-end:

### What Mocks Simulate vs. What Live Listeners Must Prove

| Area | Mock Simulation (`go test`) | Mandatory Live Windows Listener (`e2e_winrm.sh`) |
| :--- | :--- | :--- |
| **SOAP / WS-Man lifecycle** | Synthetic `Create`/`Command`/`Send`/`Receive`/`Signal`/`Delete` XML responses. | Real `winrshost.exe` buffering (~`96 KiB` / ~`50 ms` `ReceiveResponse` cap), shell limits (`MaxShellsPerUser`), and remote `Signal/Terminate`. |
| **Authentication & encryption** | Decorator dispatch and `401`/`403` error mapping. | Real NTLM `--encrypt 128` over TCP `5985`, Basic over HTTPS `5986`, CredSSP v5 TLS tunnel, mutual TLS `clientcertnegotiation=enable` (`--auth cert`), and AD Kerberos (`--encrypt`). |
| **TLS & certificates** | Ephemeral `httptest.NewTLSServer` & self-signed certs (valid/expiring/expired/wrong-CA/IP SAN). | Real Windows `LocalMachine\My` cert binding, `Root`/`TrustedPeople` mapping, UPN `@` requirement, clock skew, and TLS 1.3 handshake. |
| **Large-file & stress transfers** | Synthetic payloads (0 B, 100 KiB, multi-range) + injected `503`/overflow/truncation. | Real `1–100 MiB` round-trips verified via SHA-256 and `cmp -s`, concurrency sweeps (`1→16` workers), envelope sweeps (`16 KiB` floor, `153600` default, `512 KiB`). |
| **PowerShell script & batch execution** | Mock stdout/stderr + Base64 `-EncodedCommand` decoding. | Real `powershell.exe` execution, `>16 KiB` `-File` workaround for `cmd.exe` 8191-char limit, multi-command shell reuse. |

### Reference Live Lab Procedure (100% Functionality)
See [docs/E2E_HOWTO.md](docs/E2E_HOWTO.md) for the complete scripted walkthrough:
1. Build Linux binary (`make build`) and generate ECDSA P-256 client cert (`winrm-cli gencert --cn winrmtest@<WIN_HOST>`).
2. Provision disposable Windows lab VM using `scripts/winrm_env_setup.ps1` in **Windows PowerShell 5.1 (`powershell.exe`)**.
3. Export and convert `winrm-ca.cer` (DER) → `test/winrm-ca.crt` (PEM).
4. Execute `make e2e` (or `scripts/e2e_winrm.sh`, all 21 scenarios; optionally with `KRB_HOST`/`KRB_CCACHE` or `KRB_REALM` on an AD domain-joined host for `21/21`).
5. Run stress scenarios from `docs/E2E_HOWTO.md`: `BENCH_MB=100`, concurrency sweep (`1,4,6,8,16`), envelope sweep (`16384,153600,512000`), soak runs (`RUNS=10`), and concurrent multi-client stress (`CLIENTS=4`).

---

## 8. How to Run the Tests

### Bash (Linux / WSL / macOS / Windows Git Bash / Cygwin)

```bash
# 1. Recommended full CI gate (vet linux+windows, -race, >=80% coverage, linters)
bash scripts/runtests.sh

# 2. Fail if any optional linter is missing
REQUIRE_LINT=1 bash scripts/runtests.sh

# 3. Makefile shortcuts
make test
make lint    # alias: make vet
make e2e     # auto-builds temp binary (winrm-cli / .exe), runs all 21 E2E scenarios, cleans up

# 4. Run a single package or test with race detector
go test -race -v ./internal/transfer -run TestParallelDownload

# 5. Live Windows E2E with custom target or prebuilt binary (BIN is optional; auto-built if unset)
HOST=192.168.200.43 \
TLS_NAME=CS-MAIN-VM208 \
WINRM_USER=winrmtest \
CREDSSP_INSECURE=1 \
BENCH_MB=16 \
make e2e

# Override BIN to test a specific release binary built outside the repo
BIN=../../../bin/winrm-cli make e2e

# 6. Combined CI gate + full 100 MiB stress E2E
RUN_E2E=1 HOST=192.168.200.43 TLS_NAME=CS-MAIN-VM208 \
WINRM_USER=winrmtest BENCH_MB=100 BENCH_CONCURRENCY=8 \
bash scripts/runtests.sh
```

### PowerShell (Windows)

```powershell
# 1. Run full unit + race + coverage + lint suite natively or via WSL
bash scripts/runtests.sh
wsl -e bash -lc "cd /mnt/e/data/devel/build/code/public/winrm-cli && bash scripts/runtests.sh"

# 2. Run all 21 live E2E scenarios (auto-builds winrm-cli.exe in temp, auto-cleans up; requires jq)
make e2e

# 3. Or run live E2E using the Linux binary via WSL
wsl -e bash -lc "cd /mnt/e/data/devel/build/code/public/winrm-cli && make e2e"

# 4. Native Windows unit test run (all 10 internal/* packages pass with -race)
go test -race -cover -trimpath -buildvcs=false ./...

# 5. Cross-compile / vet natively
go vet ./...

# 6. Provision a disposable Windows lab VM (must use Windows PowerShell 5.1, NOT pwsh.exe)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Temp\winrm_env_setup.ps1 `
    -RemoteAddress 192.168.200.70 `
    -HostName CS-MAIN-VM208 `
    -TestUser winrmtest `
    -ClientCertPath C:\Temp\client.cer
```

---

## 9. Maintenance and Troubleshooting

### Adding or Updating Tests
- Keep tests in the same package (`*_test.go`) using standard library `testing` — do not add third-party assertion libraries.
- Use `t.TempDir()`, `t.Context()`, `t.Setenv()`, and `t.Chdir()` so tests stay parallel-safe and leak-free.
- When adding CLI flags, update shell completions (`internal/completion`); `TestCompletionFlagParity` enforces parity automatically.
- Refresh Section 6 coverage stats whenever packages or tests change, keeping total coverage **≥ 80.0%** and keeping `scripts/runtests.sh` passing.
- Never commit `test/`, `*.crt`, `*.cer`, `*.key`, `*.pem`, or `*.prof` files.

### Troubleshooting

| Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| Native Windows `os.Symlink` logs `skipping ... on unprivileged Windows` | Non-elevated Windows accounts without Developer Mode lack `SeCreateSymbolicLinkPrivilege`. | Expected — directory reparse-point checks run via unprivileged `mklink /J` junctions; file symlinks run unconditionally on Linux/WSL. |
| Native Windows test uses `t.TempDir()` and fails with `NTFS ACL grants access to Authenticated Users` | `%TEMP%` (e.g., `F:\TEMP`) inherits broad `Authenticated Users` ACEs. | Use `testutil.MakePrivateTempDir(t)` (or `MakePrivateTempDirInWD(t, prefix)` for `secretprotector` key files) in new tests. |
| `scripts/runtests.sh` prints `[WARN] CGO_ENABLED=0 or no C compiler found; running tests without -race` | C compiler (`gcc`/`cc`/`clang`) not in `PATH` or `CGO_ENABLED=0`. | Add `gcc` to `PATH` (e.g., `/opt/rh/gcc-toolset-14/root/usr/bin` on RHEL/WSL) and ensure `CGO_ENABLED=1` to enable `-race`. |
| `error: binary not found or not executable: <path>` | Explicitly supplied `BIN=` does not exist or is not executable. | Omit `BIN` to let `make e2e` / `scripts/e2e_winrm.sh` auto-build a temp binary, or pass a valid path (e.g., `BIN=../../../bin/winrm-cli`). |
| `credssp server returned error code 0xC0000234` (or `HTTP 401` across all password modes while `--auth cert` passes) | Account is locked out (`STATUS_ACCOUNT_LOCKED_OUT`). | Unlock via elevated VM shell (`net user <user> /active:yes` or `Unlock-LocalUser`) or wait for lockout expiry. `e2e_winrm.sh` fails fast on test #1 exit `5` to prevent triggering lockout. |
| `error: total coverage X% is below target 80.0%` | Uncovered new code dropped weighted statement coverage below `MIN_COVERAGE`. | Inspect uncovered functions with `go tool cover -func=<covfile>` or `-html=<covfile>` and add unit/mock tests. |
| `Could not load file or assembly 'System.Runtime, Version=10.0.0.0'` | Ran `scripts/winrm_env_setup.ps1` in PowerShell 7 (`pwsh.exe`). | Run with built-in Windows PowerShell 5.1 (`powershell.exe`). |
| `certificate signed by unknown authority` (E2E) | `test/winrm-ca.crt` is stale after re-running `winrm_env_setup.ps1`. | Re-fetch `C:\Temp\winrm-ca.cer` and re-convert DER → PEM (`openssl x509 -inform DER`). |
| `credssp tls handshake failed: certificate is not valid for any names` (E2E) | Workgroup CredSSP SSP uses a self-signed cert without SANs. | Pass `CREDSSP_INSECURE=1` (lab only) or `SKIP_CREDSSP=1`. |
| `--auth cert` returns `503 - invalid content type` or `incomplete structure` | `clientcertnegotiation` disabled, missing `@` in `--cn`, or clock skew. | Re-run `winrm_env_setup.ps1`, use UPN `--cn user@host`, and run `w32tm /resync /force`. |
| Concurrent E2E clients fail opening shells | `MaxShellsPerUser` exhausted (`4` workers × `4` clients ≈ `16–20` shells). | Reduce `BENCH_CONCURRENCY` or `CLIENTS`, or inspect `winrm get winrm/config/winrs`. |
