# Architecture Documentation (`winrm-cli`)

Technical architecture reference for `github.com/edsilegxrepo/winrm-cli` (v2.1.0, **Go 1.27+**) — a modular, pure-Go command-line client for WinRM/WinRS remote command execution, read-only diagnostics, sanitized batch scripts, chunked/parallel file transfers, local secret protection (`secretprotector`), client certificate generation, and shell completions.

---

## 1. Architecture and Design Choices

`winrm-cli` separates a thin process entrypoint (`cmd/winrm-cli`) from cohesive, dependency-layered `internal/` packages with zero package-global mutable state and explicit I/O seams (`cli.Options`) for deterministic testing and safe deferred cleanup.

```mermaid
flowchart TD
    User["Operator / CI Pipeline"] --> Main["cmd/winrm-cli (signals, TTY, os.Exit)"]
    Main --> CLI["internal/cli (subcommands, flags, JSON/text output)"]

    CLI --> Config["internal/config (precedence, validation, ExitError)"]
    CLI --> Completion["internal/completion (bash, zsh, fish)"]
    CLI --> CertGen["internal/certgen (ECDSA/RSA X.509)"]
    CLI --> Probe["internal/probe (4-stage diagnostic probe)"]
    CLI --> Script["internal/script (batch runner & loader)"]
    CLI --> Transfer["internal/transfer (streaming & parallel I/O)"]
    CLI --> Transport["internal/transport (WinRM Client & RawClient)"]

    Probe --> Transport
    Script --> Transport
    Transfer --> Transport

    Config --> FSUtil["internal/fsutil (os.Root, atomic I/O, Unix/Win ACLs)"]
    CertGen --> FSUtil
    Script --> FSUtil
    Transfer --> FSUtil

    Transport --> WinRM["github.com/masterzen/winrm (WS-Man SOAP)"]
    WinRM --> Remote["Remote Windows WinRM Listener (5985 / 5986)"]
```

### Key Design Choices
- **Thin entrypoint, testable core:** `cmd/winrm-cli/main.go` handles only `signal.NotifyContext`, `term.IsTerminal`, interactive password prompting (`clear(pw)`), and `os.Exit(code)`. Every subcommand runs inside `internal/cli.RunWithOptions` and returns errors instead of calling `os.Exit`, guaranteeing `defer` cleanup executes.
- **Per-subcommand `flag.NewFlagSet`:** Avoids global `flag.CommandLine` state and prevents duplicate flag errors on stderr.
- **Two WinRM execution modes (`*winrm.Client` vs `*transport.RawClient`):**
  - Standard `exec`, `check`, and `script` use `masterzen/winrm`'s high-level `Client`/`Shell` API with copied `*winrm.DefaultParameters` (never mutating global defaults).
  - File transfers (`upload`/`download`) use synchronous `transport.RawClient` RPCs (`OpenShell`, `Execute`, `Send`, `Receive`, `Signal`, `DeleteShell`) on a single `winrm.Transporter` to avoid contention with background `Receive` goroutines on single-connection transports (such as `winrm.ClientNTLM`, which pins `MaxConnsPerHost = 1`) and to surface real HTTP errors instead of shadowed `io.ErrShortWrite`.
- **Single-shell batch reuse:** `internal/script.RunBatch` opens one WS-Man shell for the entire batch (or attaches to an existing `--shell-id` without creating/deleting it) and stops on the first non-zero exit code.
- **Static pure-Go binaries:** Built with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, and `-ldflags "-s -w -X main.version=..."` via `Makefile` → `build_go.sh` into external `$BIN_DIR` (outside the repository).
- **Go 1.27 stdlib idioms:** Uses `errors.AsType` (for `*config.ExitError`, `*winrm.ExecuteCommandError`, `net.Error`), `os.Root` (path confinement), `sync.WaitGroup.Go`, `clear(pw)`, `testing.T.Context`/`Chdir`/`Setenv`, `math/rand/v2`, and `log/slog`.
- **Granular exit-code taxonomy:** Pre-execution and transport errors map cleanly to codes `2–9` (and matching `"error_code"` strings in `--json`), while completed remote commands preserve the exact remote exit code.

### Assumptions
- Target hosts expose Microsoft WinRM/WS-Man (`/wsman`) on TCP `5985` (HTTP) or `5986` (HTTPS) unless overridden with `--port`.
- For `upload`, `download`, and `--ps-file` (`>16 KiB` `-File`), PowerShell is available on the target Windows host.
- Clocks between client and Windows host are synchronized within `< 5 min` (critical for Kerberos and X.509 client certificate validity; `certgen` also backdates `NotBefore` by ~5 minutes).
- Windows `WSMan:\localhost\ClientCertificate` expects client certificate subjects in UPN format (`user@host`).
- File transfers are intended for small-to-medium payloads (default cap `10 MiB`, hard ceiling `100 MiB`).

### Edge Cases Handled
- **Trailing arguments (`--`):** Preserved as WS-Man `<Arguments>` elements rather than silently dropped.
- **Open non-EOF stdin pipes:** Non-TTY stdin is buffered (`32 KiB`) and `RunCommand` avoids blocking when a command exits before stdin closes (`done` channel guard).
- **Command-line length limits (`cmd.exe` 8191 chars):** Large PowerShell scripts can be uploaded and executed via `-File`.
- **Early remote exit on upload:** If remote PowerShell exits before reading stdin (e.g., destination exists), `RawClient` surfaces the real stderr/stdout exit message instead of deadlocking.
- **Small vs. large download handoff:** Files `< 1 MiB` stream back directly inside the single metadata shell (`errUseParallel` sentinel triggers multi-shell handoff only when `size >= 1 MiB`).
- **0-byte transfers:** Handled cleanly with exact SHA-256 verification and atomic file creation.
- **Symlinked roots vs. symlinked leaf files:** `fsutil.ConfinePath` resolves canonical `--script-root` / `--local-root` paths while preserving the leaf component so `os.Root.Lstat` still rejects leaf symlinks.
- **UTF-8 boundary-safe truncation:** `transport.LimitedBuffer` never splits multibyte UTF-8 runes when capping captured output for `--json` or batch summaries.
- **Retry shift overflow & non-idempotent output:** `DoWithRetryIf` clamps shift exponent (`min(attempt, 6)`, max `30s` delay + jitter), and `RunCommand` retries **only** `CreateShell` (never re-executing commands that may already have produced side effects or output).
- **Upstream proxy/dialer limits:** Because `masterzen/winrm` lacks `*WithDial`/`*WithProxyFunc` constructors on some transports, `--socks5` and `--proxy` are rejected fast for unsupported combinations (`kerberos`, encrypted `ntlm`, and `--proxy` with `cert`).
- **Credential conflicts & whitespace:** `WINRM_PASSWORD` preserves leading/trailing whitespace, suppresses `KRB5CCNAME`, and fails validation if combined with `--password`, `--password-env`, `--ask-pass`, or `--ccache`.

### Performance and Efficiency
- **Single `shell/Send` envelope packing:** In `strictStdin` mode, chunked uploads read directly from `*strings.Reader`/`*bytes.Reader` (or `128 KiB` buffer) instead of splitting at `32 KiB`, sending up to `100 KiB` raw chunks inside a single SOAP envelope (`ChunkSizeForEnvelope` scales from `MinRawChunkBytes` at `16 KiB` envelopes up to `MaxRawChunkBytes` at `512 KiB`).
- **Parallel byte-range downloads:** Because Windows `winrshost.exe` caps single-shell `ReceiveResponse` throughput (~`96 KiB` / ~`50 ms`, ~`1.85 MiB/s` on 1 Gbps LAN), `downloadParallel` fans out `1–16` workers (default `4`, peaking around `8` at ~`9.7 MiB/s` in lab tests) writing directly into disjoint offsets of a pre-allocated temp file via `os.File.WriteAt`.
- **Single-pass streaming hashing:** Uploads and single-shell downloads hash bytes on the fly via `io.Pipe` without loading full payloads into memory; parallel downloads pre-allocate once (`dst.Truncate`), write out-of-order safely, and perform one constant-time SHA-256 verification before atomic rename.
- **Pre-built encrypted NTLM transporter:** `BuildDecorator` creates one encrypted NTLM transporter upfront and hands it out via `sync.Once` on the first call, avoiding redundant initialization.

---

## 2. Data Flow and Control Logic

### Operational Flow & Code Relations
1. **Invocation & Context (`cmd/winrm-cli/main.go`):** Captures `SIGINT`/`SIGTERM` into `ctx`, checks TTY state, prepares the password prompt closure, and invokes `cli.RunWithOptions`.
2. **Configuration Resolution (`internal/cli/flags.go` + `internal/config`):** Loads optional `--config` JSON (`LoadFile` enforces `0600` Unix perms / NTFS DACL, non-symlink, `DisallowUnknownFields`), overlays `WINRM_*` environment variables, overlays explicit CLI flags (**CLI > env > config > defaults**), resolves credentials, and validates auth/TLS/proxy/timeout constraints.
3. **Subcommand Dispatch (`internal/cli`):**
   - `exec` → `transport.ApplyCmdTimeout` → `transport.NewClient` → `transport.PrepareCommand` (or `script.LoadPSFile`) → `transport.RunCommand`
   - `check` → `probe.Run` (4 stages: DNS → TCP → TLS → WinRM shell open+close; zero payload execution)
   - `script` → `script.LoadFile` / `ParseCommands` → `dry-run` preview or `script.RunBatch` (single reused shell)
   - `upload` / `download` → `fsutil.ConfinePath` + `os.Root` → `transfer.Upload` / `transfer.Download` (via `transport.RawClient`)
   - `gencert` → `certgen.Generate` → `certgen.WriteFiles` (atomic `os.Root`, mode `0600` key)
   - `encrypt-secret` → `secrets.HostUserAAD` (or `--aad`) → `secrets.Encrypt` (`v1:gcm:` AES-256-GCM)
   - `completion` → `completion.Generate` (`bash` | `zsh` | `fish`)
4. **Error Classification & Output:** Returned errors pass through `transport.ClassifyError` (`ExitError` code `2–9` + label), `transport.RedactSecrets`, and (for `ExitAuth`) `transport.DiagnoseAuthError` (NTSTATUS, Kerberos KDC/AP, cert/TLS, HTTP `401` vs `403`), emitting structured `--json` or concise stderr diagnostics.

### Sequence Diagrams

The end-to-end flow is split into three focused diagrams for readability.

#### 2.1 Startup, Configuration & Policy Validation

```mermaid
sequenceDiagram
    actor Op as Operator / CI
    participant Main as cmd/winrm-cli
    participant CLI as internal/cli
    participant Cfg as config & fsutil

    Op->>Main: winrm-cli <subcmd> [flags] [args]
    Main->>CLI: RunWithOptions(ctx, args, Options)
    CLI->>Cfg: LoadFile (0600/DACL) -> ApplyEnv -> CLI flags -> Validate()
    alt Validation / Policy Error
        Cfg-->>CLI: error (traversal, conflict, open ACL, bad flag)
        CLI-->>Main: ExitError (code 2 or 8)
        Main-->>Op: stderr / JSON error_code, exit 2 or 8
    else Valid Config
        Cfg-->>CLI: validated Config
        CLI->>CLI: dispatch subcommand handler
    end
```

#### 2.2 Command & Batch Script Execution (`exec` / `script`)

```mermaid
sequenceDiagram
    participant CLI as internal/cli
    participant Trans as internal/transport
    participant WinRM as Remote WinRM (/wsman)

    CLI->>Trans: ApplyCmdTimeout + NewClient + PrepareCommand
    Trans->>WinRM: OpenShell (retried on transient errors only)
    WinRM-->>Trans: ShellId
    loop Single command (exec) or sequential commands (script)
        Trans->>WinRM: Execute (cmd + args / -EncodedCommand)
        par Streaming I/O
            Trans->>WinRM: Send (buffered 32 KiB stdin, done chan guard)
        and
            WinRM-->>Trans: Receive (stdout, stderr)
        end
        opt Context canceled or timeout
            Trans->>WinRM: Signal (Terminate)
        end
    end
    Trans->>WinRM: DeleteShell
    Trans-->>CLI: exitCode, output, error
    CLI->>Trans: ClassifyError + RedactSecrets (if error)
```

#### 2.3 Parallel File Download (`download >= 1 MiB`)

```mermaid
sequenceDiagram
    participant CLI as internal/cli
    participant FS as internal/fsutil
    participant Trans as transport.RawClient
    participant WinRM as Remote WinRM (/wsman)

    CLI->>FS: ConfinePath + open os.Root
    CLI->>Trans: OpenShell + Execute (meta/size/SHA-256)
    WinRM-->>Trans: "<size> <sha256>"
    Trans-->>CLI: errUseParallel{size, sha}
    CLI->>FS: StreamAtomicScoped (pre-allocate temp file)
    par Workers 0..N-1 (1..16)
        Trans->>WinRM: OpenShell + Execute range [offset,+len]
        WinRM-->>Trans: Receive raw bytes -> dst.WriteAt()
        Trans->>WinRM: DeleteShell
    end
    CLI->>FS: Constant-time SHA-256 verify + atomic rename (0600)
    CLI->>Trans: ClassifyError + RedactSecrets (if error)
```

---

## 3. Performance and Scalability

### Concurrency Model

`winrm-cli` deliberately minimizes goroutine complexity and **avoids unnecessary channel pipelines**, preferring `sync.WaitGroup` (`Go` helper from Go 1.25+/1.27), `io.Pipe`, `sync/atomic`, `sync.Mutex`, and `context.Context` cancellation:

| Component | File | Goroutines | Synchronization & Channel Structures | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Process signal handling** | `cmd/winrm-cli/main.go` | Managed by stdlib | `signal.NotifyContext(bg, os.Interrupt, SIGTERM)` | Graceful cancellation propagating `ctx.Done()` to active polls and remote `Signal`. |
| **Command I/O pumping** | `internal/transport/transport.go` | Up to 3 (`stdin`, `stdout`, `stderr`) | **`done := make(chan struct{})`** (closed after `remoteCmd.Wait()`), `stdinMu sync.Mutex`, `stdinWG sync.WaitGroup`, `wg sync.WaitGroup` | Prevents stdin goroutine from sending EOF or redundant `Signal` after remote exit; copies stdout/stderr concurrently without deadlock. |
| **Streaming upload** | `internal/transfer/transfer.go` | 1 producer + main RPC loop | `io.Pipe()` (`pr`/`pw`), `sync.WaitGroup`, `context.WithCancel` | Streams local file chunks through size-cap check into WinRM upload without buffering the full file in RAM. |
| **Streaming download** | `internal/transfer/transfer.go` | 1 consumer + main RPC loop | `io.Pipe()` (`pr`/`pw`), `sync.WaitGroup`, `aborted atomic.Bool` (raw mode), `context.WithCancel` | Parses metadata header, hashes bytes on the fly, writes atomically; `aborted` triggers immediate `rc.Signal` on parse failure. |
| **Parallel range download** | `internal/transfer/parallel.go` | `workers` (`1–16`, default `4`) | `groupCtx, cancel`, `wg sync.WaitGroup`, `errOnce sync.Once`, `progressBytes / polls / bytesIn atomic.Int64`, `progressMu sync.Mutex` | Fan-out/fan-in disjoint byte ranges written lock-free via `dst.WriteAt`; first error cancels all sibling workers via `errOnce` + `cancel()`. |
| **Encrypted NTLM init** | `internal/transport/transport.go` | Caller goroutine | `sync.Once` | Reuses pre-validated encrypted NTLM transporter on initial call. |

### Channel & Backpressure Design
- **Only one explicit Go channel** exists in the entire application: `done := make(chan struct{})` in `RunOnShell` / `RunCommand`. It acts as a pure broadcast shutdown signal (`close(done)`), never passing data, eliminating risk of blocked senders or leaked goroutines.
- **Unbuffered `io.Pipe()`** pairs in `transfer` provide natural **synchronous backpressure**: disk reads cannot outpace WinRM `Send` requests, and WinRM `Receive` loops cannot allocate unbounded memory while waiting on local disk writes or SHA-256 hashing.
- **Parallel download scalability:** `MaxDownloadConcurrency` is hard-capped at `16` to stay well below Windows' default `MaxShellsPerUser` (`30`). Reference lab results (`100 MiB`, 1 Gbps LAN, HTTPS/NTLM TLS 1.3):
  - `1` worker: ~`54.0s` (`1.85 MiB/s`)
  - `4` workers *(default)*: ~`15.5s` (`6.44 MiB/s`)
  - `8` workers *(peak)*: ~`10.3–10.4s` (`9.67 MiB/s`)
  - `16` workers: ~`11.3s` (`8.82 MiB/s` — diminishing returns / WinRM shell overhead)
- **Retry backoff:** `DoWithRetryIf` uses a `time.NewTimer` with `select` on `<-ctx.Done()` and `<-timer.C`, bounded exponentially (`min(attempt, 6)`, capped at `30s`) with jitter.

---

## 4. Dependencies

### Direct & Key Indirect Go Modules (`go.mod`, target `go 1.27`)

| Module | Type | Role |
| :--- | :--- | :--- |
| `github.com/edsilegxrepo/secretprotector` | Direct | Local secret encryption/decryption (`v1:gcm:` AES-256-GCM + AAD) and handle-based OS key-file security (`pkg/libsecsecrets` `v0.1.1`). |
| `github.com/masterzen/winrm` | Direct | Core WS-Man/WinRS SOAP client, transports (Basic, NTLM, encrypted NTLM, Kerberos, CredSSP, client cert), `Powershell()` encoder. |
| `github.com/jcmturner/gokrb5/v8` | Direct | Kerberos `krb5.conf` and credential cache parsing/expiry diagnostics in `internal/probe`. |
| `golang.org/x/net` | Direct | `proxy.SOCKS5` dialer in `internal/transport`. |
| `golang.org/x/sys` | Direct | Windows NTFS DACL inspection and hardening (`golang.org/x/sys/windows`) in `internal/fsutil/perm_windows.go`. |
| `golang.org/x/term` | Direct | TTY detection (`IsTerminal`) and masked interactive password reading (`ReadPassword`). |
| `github.com/Azure/go-ntlmssp`, `github.com/ChrisTrenkamp/goxpath`, `github.com/masterzen/simplexml`, `github.com/gofrs/uuid`, `github.com/hashicorp/go-uuid`, `github.com/jcmturner/*`, `golang.org/x/crypto`, `golang.org/x/text` | Indirect | Transitive dependencies of `masterzen/winrm` and `gokrb5/v8` (NTLM SSP, XPath/XML SOAP parsing, UUIDs, Kerberos crypto). |

### Build, Test & Operational Scripts / Utilities

| Artifact | Purpose |
| :--- | :--- |
| `Makefile` + `../../private/devops/build_tasks/build_go.sh` | DRY build/lint/test/package/clean orchestrator consuming `build.json`; outputs static binaries outside the repo (`$BIN_DIR`). |
| `build.json` | Single source of truth for package name, version (`2.1.0`), entrypoint (`./cmd/winrm-cli`), `version_pkg`, `cgo: false`, metadata. |
| `scripts/runtests.sh` | Portable CI gate: Linux+Windows `go vet`, `-race` tests, `>=80.0%` coverage enforcement, optional linters (`golangci-lint`, `staticcheck`, `gosec`, `nilness`, `shellcheck`), optional E2E. |
| `scripts/e2e_winrm.sh` | 21-scenario live Windows/Linux E2E & benchmark runner via `make e2e` (`bash`, `jq`, `openssl`, `cmp`; auto-builds temp binary, fails fast on initial NTLM exit `5` to avoid account lockout, uses `icacls`/`cygpath` on Windows). |
| `scripts/winrm_env_setup.ps1` | Disposable lab VM provisioning script (requires Windows PowerShell 5.1 `powershell.exe`, **not** `pwsh.exe`). |
| Runtime OS dependencies | **None** for static Linux/Windows binaries (`CGO_ENABLED=0`); Kerberos mode additionally requires `krb5.conf` and a TGT cache (`kinit`) or domain credentials. |

### Internal & External Package Dependency Graph

```mermaid
flowchart TD
    subgraph Entry["Entrypoint"]
        CmdMain["cmd/winrm-cli"]
    end

    subgraph CLILayer["CLI Orchestration"]
        PkgCLI["internal/cli"]
    end

    subgraph Features["Feature Packages"]
        PkgProbe["internal/probe"]
        PkgScript["internal/script"]
        PkgTransfer["internal/transfer"]
        PkgCertGen["internal/certgen"]
        PkgComp["internal/completion"]
    end

    subgraph Core["Core Packages"]
        PkgTransport["internal/transport"]
        PkgConfig["internal/config"]
        PkgSecrets["internal/secrets"]
        PkgFSUtil["internal/fsutil"]
    end

    subgraph External["External Modules"]
        ModSec["secretprotector/libsecsecrets"]
        ModWinRM["masterzen/winrm"]
        ModKrb["gokrb5/v8"]
        ModXTerm["golang.org/x/term"]
        ModXNet["golang.org/x/net/proxy"]
        ModXSys["golang.org/x/sys/windows"]
    end

    CmdMain --> PkgCLI
    CmdMain --> PkgConfig
    CmdMain --> ModXTerm

    PkgCLI --> PkgConfig
    PkgCLI --> PkgProbe
    PkgCLI --> PkgScript
    PkgCLI --> PkgTransfer
    PkgCLI --> PkgTransport
    PkgCLI --> PkgCertGen
    PkgCLI --> PkgComp
    PkgCLI --> PkgSecrets
    PkgCLI --> ModWinRM
    PkgCLI --> ModXTerm

    PkgProbe --> PkgConfig
    PkgProbe --> PkgTransport
    PkgProbe --> PkgSecrets
    PkgProbe --> ModKrb

    PkgScript --> PkgTransport
    PkgScript --> PkgFSUtil
    PkgScript --> ModWinRM

    PkgTransfer --> PkgTransport
    PkgTransfer --> PkgFSUtil
    PkgTransfer --> ModWinRM

    PkgTransport --> PkgConfig
    PkgTransport --> PkgSecrets
    PkgTransport --> ModWinRM
    PkgTransport --> ModXNet

    PkgCertGen --> PkgFSUtil
    PkgConfig --> PkgFSUtil
    PkgConfig --> PkgSecrets
    PkgSecrets --> ModSec
    PkgFSUtil --> ModXSys
```

*(Note: Dependency graph is strictly acyclic (DAG). `internal/fsutil`, `internal/secrets`, and `internal/completion` have zero internal package dependencies.)*

---

## 5. Security Architecture

`winrm-cli` applies **defense in depth** across credential hygiene, filesystem confinement, cryptographic defaults, transport/protocol hardening, and Windows RBAC/token enforcement.

```mermaid
flowchart TD
    subgraph Input["Layer 1: Local Input & Credential Hygiene"]
        Creds["No plaintext JSON passwords; secretprotector v1:gcm: (+AAD) / env / prompt; ZeroBuffer & RedactSecrets"]
        CfgGuard["--config: non-symlink; Unix 0600 / Win NTFS DACL; DisallowUnknownFields"]
        Root["os.Root confinement (--script-root / --local-root); reject .., symlinks, hardlinks"]
        Sanitize["Strict UTF-8, strip BOM, CRLF->LF, reject controls/bidi; Base64 psUTF8Literal"]
    end

    subgraph Transport["Layer 2: Transport & Protocol Hardening"]
        HTTPS["Optional --require-https gate; TLS MinVersion floor, custom CA & SNI"]
        Methods["Auth (--auth): basic | ntlm (+encrypt, 128-bit) | kerberos (+encrypt) | credssp (v5, CVE-2018-0886) | cert (mTLS)"]
        Crypto["certgen: ECDSA P-256 default (P-384/521, RSA 2048/4096); key mode 0600 / owner-only DACL"]
    end

    subgraph Verify["Layer 3: Integrity & Output Protection"]
        Hash["Constant-time SHA-256 (--script-sha256 & upload/download verification)"]
        OutPerms["Output files & keys: Unix 0600 / Win owner-only DACL; refuse overwrite without --force"]
    end

    subgraph RBAC["Layer 4: Remote Windows Access Control (RBAC)"]
        WSMan["WinRM Listener Authorization (HTTP.sys TLS & clientcertnegotiation)"]
        AuthZ["Principal & Token RBAC: Admins (S-1-5-32-544), Remote Management Users, UPN cert map, UAC token filter"]
        Limits["Host Guardrails: MaxShellsPerUser, MaxEnvelopeSize, firewall IP allowlist (5985/5986)"]
    end

    Input --> Transport
    Transport --> Verify
    Transport --> RBAC
```

### Security Controls Summary

| Layer | Control | Implementation |
| :--- | :--- | :--- |
| **Credentials & secrets** | Rejects plaintext `"password"` in JSON config; supports AES-256-GCM `v1:gcm:` via `secretprotector v0.1.1` (`encrypted_password` with canonical lowercased `winrm-cli:<host>:<user>` AAD, `encrypted_proxy` with `nil` AAD, and auto-decrypted `WINRM_PASSWORD`/`--password-env`); delegates OS key-file checks (Unix UID + `0400`/`0600`; Windows handle final path, Owner SID, strict NTFS DACL) to `libsecsecrets.ResolveKey`; warns on argv secrets; zeroizes byte buffers (`ZeroBuffer` / `clear(pw)`); redacts raw & URL-encoded proxy/password secrets in error messages (`transport.RedactSecrets`, `u.Redacted()`); rejects conflicting password sources. | `internal/secrets/secrets.go`, `internal/config/file.go`, `internal/config/config.go`, `internal/cli/encrypt_secret.go`, `cmd/winrm-cli/main.go`, `internal/transport/classify.go` |
| **Filesystem & TOCTOU** | Confines `--ps-file`, `script`, `upload`, `download`, and `gencert` paths via Go `os.Root`; rejects `..` traversal, symlinks, hardlink aliases, directories, and group/world-writable scripts (`mode & 0o022 != 0` on Unix; `Everyone`/`BUILTIN\Users`/`Authenticated Users` write ACEs on Windows). Downloads and keys are written atomically with `0600` (Unix) or protected owner-only NTFS DACL (Windows). | `internal/fsutil/path.go`, `internal/fsutil/perm_unix.go`, `internal/fsutil/perm_windows.go` |
| **Injection & content safety** | Batch and `--ps-file` scripts enforce size/line/count caps (`1 MiB` / `500` cmds / `8 KiB` per line; `512 KiB` for `--ps-file`), strict UTF-8, and reject NUL, bare CR, ASCII controls, Unicode bidi overrides, and zero-width runes. Remote file paths are Base64-encoded (`psUTF8Literal`) and never interpolated raw into PowerShell. | `internal/script/loader.go`, `internal/script/batch.go`, `internal/transfer/transfer.go` |
| **Authentication methods** | **Basic** (pair with `--https`), **NTLM** (supports SOAP `--encrypt` + `--ntlm-min-key-bits 128`), **Kerberos** (`KRB5CCNAME` `FILE:` stripped, SPN, realm, `--krb-conf`, `--encrypt` eliminates `AllowUnencrypted=true`), **CredSSP** (always TLS-tunneled, defaults `--credssp-min-version 5` to block CVE-2018-0886 downgrade, stdin disabled), **Cert** (mutual TLS, requires `--https`). | `internal/transport/transport.go`, `internal/config/config.go` |
| **Access control (RBAC)** | Authorization is enforced server-side by Windows WinRM/WS-Man: authenticated callers must belong to **Administrators** (`S-1-5-32-544`) or **Remote Management Users** (or hold explicit `winrm` SDDL permissions) on the target host. Certificate auth maps client X.509 UPN (`user@host`) via `WSMan:\localhost\ClientCertificate`. Client enforces optional `--require-https` pipeline policy. | Target host WinRM / Windows Security; `internal/certgen`, `internal/config` |
| **Integrity verification** | Constant-time `crypto/subtle.ConstantTimeCompare` for `--script-sha256` pins and end-to-end upload/download SHA-256 verification; failures map to exit code `7` (`integrity`). | `internal/script/loader.go`, `internal/transfer/parallel.go`, `internal/transfer/transfer.go` |
| **Key generation** | `gencert` defaults to ECDSA P-256 (also supports P-384/P-521 and RSA `2048`/`4096`), refuses weak keys (`RSA-512`/`1024`), sets `ExtKeyUsageClientAuth`, backdates `NotBefore` ~5 min, refuses overwriting symlinks/directories/same-file hardlinks, and cleans up on pre-flight failure. | `internal/certgen/certgen.go` |

### Secret Handling & Windows Notes
- **No raw `--master-key` flag & deterministic precedence:** `winrm-cli` intentionally omits a raw master-key CLI argument. Master-key resolution follows `--master-key-file` > `--master-key-env` > config `master_key_file` > config `master_key_env` > ambient `SECRETPROTECTOR_MASTER_KEY`.
- **Memory boundary:** `ZeroBuffer` overwrites `masterKey` and decrypted `[]byte` slices on return; because `masterzen/winrm.NewClientWithParameters` accepts `password string`, one Go heap string copy persists for the command's lifetime.
- **Windows private-file hardening & test isolation:** `RestrictPrivateFile` reopens a `READ_CONTROL|WRITE_DAC` handle via `kernel32.dll` `ReOpenFile` directly from `f.Fd()` for TOCTOU-safe protected NTFS DACL enforcement (`internal/fsutil/perm_windows.go`). `internal/testutil` is compiler-isolated to `*_test.go` builds only.
