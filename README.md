# winrm-cli

Modern, pure-Go command-line client for executing remote commands, running diagnostics, executing sanitized batch scripts, and transferring small files over WinRM/WinRS.

Built against [`github.com/masterzen/winrm`](https://github.com/masterzen/winrm) with **Go 1.27+**.

## Requirements

- **Go 1.27+** (for building from source; static binaries have zero runtime dependencies)
- For Kerberos authentication: a valid `krb5.conf` and either a TGT cache (`kinit`) or domain username/password/realm

## Building

`Makefile` delegates to the external build engine (`BUILD_GO`, defaulting to `../../private/devops/build_tasks/build_go.sh`) and writes all build artifacts **outside the repository** — binaries to `BIN_DIR` (default `../bin` relative to the workspace `code/` root) and release packages to `DIST_DIR` (default `../distrib`):

```sh
make lint           # mod tidy, gofumpt, go vet, golangci-lint, govulncheck, gosec (alias: make vet)
make test           # go test -v -cover ./...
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
CGO_ENABLED=0 GOOS=linux   go build -trimpath -buildvcs=false -buildmode=pie -ldflags "-s -w -X main.version=2.0.0" -o ../bin/winrm-cli ./cmd/winrm-cli
CGO_ENABLED=0 GOOS=windows go build -trimpath -buildvcs=false -buildmode=pie -ldflags "-s -w -X main.version=2.0.0" -o ../bin/winrm-cli.exe ./cmd/winrm-cli
```

## Subcommands

```text
winrm-cli exec     [flags] [--] <command> [args...]
winrm-cli check    [flags]
winrm-cli script   [flags] <file>
winrm-cli upload   [flags] <local> <remote>
winrm-cli download [flags] <remote> <local>
winrm-cli gencert  [flags]
winrm-cli completion <bash|zsh|fish>
winrm-cli version
winrm-cli --version
```

## Authentication & Encryption Modes (`--auth`)

| Mode | Notes |
| :--- | :--- |
| `basic` | Default; pair with `--https` (never send Basic credentials over plain HTTP). |
| `ntlm` | Supports `--encrypt` (SOAP message encryption, MS-NLMP) and `--ntlm-min-key-bits 128`. |
| `kerberos` | Supports `--ccache` (or `KRB5CCNAME` with `FILE:` stripped), `--realm`, `--krb-conf`, `--spn`, and `--encrypt` (eliminates `AllowUnencrypted=true` over HTTP). |
| `credssp` | Always encrypts via its TLS tunnel. Defaults to `--credssp-min-version 5` to block CVE-2018-0886 downgrade. Non-interactive (stdin is always disabled). |
| `cert` | Mutual TLS via client X.509 certificate (`--client-cert`, `--client-key`). Requires `--https`. |

## Examples

### Diagnostic Probe (`check`)

Read-only 4-stage probe (DNS, TCP, TLS cert/cipher/SNI/expiry, Kerberos/CredSSP checks, and WinRM shell open+close — zero payload execution):

```sh
winrm-cli check --host win01.example.com --https --auth kerberos --encrypt
winrm-cli check --host win01.example.com --https --auth credssp --json
```

### Command & PowerShell Execution (`exec`)

```sh
# Trailing arguments are preserved via WinRS <Arguments>
winrm-cli exec --host win01.example.com --https --auth ntlm --username admin --password-env WINRM_PASS -- dir 'C:\Windows' /b

# PowerShell one-liner (UTF-16LE -EncodedCommand)
winrm-cli exec --host win01.example.com --https --auth kerberos --powershell 'Get-Service WinRM'

# Sanitized local PowerShell script file (confined via os.Root)
winrm-cli exec --host win01.example.com --https --auth kerberos --ps-file deploy.ps1 --script-root ./scripts --script-sha256 <hex>
```

### Batch Script Execution (`script`)

Runs commands sequentially over a single WinRM shell, stopping on the first non-zero exit code.

```sh
winrm-cli script --script-root ./scripts --dry-run --json maintenance.txt
winrm-cli script --host win01.example.com --https --auth kerberos --script-root ./scripts maintenance.txt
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
winrm-cli download --host win01.example.com --https --auth kerberos --local-root ./out 'C:\Logs\app.log' app.log
```

Default size limit is `10 MiB` (`--max-transfer-mb`, max `100 MiB`). Overwrites are refused unless `--force` is passed. Downloaded files are written with owner-only permissions (`0600` on Unix; protected owner-only NTFS DACL on Windows).

### Client Certificate Generation (`gencert`)

Defaults to ECDSA P-256 (RSA supports `2048`/`4096` only; weak `512`/`1024`-bit keys are disallowed). Writes private keys atomically inside `os.Root` with mode `0600` and refuses to overwrite existing files or symlinks unless `--force` is set.

```sh
winrm-cli gencert --key-type ecdsa --curve p256 --cn admin@example.com --out-cert client.cer --out-key client.key
```

> **Windows note:** Windows `WSMan:\localhost\ClientCertificate` requires `--cn` in UPN format containing `@` (e.g. `winrmtest@WINHOST`).

### Exit Codes

Pre-execution and transport failures use granular codes (`3–9`) and emit matching `"error_code"` strings in `--json` output. Completed remote commands on `exec` and `script` preserve the exact remote exit code.

| Code | `error_code` | Meaning |
| :---: | :--- | :--- |
| `0` | `ok` | Success |
| `1` | `runtime` | Generic / unclassified runtime error |
| `2` | `usage` | CLI usage, flag/config validation, or script policy rejection |
| `3` | `network` | DNS, TCP unreachable, proxy/SOCKS5 dial error |
| `4` | `tls` | TLS handshake, untrusted CA, SAN mismatch, expired/not-yet-valid cert |
| `5` | `auth` | HTTP 401/403, bad credentials, Kerberos/CredSSP/cert auth failure |
| `6` | `timeout` | `--cmd-timeout` deadline exceeded or `SIGINT`/`SIGTERM` cancellation |
| `7` | `integrity` | SHA-256 mismatch (transfer or `--script-sha256` pin) |
| `8` | `local_io` | Local file I/O, permission, symlink/TOCTOU, overwrite guard |
| `9` | `wsman_fault` | Structured `*winrm.ExecuteCommandError` SOAP fault |
| *N* | `remote_exit` | Exact non-zero remote exit code (`exec`, `script`) |

### End-to-End Testing

See [docs/E2E_HOWTO.md](docs/E2E_HOWTO.md) for the scripted Windows + Linux end-to-end test workflow (`scripts/winrm_env_setup.ps1` and `scripts/e2e_winrm.sh`).

### HTTPS Enforcement

Pass `--require-https` (or `WINRM_REQUIRE_HTTPS=1` / `"require_https": true` in JSON config) to hard-fail any non-HTTPS WinRM invocation in CI or production pipelines.

### Config File & Environment Precedence

Precedence: **CLI flags > `WINRM_*` environment variables > `--config` JSON file > defaults**.

Conflicting password sources (e.g., `WINRM_PASSWORD` combined with `--password`, `--password-env`, `--ask-pass`, or `--ccache`) fail validation instead of silently overriding each other.

Config files (or `WINRM_CONFIG`) must be regular non-symlink files with mode `0600` (`mode & 0o077 == 0`). Plaintext `"password"` keys are rejected in JSON config files; use `WINRM_PASSWORD`, `--password-env`, or `--ask-pass`.

### Proxy / SOCKS5 Limits

Due to upstream `masterzen/winrm` transport constructors:
- `--socks5` is supported for `basic`, unencrypted `ntlm`, `credssp`, and `cert`.
- `--proxy` is supported for `basic`, unencrypted `ntlm`, and `credssp`.

### Shell Completions

```sh
winrm-cli completion bash > /usr/share/bash-completion/completions/winrm-cli
winrm-cli completion zsh  > /usr/share/zsh/site-functions/_winrm-cli
winrm-cli completion fish > /usr/share/fish/vendor_completions.d/winrm-cli.fish
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
