# End-to-End WinRM Testing Guide (Scripted)

Repeatable, fully scripted setup to verify `winrm-cli` against a disposable Windows lab VM (`20 passed, 0 failed, 1 skipped` on workgroup hosts with default `BENCH_MB=16`; `21/21` with an AD domain-joined Kerberos host). Works on Linux/WSL and natively on Windows Git Bash / Cygwin via `make e2e`.

> **Lab hosts only.** Do **not** run `winrm_env_setup.ps1` on production servers: it enables Basic/CredSSP auth, sets `LocalAccountTokenFilterPolicy = 1` on workgroup hosts, and trusts a self-signed client cert in `LocalMachine\Root`.

---

## Prerequisites

- **Runner host (Linux/WSL or Windows Git Bash/Cygwin):** Go 1.27+, `jq` (required for JSON config/assertions), `openssl`, `bash`, `cmp`, and SSH/SCP access (or VM file copy) to the Windows host.
- **Windows lab VM:** Windows Server 2022/2025 or Windows 10/11 Pro/Enterprise reachable on TCP `5985` and `5986`.
- **Use Windows PowerShell 5.1 (`powershell.exe`)**, **not** PowerShell 7 (`pwsh.exe`), to avoid `.NET 10` / `CimCmdlets` failures.
- **Synchronized clocks** (`< 5 min` skew between Linux and Windows — required for client certificate validity and Kerberos).

Set your variables once on Linux:

```bash
cd /usr/src/packages/BUILD/winrm-cli
WIN_HOST=CS-MAIN-VM208       # Windows hostname or FQDN
WIN_IP=192.168.200.43        # Windows IPv4 address
WIN_ADMIN=root               # Existing Windows admin for scp
LINUX_IP=192.168.200.70      # This Linux box's IP (firewall allowlist)
WINRM_USER=winrmtest         # Lab WinRM account to create/use
```

---

## Step 1 — Linux: Build Binary & Generate Client Certificate

```bash
make build
mkdir -p test
../../../bin/winrm-cli gencert \
  --cn "${WINRM_USER}@${WIN_HOST}" \
  --out-cert test/client.cer \
  --out-key  test/client.pem \
  --force
```

> **Important:** `--cn` **must** be a UPN containing `@` (e.g. `winrmtest@CS-MAIN-VM208`). Windows rejects bare usernames in `WSMan:\localhost\ClientCertificate`.  
> `test/` is listed in `.gitignore` so lab certs and keys are never committed.

---

## Step 2 — Copy Setup Script & Client Cert to Windows

```bash
ssh "${WIN_ADMIN}@${WIN_IP}" 'powershell.exe -NoProfile -Command "New-Item -ItemType Directory -Path C:\Temp -Force | Out-Null"'
scp scripts/winrm_env_setup.ps1 test/client.cer "${WIN_ADMIN}@${WIN_IP}:C:/Temp/"
```

*(Alternatively, copy the two files via your hypervisor console.)*

---

## Step 3 — Windows: Run `winrm_env_setup.ps1` (Elevated Windows PowerShell 5.1)

Run the single setup script:

```powershell
# Run end-to-end WinRM setup using Windows PowerShell 5.1 (NOT pwsh.exe)
# Replace values below if you customized LINUX_IP / WIN_HOST / WINRM_USER.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Temp\winrm_env_setup.ps1 `
    -RemoteAddress 192.168.200.70 `
    -HostName CS-MAIN-VM208 `
    -TestUser winrmtest `
    -ClientCertPath C:\Temp\client.cer
```

*(Add `-AllowUnencrypted` only if testing plain unencrypted HTTP without `--encrypt`; `e2e_winrm.sh` uses NTLM `--encrypt 128` on port `5985`, which works with `AllowUnencrypted=false`. Drop `-ClientCertPath` if skipping `--auth cert`; add `-SkipUser` when re-running against an existing account.)*

### What `winrm_env_setup.ps1` automates
0. Starts `W32Time` (best-effort), runs `w32tm /resync /force`, and prints the host UTC time.
1. Creates the local admin account (with password confirmation) or unlocks an existing account (`Unlock-LocalUser`), adds it to `Administrators` by SID (`S-1-5-32-544`).
2. Sets `LocalAccountTokenFilterPolicy = 1` on workgroup hosts so UAC does not strip admin tokens over WinRM.
3. Enables PSRemoting, Basic, Negotiate (NTLM/Kerberos), Certificate, and CredSSP (server role).
4. Generates a SHA-256 self-signed TLS server cert with DNS + IPv4 SANs and Server Auth EKU (`1.3.6.1.5.5.7.3.1`), binds TCP `5986` (with rollback on error), and removes stale certs it previously created.
5. Enables `clientcertnegotiation=enable` on `0.0.0.0:5986` via `netsh http update sslcert` (required for `--auth cert`).
6. Exports the server cert (DER) to `C:\Temp\winrm-ca.cer`.
7. Disables overly broad built-in `WINRM-HTTP-In-TCP*` rules and creates scoped allow rules for TCP `5985` and `5986` restricted to `-RemoteAddress`.
8. Validates `client.cer` has a UPN (`@`) and is within host UTC validity, imports it into `Root` and `TrustedPeople`, and creates the `WSMan:\localhost\ClientCertificate` mapping.
9. Prints active listeners, active WinRM firewall rules, and confirms TCP `5986` is listening.

---

## Step 4 — Linux: Fetch Server Cert & Convert DER → PEM

```bash
scp "${WIN_ADMIN}@${WIN_IP}:C:/Temp/winrm-ca.cer" test/winrm-ca.cer
openssl x509 -inform DER -in test/winrm-ca.cer -out test/winrm-ca.crt
rm -f test/winrm-ca.cer

# Confirm SANs and validity match your Windows host and UTC clock
openssl x509 -in test/winrm-ca.crt -noout -subject -dates -ext subjectAltName -fingerprint -sha1
date -u
```

*(Re-run Step 4 whenever `winrm_env_setup.ps1` regenerates the server certificate.)*

---

## Step 5 — Linux: Run the E2E Smoke Test Suite

```bash
HOST="$WIN_IP" \
TLS_NAME="$WIN_HOST" \
WINRM_USER="$WINRM_USER" \
CREDSSP_INSECURE=1 \
make e2e
```

`make e2e` invokes `scripts/e2e_winrm.sh`, auto-builds a temporary `winrm-cli` (or `winrm-cli.exe` on Windows) when `BIN` is unset, prompts once for the `winrmtest` password (passed via `--password-env WINRM_PASSWORD`, never on argv), fails fast if test #1 returns exit `5` (`auth`) to avoid locking out the account, auto-detects `test/client.{cer,pem}`, cleans up remote/local temp files (plus the temp binary), and exits `0` only if every enabled test passes.

### Expected result (workgroup VM, default `BENCH_MB=16`)
```text
E2E Summary: 20 passed, 0 failed, 1 skipped
```

| # | Test | Covers |
| :---: | :--- | :--- |
| 1 | `check HTTPS/NTLM (text)` | DNS, TCP, TLS 1.3 cert/SAN/SNI, NTLM shell open/close |
| 2 | `check HTTPS/Basic (json)` | JSON probe output, `ok: true` |
| 3 | `exec HTTPS/Basic trailing args (json)` | `cmd /c echo ...` trailing args + JSON `exit_code: 0` |
| 4 | `exec HTTP/NTLM --encrypt 128` | SOAP message encryption on port `5985`, 128-bit min key |
| 5 | `exec HTTPS/CredSSP (v5)` | Non-interactive CredSSP v5 (`CREDSSP_INSECURE=1` for lab SSP cert) |
| 6 | `exec --powershell` | Inline PowerShell (`-EncodedCommand`) |
| 7 | `exec --ps-file (valid --script-sha256 pin)` | `os.Root` confinement, CRLF/UTF-8 sanitization, SHA-256 pin match |
| 8 | `upload + exec large .ps1 (>16 KiB via -File)` | Bypasses `cmd.exe` 8191-char limit via upload + `-File` |
| 9 | `script --dry-run` | Batch parsing & SHA-256 preview without connecting |
| 10 | `script (single shell)` | Multi-command batch over one reused WinRM shell |
| 11 | `upload/download round-trip (JSON, SHA-256, overwrite guard)` | Streaming transfer, JSON `verified: true`, refuse overwrite without `--force` |
| 12 | `upload/download 0 B and 2 MiB parallel (4 shells)` | Edge-case empty file + parallel byte-range download path |
| 13 | `script --json, traversal guard, and bad SHA-256 pin (exit 2/7)` | JSON schema, `../` rejection (`exit 2`), bad pin (`exit 7`) |
| 14 | `remote exit 42 and granular exit codes (2/3/4)` | Remote exit propagation (`remote_exit`), `--require-https`/`network`/`tls` codes |
| 15 | `strict --config JSON (0600 ok, 0644 rejected)` | Strict JSON config loading and permission enforcement |
| 16 | `exec --cmd-timeout 3s cancels long command` | `ApplyCmdTimeout` + remote `Signal/Terminate` (`~3s`, exit `91`) |
| 17 | `check HTTPS/cert` | Mutual TLS 1.3 diagnostic probe (ECDSA P-256) |
| 18 | `exec HTTPS/cert` | Mutual TLS command execution (`whoami`) |
| 19 | `exec HTTP/Kerberos --encrypt` | Optional — AD domain-joined host only |
| 19b | `secretprotector encrypted_password, AAD & negative exit codes (5/7/8)` | Encrypts password/proxy via `encrypt-secret`, verifies `check`/`exec`, tampering/wrong key/AAD mismatch (`7`), open key (`8`), missing key (`5`), optional `secretprotector -aad` interop |
| 20 | `transfer benchmark (16 MiB round-trip)` | Configurable `BENCH_MB=1..100` round-trip, `cmp -s`, throughput (`KiB/s`) |

### Environment variable overrides (`./scripts/e2e_winrm.sh --help`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `BIN` | *(auto-built temp binary)* | Optional path to `winrm-cli` binary (auto-built and deleted on exit when unset) |
| `HOST` | `192.168.200.43` | Target IP or hostname |
| `TLS_NAME` | `CS-MAIN-VM208` *(when `HOST` is default)* | `--tls-server-name` override |
| `CA` | `test/winrm-ca.crt` | PEM CA/server certificate |
| `WINRM_USER` | `winrmtest` | Windows account username (avoids shadowing `$USER`) |
| `WINRM_PASSWORD` | *(prompted securely)* | Password (never passed on argv) |
| `TIMEOUT` | `15s` | HTTP response timeout |
| `REMOTE_TMP` | `C:\Temp` | Remote scratch directory for transfer test |
| `CREDSSP_INSECURE` | `0` | Set `1` to pass `--insecure` for workgroup CredSSP SSP cert |
| `SKIP_CREDSSP` | `0` | Set `1` to skip CredSSP test |
| `SKIP_HTTP_ENC` | `0` | Set `1` to skip port `5985` NTLM `--encrypt` test |
| `SKIP_TIMEOUT` | `0` | Set `1` to skip `--cmd-timeout 3s` test |
| `BENCH_MB` | `16` | MiB size for transfer benchmark (`0` to skip, integer `1–100`) |
| `BENCH_ENVELOPE` | *(CLI default `153600`)* | Optional `--envelope-size` for benchmark (e.g. `16384`, `512000`) |
| `BENCH_CONCURRENCY` | `4` | Optional `--download-concurrency` for benchmark (`1–16`) |
| `CLIENT_CERT` / `CLIENT_KEY` | `test/client.{cer,pem}` *(auto-detected)* | Client cert/key pair for `--auth cert` |
| `KRB_HOST` / `KRB_CCACHE` / `KRB_REALM` | *(unset)* | Enables Kerberos test against AD domain-joined host |

---

## Step 6 — Optional: Kerberos Test (AD Domain-Joined Host Only)

Kerberos cannot be tested on a workgroup VM. On an AD domain-joined target with matching DNS and `< 5 min` clock skew:

```bash
# With an existing TGT ccache:
kinit user@EXAMPLE.COM
KRB_HOST=winhost.example.com KRB_CCACHE=/tmp/krb5cc_$(id -u) ./scripts/e2e_winrm.sh

# Or with password + realm:
KRB_HOST=winhost.example.com KRB_REALM=EXAMPLE.COM ./scripts/e2e_winrm.sh
```

---

## Stress Testing Scenarios

For loops and parallel invocations below, prompt for the password **once** in your current shell (never pass it on argv) and clear it when finished:

```bash
read -r -s -p "Password for ${WINRM_USER}@${WIN_IP}: " WINRM_PASSWORD; echo
export WINRM_PASSWORD
# ... run any scenario below ...
# When done: unset WINRM_PASSWORD
```

> **Note on parallel safety:** Every remote scratch filename created by `e2e_winrm.sh` includes `$$` (PID), and every local file lives in its own `mktemp -d` directory, so concurrent invocations do not collide.

### 1. Fast regression pass (skip large benchmark)

Useful while iterating on auth, CLI flags, or error handling:

```bash
HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
CREDSSP_INSECURE=1 BENCH_MB=0 \
./scripts/e2e_winrm.sh
```

Skip slow/optional probes too (`HTTP/5985`, CredSSP, and `3s` timeout cancellation):

```bash
HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
SKIP_HTTP_ENC=1 SKIP_CREDSSP=1 SKIP_TIMEOUT=1 BENCH_MB=0 \
./scripts/e2e_winrm.sh
```

### 2. Full-suite + max-size transfer stress (`100 MiB` round-trip)

`BENCH_MB` accepts integers `1–100` (enforces `--retries 2`, `--cmd-timeout $((BENCH_MB * 60))s` with a `120s` floor, SHA-256 verification, and full `cmp -s` byte comparison):

```bash
HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
CREDSSP_INSECURE=1 BENCH_MB=100 \
./scripts/e2e_winrm.sh
```

### 3. Download concurrency sweep (`1` → `16` parallel shells)

Measures how Windows `winrshost.exe` scales with `--download-concurrency` (single-shell `ReceiveResponse` caps at ~`96 KiB` / ~`50 ms`):

```bash
for workers in 1 4 6 8 16; do
    printf '\n=== BENCH_CONCURRENCY=%s ===\n' "$workers"
    HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
    CREDSSP_INSECURE=1 BENCH_MB=100 BENCH_CONCURRENCY="$workers" \
    ./scripts/e2e_winrm.sh 2>&1 | grep -E 'bench |E2E Summary:|\[FAIL\]'
done
```

Reference lab measurements (`CS-MAIN-VM208`, 1 Gbps LAN, HTTPS/NTLM TLS 1.3, `100 MiB`):

| `BENCH_CONCURRENCY` | Upload | Download |
| :---: | :--- | :--- |
| `1` | ~`6.5–7.1s` (~`14–15 MiB/s`) | `54.0s` (`1.85 MiB/s`) |
| `4` *(default)* | ~`7.1s` | `15.5s` (`6.44 MiB/s`) |
| `6` | ~`6.9–7.1s` | `11.8s` (`8.4–8.5 MiB/s`) |
| `8` *(peak)* | ~`6.9–7.0s` | `10.3–10.4s` (`9.67 MiB/s`) |
| `16` | ~`6.8s` | `11.3s` (`8.82 MiB/s`) |

### 4. Envelope-size sweep (`16 KiB` floor vs default vs `512 KiB`)

Exercises `config.MinEnvelopeSize` (`16384`), the default (`153600`), and enlarged envelopes (`512000`):

```bash
for env_sz in 16384 153600 512000; do
    printf '\n=== BENCH_ENVELOPE=%s ===\n' "$env_sz"
    HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
    CREDSSP_INSECURE=1 BENCH_MB=16 BENCH_ENVELOPE="$env_sz" \
    ./scripts/e2e_winrm.sh 2>&1 | grep -E 'bench |E2E Summary:|\[FAIL\]'
done
```

### 5. Soak test (repeated consecutive runs for flakes / shell leaks)

Runs the full suite `N` times, saves per-run logs, and stops only after recording every failure:

```bash
RUNS=10
LOG_DIR="$(mktemp -d /tmp/winrm-soak.XXXXXX)"
FAILED=0

for i in $(seq 1 "$RUNS"); do
    log="${LOG_DIR}/run-$(printf '%02d' "$i").log"
    printf '=== Soak run %d/%d -> %s ===\n' "$i" "$RUNS" "$log"
    if HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
       CREDSSP_INSECURE=1 BENCH_MB=16 \
       ./scripts/e2e_winrm.sh >"$log" 2>&1; then
        grep 'E2E Summary:' "$log"
    else
        echo "  FAILED (inspect $log)"
        grep -E '\[FAIL\]|E2E Summary:' "$log" || true
        FAILED=$((FAILED + 1))
    fi
done

printf '\nSoak result: %d/%d failed (logs: %s)\n' "$FAILED" "$RUNS" "$LOG_DIR"
```

### 6. Concurrent multi-client stress (`4` simultaneous suites)

Stresses Windows WinRM listener concurrency, TLS handshake throughput, NTLM/cert auth, and shell limits (`MaxShellsPerUser`):

```bash
CLIENTS=4
LOG_DIR="$(mktemp -d /tmp/winrm-parallel.XXXXXX)"
PIDS=()

for c in $(seq 1 "$CLIENTS"); do
    HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
    CREDSSP_INSECURE=1 BENCH_MB=16 BENCH_CONCURRENCY=4 \
    ./scripts/e2e_winrm.sh >"${LOG_DIR}/client-${c}.log" 2>&1 &
    PIDS+=("$!")
done

FAILED=0
for i in "${!PIDS[@]}"; do
    c=$((i + 1))
    if wait "${PIDS[$i]}"; then
        printf 'client-%d: OK (%s)\n' "$c" "$(grep 'E2E Summary:' "${LOG_DIR}/client-${c}.log")"
    else
        printf 'client-%d: FAILED (exit %d, see %s/client-%d.log)\n' "$c" "$?" "$LOG_DIR" "$c"
        FAILED=$((FAILED + 1))
    fi
done

printf '\nParallel result: %d/%d clients failed (logs: %s)\n' "$FAILED" "$CLIENTS" "$LOG_DIR"
```

> **Shell-limit note:** Each client with `BENCH_CONCURRENCY=4` opens up to 4 concurrent WinRM shells during the benchmark (plus 1–2 for other tests). With `CLIENTS=4`, peak shell count approaches ~`16–20` shells for the same user — reduce `BENCH_CONCURRENCY` or `CLIENTS` if Windows rejects shells due to `MaxShellsPerUser` (check `winrm get winrm/config/winrs`).

### 7. Strict HTTPS-only mode (no port `5985`, no `--insecure`)

Simulates corporate HTTPS-only targets using verified TLS 1.3 (`5986`):

```bash
HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
SKIP_HTTP_ENC=1 SKIP_CREDSSP=1 BENCH_MB=16 \
./scripts/e2e_winrm.sh
```

### 8. Tight HTTP timeout & custom `REMOTE_TMP`

Verifies responsiveness under a tight per-request timeout and exercises a non-default remote scratch folder (must already exist on Windows):

```bash
HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
CREDSSP_INSECURE=1 TIMEOUT=5s REMOTE_TMP='C:\Temp\winrm-stress' BENCH_MB=16 \
./scripts/e2e_winrm.sh
```

### 9. Run combined CI gate + live E2E via `scripts/runtests.sh`

`scripts/runtests.sh` runs `go vet` (Linux & Windows), `-race` unit tests with `>=80%` coverage enforcement, all linters, and (when `RUN_E2E=1`) invokes `e2e_winrm.sh` with `CREDSSP_INSECURE=1` defaulted:

```bash
RUN_E2E=1 HOST="$WIN_IP" TLS_NAME="$WIN_HOST" WINRM_USER="$WINRM_USER" \
BENCH_MB=100 BENCH_CONCURRENCY=8 \
bash scripts/runtests.sh
```

### 10. Verify host cleanliness after stress runs

Clear the password from your Linux shell and confirm no leftover scratch files or error storms remain on Windows:

```bash
unset WINRM_PASSWORD
rm -rf /tmp/winrm-soak.* /tmp/winrm-parallel.*
```

```powershell
# Confirm no orphaned e2e scratch files remain
Get-ChildItem -Path C:\Temp -Filter 'winrm-e2e-*' -ErrorAction SilentlyContinue

# Check WinRM shell limits and recent errors
winrm get winrm/config/winrs | Select-String 'MaxShellsPerUser|MaxConcurrentUsers'
Get-WinEvent -LogName 'Microsoft-Windows-WinRM/Operational' -MaxEvents 20 |
    Where-Object { $_.LevelDisplayName -in 'Error','Warning' } |
    Format-Table TimeCreated, Id, Message -Wrap
```

---

## Troubleshooting

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| `Could not load file or assembly 'System.Runtime, Version=10.0.0.0'` | Ran `winrm_env_setup.ps1` in `pwsh.exe` 7+ | Run in built-in `powershell.exe` 5.1 (`#Requires -PSEdition Desktop` enforces this) |
| `HTTP 401` on both Basic and NTLM (or CredSSP `0xC0000234`) | Wrong password (`0xC000006A`), locked-out account (`0xC0000234` / Event `4740`), disabled/expired account, or missing `LocalAccountTokenFilterPolicy` | Check `net user winrmtest` / `Unlock-LocalUser winrmtest`, verify password, ensure `LocalAccountTokenFilterPolicy = 1` on workgroup hosts |
| `certificate signed by unknown authority` | `test/winrm-ca.crt` is stale after re-running `winrm_env_setup.ps1` | Re-run Step 4 to refresh `test/winrm-ca.crt` |
| `credssp tls handshake failed: certificate is not valid for any names` | Workgroup Windows CredSSP SSP uses a separate self-signed cert with no SANs | Pass `CREDSSP_INSECURE=1` (lab only) or `SKIP_CREDSSP=1` |
| `The certificate structure was incomplete` | Client cert subject missing `@`, or **clock skew** (`CERT_TRUST_IS_NOT_TIME_VALID`) | Use `--cn winrmtest@<HOST>` and sync clocks (`w32tm /resync /force`) |
| `--auth cert` returns `503 - invalid content type` | `Negotiate Client Certificate : Disabled` on port `5986` | Re-run `winrm_env_setup.ps1` (enables `clientcertnegotiation=enable`) |

---

## Lab Cleanup

- **Linux:** `rm -rf test/`
- **Windows:**
  ```powershell
  Remove-LocalUser -Name winrmtest -ErrorAction SilentlyContinue
  Get-NetFirewallRule -DisplayName 'WinRM * Test' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Get-ChildItem -Path WSMan:\localhost\ClientCertificate -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
  Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'winrm-cli-test-server' } | Remove-Item -Force
  Remove-Item -Path C:\Temp\winrm_env_setup.ps1, C:\Temp\client.cer, C:\Temp\winrm-ca.cer -Force -ErrorAction SilentlyContinue
  ```
  Also remove the self-signed `client.cer` thumbprint from `Cert:\LocalMachine\Root` and `Cert:\LocalMachine\TrustedPeople` if keeping the VM, or simply revert/delete the lab VM snapshot.
