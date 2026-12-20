#!/usr/bin/env bash
# End-to-end WinRM smoke test suite for winrm-cli against a live Windows lab host.
# Defaults target the lab VM cert in test/winrm-ca.crt; override via env vars.
#
# Usage:
#   ./scripts/e2e_winrm.sh
#   HOST=192.168.200.43 WINRM_USER=winrmtest CA=test/winrm-ca.crt ./scripts/e2e_winrm.sh
#
# Optional env vars:
#   BIN             Path to winrm-cli binary         (optional; built to temp if unset)
#   HOST            Target hostname or IP            (default: 192.168.200.43)
#   TLS_NAME        TLS SNI / server name override   (default: CS-MAIN-VM208 when HOST is default)
#   CA              PEM CA/server cert path          (default: test/winrm-ca.crt)
#   WINRM_USER      Windows account username         (default: winrmtest)
#   WINRM_PASSWORD  Password (prompted securely if unset)
#   TIMEOUT         HTTP response timeout            (default: 15s)
#   REMOTE_TMP      Remote scratch directory         (default: C:\Temp)
#   CLIENT_CERT     Client cert PEM for --auth cert  (optional; requires CLIENT_KEY)
#   CLIENT_KEY      Client key PEM for --auth cert   (optional; requires CLIENT_CERT)
#   KRB_HOST        Kerberos target hostname         (default: TLS_NAME or HOST)
#   KRB_REALM       Kerberos realm                   (optional; enables Kerberos test)
#   KRB_CCACHE      Kerberos ccache path             (optional; enables Kerberos test)
#   SKIP_HTTP_ENC    Set to 1 to skip port 5985 NTLM --encrypt test
#   SKIP_CREDSSP     Set to 1 to skip CredSSP test
#   CREDSSP_INSECURE Set to 1 to pass --insecure for CredSSP (workgroup lab SSP cert)
#   SKIP_TIMEOUT     Set to 1 to skip --cmd-timeout cancellation test
#   BENCH_MB         MiB size for transfer benchmark (default: 16; set 0 to skip)
#   BENCH_ENVELOPE   Optional --envelope-size for benchmark (default: 153600; try 512000)
#   BENCH_CONCURRENCY Optional --download-concurrency for benchmark (default: 4; try 1, 4, 8)

set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
fi

CALLER_PWD="$PWD"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

IS_WINDOWS=0
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) IS_WINDOWS=1 ;;
esac

win_path() {
  local p="$1"
  if [[ "$IS_WINDOWS" -eq 1 ]] && command -v cygpath > /dev/null 2>&1; then
    cygpath -m "$p"
  else
    printf '%s' "$p"
  fi
}

win_bs_path() {
  local p="$1"
  if [[ "$IS_WINDOWS" -eq 1 ]] && command -v cygpath > /dev/null 2>&1; then
    cygpath -w "$p"
  else
    printf '%s' "$p"
  fi
}

if ! command -v jq > /dev/null 2>&1; then
  echo "error: jq is required to run scripts/e2e_winrm.sh" >&2
  exit 1
fi

restrict_private_dir() {
  local d="$1"
  if [[ "$IS_WINDOWS" -eq 1 ]]; then
    MSYS_NO_PATHCONV=1 icacls "$(win_bs_path "$d")" /inheritance:r /grant:r "${USERNAME}:(OI)(CI)F" > /dev/null
  else
    chmod 0700 "$d"
  fi
}

restrict_private_file() {
  local f="$1" mode="${2:-0600}"
  if [[ "$IS_WINDOWS" -eq 1 ]]; then
    local perm="F"
    if [[ "$mode" == "0400" ]]; then
      perm="R"
    fi
    MSYS_NO_PATHCONV=1 icacls "$(win_bs_path "$f")" /inheritance:r /grant:r "${USERNAME}:${perm}" > /dev/null
  else
    chmod "$mode" "$f"
  fi
}

broaden_file_acl() {
  local f="$1"
  if [[ "$IS_WINDOWS" -eq 1 ]]; then
    # *S-1-5-32-545 = BUILTIN\Users (locale-independent well-known SID)
    MSYS_NO_PATHCONV=1 icacls "$(win_bs_path "$f")" /inheritance:r /grant:r "${USERNAME}:F" /grant:r "*S-1-5-32-545:(R)" > /dev/null
  else
    chmod 0644 "$f"
  fi
}

resolve_caller_path() {
  local p="$1"
  if [[ -z "$p" || "$p" = /* ]]; then
    printf '%s' "$p"
  else
    printf '%s/%s' "$CALLER_PWD" "$p"
  fi
}

# Resolve caller-supplied paths before changing into $REPO_ROOT.
BIN_AUTO_BUILT=""
if [[ -n "${BIN:-}" ]]; then
  BIN="$(resolve_caller_path "$BIN")"
fi
if [[ -n "${CA:-}" ]]; then
  CA="$(resolve_caller_path "$CA")"
else
  CA="$REPO_ROOT/test/winrm-ca.crt"
fi
if [[ -n "${CLIENT_CERT:-}" ]]; then
  CLIENT_CERT="$(resolve_caller_path "$CLIENT_CERT")"
elif [[ -z "${CLIENT_KEY:-}" && -f "$REPO_ROOT/test/client.cer" && -f "$REPO_ROOT/test/client.pem" ]]; then
  CLIENT_CERT="$REPO_ROOT/test/client.cer"
  CLIENT_KEY="$REPO_ROOT/test/client.pem"
fi
if [[ -n "${CLIENT_KEY:-}" && "$CLIENT_KEY" != "$REPO_ROOT/test/client.pem" ]]; then
  CLIENT_KEY="$(resolve_caller_path "$CLIENT_KEY")"
fi
if [[ -n "${KRB_CCACHE:-}" ]]; then
  KRB_CCACHE="$(resolve_caller_path "$KRB_CCACHE")"
fi

CA="$(win_path "$CA")"
if [[ -n "${CLIENT_CERT:-}" ]]; then
  CLIENT_CERT="$(win_path "$CLIENT_CERT")"
fi
if [[ -n "${CLIENT_KEY:-}" ]]; then
  CLIENT_KEY="$(win_path "$CLIENT_KEY")"
fi
if [[ -n "${KRB_CCACHE:-}" ]]; then
  KRB_CCACHE="$(win_path "$KRB_CCACHE")"
fi

HOST_SET="${HOST+x}"
HOST="${HOST:-192.168.200.43}"
if [[ -z "${TLS_NAME+x}" ]]; then
  if [[ -z "$HOST_SET" ]]; then
    TLS_NAME="CS-MAIN-VM208"
  else
    TLS_NAME=""
  fi
fi
WINRM_USER="${WINRM_USER:-winrmtest}"
TIMEOUT="${TIMEOUT:-15s}"
REMOTE_TMP="${REMOTE_TMP:-C:\\Temp}"
REMOTE_TMP="${REMOTE_TMP%\\}"
KRB_HOST="${KRB_HOST:-${TLS_NAME:-$HOST}}"
SKIP_HTTP_ENC="${SKIP_HTTP_ENC:-0}"
SKIP_CREDSSP="${SKIP_CREDSSP:-0}"
CREDSSP_INSECURE="${CREDSSP_INSECURE:-0}"
SKIP_TIMEOUT="${SKIP_TIMEOUT:-0}"
BENCH_MB="${BENCH_MB:-16}"
BENCH_ENVELOPE="${BENCH_ENVELOPE:-}"
BENCH_CONCURRENCY="${BENCH_CONCURRENCY:-}"

cd "$REPO_ROOT"

if [[ -n "${BIN:-}" && ! -x "$BIN" ]]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 1
fi
if [[ ! -f "$CA" ]]; then
  echo "error: CA certificate not found: $CA" >&2
  exit 1
fi
if [[ -n "${CLIENT_CERT:-}" && -z "${CLIENT_KEY:-}" ]] || [[ -z "${CLIENT_CERT:-}" && -n "${CLIENT_KEY:-}" ]]; then
  echo "error: CLIENT_CERT and CLIENT_KEY must both be set together" >&2
  exit 1
fi
if [[ -n "${CLIENT_CERT:-}" && ! -f "$CLIENT_CERT" ]]; then
  echo "error: CLIENT_CERT not found: $CLIENT_CERT" >&2
  exit 1
fi
if [[ -n "${CLIENT_KEY:-}" && ! -f "$CLIENT_KEY" ]]; then
  echo "error: CLIENT_KEY not found: $CLIENT_KEY" >&2
  exit 1
fi

TMPDIR_E2E="$(win_path "$(mktemp -d)")"
restrict_private_dir "$TMPDIR_E2E"
SP_DIR_CLEANUP=""
PASS=0
FAIL=0
SKIP=0

cleanup() {
  if [[ -n "$SP_DIR_CLEANUP" ]]; then
    if [[ "$IS_WINDOWS" -eq 1 && -d "$SP_DIR_CLEANUP" ]]; then
      MSYS_NO_PATHCONV=1 icacls "$(win_bs_path "$SP_DIR_CLEANUP")" /grant:r "${USERNAME}:(OI)(CI)F" /T > /dev/null 2>&1 || true
    fi
    rm -rf "$SP_DIR_CLEANUP"
  fi
  rm -rf "$TMPDIR_E2E"
  if [[ -n "$BIN_AUTO_BUILT" ]]; then
    rm -f "$BIN_AUTO_BUILT"
  fi
  unset WINRM_PASSWORD || true
}
trap cleanup EXIT

if [[ -z "${BIN:-}" ]]; then
  BIN="$TMPDIR_E2E/winrm-cli"
  if [[ "$IS_WINDOWS" -eq 1 ]]; then
    BIN="$TMPDIR_E2E/winrm-cli.exe"
  fi
  BIN_AUTO_BUILT="$BIN"
  printf '==> [BUILD] %s\n' "$BIN"
  go build -buildvcs=false -trimpath -o "$(win_path "$BIN")" ./cmd/winrm-cli
fi

if [[ -z "${WINRM_PASSWORD:-}" ]]; then
  read -r -s -p "Password for ${WINRM_USER}@${HOST}: " WINRM_PASSWORD
  echo
  export WINRM_PASSWORD
fi
if [[ -z "${WINRM_PASSWORD:-}" ]]; then
  echo "error: WINRM_PASSWORD must not be empty" >&2
  exit 1
fi

run_test() {
  local name="$1"
  shift
  printf '\n==> [RUN ] %s\n' "$name"
  if "$@"; then
    printf '    [PASS] %s\n' "$name"
    PASS=$((PASS + 1))
  else
    local rc=$?
    printf '    [FAIL] %s (exit %d)\n' "$name" "$rc" >&2
    FAIL=$((FAIL + 1))
  fi
}

skip_test() {
  local name="$1"
  local reason="$2"
  printf '\n==> [SKIP] %s (%s)\n' "$name" "$reason"
  SKIP=$((SKIP + 1))
}

check_json_ok() {
  jq -e '.ok == true' "$1" > /dev/null
}

check_exec_json_ok() {
  jq -e --arg want "$2" '.exit_code == 0 and ((.stdout // "") | contains($want))' "$1" > /dev/null
}

COMMON_HTTPS=(--host "$HOST" --https --cacert "$CA" --timeout "$TIMEOUT" --username "$WINRM_USER" --password-env WINRM_PASSWORD)
if [[ -n "$TLS_NAME" ]]; then
  COMMON_HTTPS+=(--tls-server-name "$TLS_NAME")
fi

# 1. Diagnostic probe (NTLM over HTTPS implicit 5986, text output)
# Fail fast on exit 5 (auth) so a bad password does not send ~15 more attempts
# and trigger Windows account lockout (STATUS_ACCOUNT_LOCKED_OUT / 0xC0000234).
NTLM_PREFLIGHT_AUTH_FAILED=0
run_ntlm_preflight() {
  local rc=0
  "$BIN" check "${COMMON_HTTPS[@]}" --auth ntlm || rc=$?
  if [[ "$rc" -eq 5 ]]; then
    NTLM_PREFLIGHT_AUTH_FAILED=1
  fi
  return "$rc"
}
run_test "check HTTPS/NTLM (text)" run_ntlm_preflight
if [[ "$NTLM_PREFLIGHT_AUTH_FAILED" -eq 1 ]]; then
  printf '\nerror: initial password authentication failed (exit 5); aborting remaining tests to avoid locking out %s@%s\n' "$WINRM_USER" "$HOST" >&2
  printf '\n========================================\n'
  printf 'E2E Summary: %d passed, %d failed, %d skipped (aborted early)\n' "$PASS" "$FAIL" "$SKIP"
  printf '========================================\n'
  exit 1
fi

# 2. Diagnostic probe (Basic over HTTPS, JSON output)
test_check_basic_json() {
  local out="$TMPDIR_E2E/check.json"
  "$BIN" check "${COMMON_HTTPS[@]}" --auth basic --json > "$out" || return $?
  check_json_ok "$out"
}
run_test "check HTTPS/Basic (json)" test_check_basic_json

# 3. Basic over HTTPS + trailing args + JSON output
test_exec_basic_json() {
  local out="$TMPDIR_E2E/exec.json"
  MSYS_NO_PATHCONV=1 "$BIN" exec "${COMMON_HTTPS[@]}" --auth basic --json -- cmd /c echo winrm-e2e-ok > "$out" || return $?
  check_exec_json_ok "$out" "winrm-e2e-ok"
}
run_test "exec HTTPS/Basic trailing args (json)" test_exec_basic_json

# 4. NTLM + SOAP message encryption + 128-bit min key strength (HTTP 5985)
if [[ "$SKIP_HTTP_ENC" == "1" ]]; then
  skip_test "exec HTTP/NTLM --encrypt 128" "SKIP_HTTP_ENC=1"
else
  run_test "exec HTTP/NTLM --encrypt 128" \
    "$BIN" exec --host "$HOST" --timeout "$TIMEOUT" --auth ntlm --encrypt --ntlm-min-key-bits 128 \
    --username "$WINRM_USER" --password-env WINRM_PASSWORD -- whoami
fi

# 5. CredSSP (non-interactive, min version 5)
if [[ "$SKIP_CREDSSP" == "1" ]]; then
  skip_test "exec HTTPS/CredSSP (v5)" "SKIP_CREDSSP=1"
elif [[ "$CREDSSP_INSECURE" == "1" ]]; then
  run_test "exec HTTPS/CredSSP (v5, --insecure lab SSP cert)" \
    "$BIN" exec --host "$HOST" --https --insecure --timeout "$TIMEOUT" \
    --username "$WINRM_USER" --password-env WINRM_PASSWORD \
    --auth credssp --credssp-min-version 5 -- hostname
else
  run_test "exec HTTPS/CredSSP (v5)" \
    "$BIN" exec "${COMMON_HTTPS[@]}" --auth credssp --credssp-min-version 5 -- hostname
fi

# 6. PowerShell inline (--powershell)
run_test "exec --powershell" \
  "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --powershell 'Get-Date -Format o'

# 7. PowerShell from file (--ps-file with valid --script-sha256 pin)
printf "Write-Output 'ps-file-ok'\r\n" > "$TMPDIR_E2E/smoke.ps1"
restrict_private_file "$TMPDIR_E2E/smoke.ps1" 0644
test_ps_file() {
  local smoke_sha out
  if command -v sha256sum > /dev/null 2>&1; then
    smoke_sha="$(sha256sum "$TMPDIR_E2E/smoke.ps1" | awk '{print $1}')"
  else
    smoke_sha="$(shasum -a 256 "$TMPDIR_E2E/smoke.ps1" | awk '{print $1}')"
  fi
  out="$("$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --script-root "$TMPDIR_E2E" --script-sha256 "$smoke_sha" --ps-file smoke.ps1)" || return $?
  [[ "$out" == *"ps-file-ok"* ]]
}
run_test "exec --ps-file (valid --script-sha256 pin)" test_ps_file

# 7b. Large PowerShell script (>16 KiB, above cmd.exe 8191-char limit) via upload + -File
test_large_ps_file() {
  local rc=0
  local remote_ps="${REMOTE_TMP}\\winrm-e2e-large-$$.ps1"
  local esc_ps="${remote_ps//\'/\'\'}"
  local out
  {
    for _ in $(seq 1 200); do
      printf '# padding line to exceed Windows cmd.exe 8191-character command line limit cleanly\r\n'
    done
    printf "Write-Output 'large-ps-file-ok'\r\n"
  } > "$TMPDIR_E2E/large.ps1"
  restrict_private_file "$TMPDIR_E2E/large.ps1" 0644
  "$BIN" upload "${COMMON_HTTPS[@]}" --auth ntlm --local-root "$TMPDIR_E2E" --force large.ps1 "$remote_ps" > /dev/null || return $?
  if ! out="$("$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm -- powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$remote_ps")"; then
    rc=$?
  elif [[ "$out" != *"large-ps-file-ok"* ]]; then
    echo "error: unexpected output from large .ps1 execution: $out" >&2
    rc=1
  fi
  "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --powershell \
    "Remove-Item -LiteralPath '$esc_ps' -Force -ErrorAction SilentlyContinue" > /dev/null 2>&1 || true
  return "$rc"
}
run_test "upload + exec large .ps1 (>16 KiB via -File)" test_large_ps_file

# 8. Batch script (--dry-run + single-shell execution)
printf "# e2e batch\nhostname\nwhoami\n" > "$TMPDIR_E2E/batch.txt"
restrict_private_file "$TMPDIR_E2E/batch.txt" 0644
run_test "script --dry-run" \
  "$BIN" script --script-root "$TMPDIR_E2E" --dry-run batch.txt
run_test "script (single shell)" \
  "$BIN" script "${COMMON_HTTPS[@]}" --auth ntlm --script-root "$TMPDIR_E2E" batch.txt

# 9. Upload / download round-trip (34 B JSON + overwrite guard + 0 B + 2 MiB parallel path, with cleanup)
printf 'winrm-smoke-test-%s\n' "$(date -u +%Y%m%dT%H%M%SZ)" > "$TMPDIR_E2E/upload.txt"
restrict_private_file "$TMPDIR_E2E/upload.txt" 0644
REMOTE_FILE="${REMOTE_TMP}\\winrm-e2e-smoke-$$.txt"
check_transfer_json_ok() {
  jq -e '.verified == true and .error_code == "ok"' "$1" > /dev/null
}
test_transfer() {
  local rc=0
  local escaped_remote="${REMOTE_FILE//\'/\'\'}"
  "$BIN" upload "${COMMON_HTTPS[@]}" --auth ntlm --local-root "$TMPDIR_E2E" --force --json upload.txt "$REMOTE_FILE" > "$TMPDIR_E2E/up.json" || return $?
  check_transfer_json_ok "$TMPDIR_E2E/up.json" || return $?
  if ! "$BIN" download "${COMMON_HTTPS[@]}" --auth ntlm --local-root "$TMPDIR_E2E" --force --json "$REMOTE_FILE" downloaded.txt > "$TMPDIR_E2E/dl.json"; then
    rc=$?
  elif ! check_transfer_json_ok "$TMPDIR_E2E/dl.json"; then
    rc=1
  elif ! cmp -s "$TMPDIR_E2E/upload.txt" "$TMPDIR_E2E/downloaded.txt"; then
    echo "error: downloaded file differs from uploaded file" >&2
    rc=1
  elif "$BIN" download "${COMMON_HTTPS[@]}" --auth ntlm --local-root "$TMPDIR_E2E" "$REMOTE_FILE" downloaded.txt > /dev/null 2>&1; then
    echo "error: expected download without --force to refuse overwrite" >&2
    rc=1
  fi
  "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --powershell \
    "Remove-Item -LiteralPath '$escaped_remote' -Force -ErrorAction SilentlyContinue" > /dev/null 2>&1 || true
  return "$rc"
}
run_test "upload/download round-trip (JSON, SHA-256, overwrite guard)" test_transfer

test_transfer_empty_and_parallel() {
  local rc=0
  local empty_remote="${REMOTE_TMP}\\winrm-e2e-empty-$$.bin"
  local par_remote="${REMOTE_TMP}\\winrm-e2e-par-$$.bin"
  local esc_empty="${empty_remote//\'/\'\'}"
  local esc_par="${par_remote//\'/\'\'}"
  : > "$TMPDIR_E2E/empty.bin"
  head -c $((2 * 1024 * 1024)) /dev/urandom > "$TMPDIR_E2E/par2m.bin" || return $?
  restrict_private_file "$TMPDIR_E2E/empty.bin" 0644
  restrict_private_file "$TMPDIR_E2E/par2m.bin" 0644

  if ! "$BIN" upload "${COMMON_HTTPS[@]}" --auth ntlm --local-root "$TMPDIR_E2E" --force empty.bin "$empty_remote" ||
    ! "$BIN" download "${COMMON_HTTPS[@]}" --auth ntlm --local-root "$TMPDIR_E2E" --force "$empty_remote" empty-dl.bin ||
    ! cmp -s "$TMPDIR_E2E/empty.bin" "$TMPDIR_E2E/empty-dl.bin"; then
    echo "error: 0-byte transfer round-trip failed" >&2
    rc=1
  elif ! "$BIN" upload "${COMMON_HTTPS[@]}" --auth ntlm --max-transfer-mb 4 --local-root "$TMPDIR_E2E" --force par2m.bin "$par_remote" ||
    ! "$BIN" download "${COMMON_HTTPS[@]}" --auth ntlm --max-transfer-mb 4 --download-concurrency 4 --local-root "$TMPDIR_E2E" --force "$par_remote" par2m-dl.bin ||
    ! cmp -s "$TMPDIR_E2E/par2m.bin" "$TMPDIR_E2E/par2m-dl.bin"; then
    echo "error: 2 MiB parallel download round-trip failed" >&2
    rc=1
  fi
  "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --powershell \
    "Remove-Item -LiteralPath '$esc_empty','$esc_par' -Force -ErrorAction SilentlyContinue" > /dev/null 2>&1 || true
  return "$rc"
}
run_test "upload/download 0 B and 2 MiB parallel (4 shells)" test_transfer_empty_and_parallel

# 9b. Script JSON schema, remote exit code preservation, confinement & granular exit codes
assert_exit() {
  local want="$1"
  shift
  local got=0
  if "$@" > /dev/null 2>&1; then
    got=0
  else
    got=$?
  fi
  if [[ "$got" -ne "$want" ]]; then
    echo "error: expected exit $want, got $got for: $*" >&2
    return 1
  fi
}
test_script_json_and_guards() {
  local out="$TMPDIR_E2E/script.json"
  "$BIN" script "${COMMON_HTTPS[@]}" --auth ntlm --script-root "$TMPDIR_E2E" --json batch.txt > "$out" || return $?
  jq -e '.exit_code == 0 and .error_code == "ok"' "$out" > /dev/null || return $?
  assert_exit 2 "$BIN" script --script-root "$TMPDIR_E2E" --dry-run ../escape.txt || return $?
  assert_exit 7 "$BIN" script --script-root "$TMPDIR_E2E" --script-sha256 "$(printf '0%.0s' {1..64})" --dry-run batch.txt || return $?
  return 0
}
run_test "script --json, traversal guard, and bad SHA-256 pin (exit 2/7)" test_script_json_and_guards

test_remote_exit_and_granular_codes() {
  local out="$TMPDIR_E2E/exit42.json"
  local rc=0
  if MSYS_NO_PATHCONV=1 "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --json -- cmd /c exit 42 > "$out"; then
    rc=0
  else
    rc=$?
  fi
  if [[ "$rc" -ne 42 ]]; then
    echo "error: expected remote exit code 42, got $rc" >&2
    return 1
  fi
  jq -e '.exit_code == 42 and .error_code == "remote_exit"' "$out" > /dev/null || return $?
  assert_exit 2 "$BIN" check --host "$HOST" --require-https --auth ntlm --username "$WINRM_USER" --password-env WINRM_PASSWORD || return $?
  assert_exit 3 "$BIN" check --host 127.0.0.1 --port 1 --timeout 3s --auth basic --username u --password-env WINRM_PASSWORD || return $?
  assert_exit 4 "$BIN" check --host "$HOST" --https --timeout "$TIMEOUT" --auth ntlm --username "$WINRM_USER" --password-env WINRM_PASSWORD || return $?
  return 0
}
run_test "remote exit 42 and granular exit codes (2/3/4)" test_remote_exit_and_granular_codes

test_config_file_perms() {
  local cfg_ok="$TMPDIR_E2E/winrm-ok.json"
  local cfg_bad="$TMPDIR_E2E/winrm-bad.json"
  jq -n \
    --arg host "$HOST" \
    --arg ca "$CA" \
    --arg user "$WINRM_USER" \
    --arg timeout "$TIMEOUT" \
    --arg tls "$TLS_NAME" \
    '{host: $host, https: true, require_https: true, cacert: $ca, auth: "ntlm", username: $user, password_env: "WINRM_PASSWORD", timeout: $timeout}
     + (if $tls != "" then {tls_server_name: $tls} else {} end)' > "$cfg_ok" || return $?
  cp "$cfg_ok" "$cfg_bad"
  restrict_private_file "$cfg_ok" 0600
  broaden_file_acl "$cfg_bad"
  "$BIN" check --config "$cfg_ok" --json > /dev/null || return $?
  assert_exit 2 "$BIN" check --config "$cfg_bad" --json || return $?
  return 0
}
run_test "strict --config JSON (0600 ok, 0644 rejected)" test_config_file_perms

# 10. Command timeout cancellation (--cmd-timeout)
test_cmd_timeout() {
  local err_file="$TMPDIR_E2E/timeout.err"
  local start_s="$SECONDS"
  local rc=0
  if "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --cmd-timeout 3s --powershell 'Start-Sleep -Seconds 30' > /dev/null 2> "$err_file"; then
    echo "error: expected timeout cancellation, got exit 0" >&2
    return 1
  else
    rc=$?
  fi
  local elapsed=$((SECONDS - start_s))
  if [[ "$rc" -eq 0 || "$rc" -eq 2 ]]; then
    echo "error: expected runtime/timeout exit code (not 0 or 2), got $rc" >&2
    cat "$err_file" >&2
    return 1
  fi
  if ! grep -Eiq 'deadline exceeded|context canceled|context deadline' "$err_file"; then
    echo "error: exit $rc did not report context timeout:" >&2
    cat "$err_file" >&2
    return 1
  fi
  if [[ "$elapsed" -ge 15 ]]; then
    echo "error: command took ${elapsed}s instead of cancelling near 3s" >&2
    return 1
  fi
  printf '    cancelled in %ds (exit %d)\n' "$elapsed" "$rc"
  return 0
}
if [[ "$SKIP_TIMEOUT" == "1" ]]; then
  skip_test "exec --cmd-timeout 3s" "SKIP_TIMEOUT=1"
else
  run_test "exec --cmd-timeout 3s cancels long command" test_cmd_timeout
fi

# 11. Optional X.509 client certificate auth (auto-uses test/client.{cer,pem} when present)
if [[ -n "${CLIENT_CERT:-}" && -n "${CLIENT_KEY:-}" ]]; then
  CERT_ARGS=(--host "$HOST" --https --cacert "$CA" --timeout "$TIMEOUT" --auth cert --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY")
  if [[ -n "$TLS_NAME" ]]; then
    CERT_ARGS+=(--tls-server-name "$TLS_NAME")
  fi
  run_test "check HTTPS/cert" "$BIN" check "${CERT_ARGS[@]}"
  run_test "exec HTTPS/cert" "$BIN" exec "${CERT_ARGS[@]}" -- whoami
else
  skip_test "check/exec HTTPS/cert" "CLIENT_CERT/CLIENT_KEY not set (and test/client.{cer,pem} absent)"
fi

# 12. Optional Kerberos auth (AD domain-joined host required)
if [[ -n "${KRB_CCACHE:-}" ]]; then
  run_test "exec HTTP/Kerberos --encrypt (ccache)" \
    "$BIN" exec --host "$KRB_HOST" --timeout "$TIMEOUT" --auth kerberos --encrypt --ccache "$KRB_CCACHE" -- whoami
elif [[ -n "${KRB_REALM:-}" ]]; then
  run_test "exec HTTP/Kerberos --encrypt (password)" \
    "$BIN" exec --host "$KRB_HOST" --timeout "$TIMEOUT" --auth kerberos --encrypt --realm "$KRB_REALM" \
    --username "$WINRM_USER" --password-env WINRM_PASSWORD -- whoami
else
  skip_test "exec HTTP/Kerberos --encrypt" "KRB_CCACHE/KRB_REALM not set"
fi

# 12b. secretprotector local secret protection (encrypted_password, encrypted_proxy, AAD, negative exit codes)
sp_write_cfg() {
  local dst="$1" ct="$2" kf="$3" proxy_ct="${4:-}"
  jq -n \
    --arg host "$HOST" \
    --arg ca "$CA" \
    --arg user "$WINRM_USER" \
    --arg ct "$ct" \
    --arg kf "$kf" \
    --arg timeout "$TIMEOUT" \
    --arg tls "$TLS_NAME" \
    --arg pct "$proxy_ct" \
    '{host: $host, https: true, require_https: true, cacert: $ca, auth: "ntlm", username: $user, encrypted_password: $ct, master_key_file: $kf, timeout: $timeout}
     + (if $tls != "" then {tls_server_name: $tls} else {} end)
     + (if $pct != "" then {encrypted_proxy: $pct} else {} end)' > "$dst" || return $?
  restrict_private_file "$dst" 0600
}

sp_assert_fail_json() {
  local want_rc="$1" want_code="$2" outfile="$3" leak_ct="$4"
  shift 4
  local got_rc=0
  "$@" > "$outfile" 2>&1 || got_rc=$?
  if [[ "$got_rc" -ne "$want_rc" ]]; then
    echo "error: expected exit $want_rc, got $got_rc (output: $(cat "$outfile"))" >&2
    return 1
  fi
  jq -e \
    --arg want "$want_code" \
    --arg ct "$leak_ct" \
    --arg pw "$WINRM_PASSWORD" \
    '.error_code == $want
     and (if ($want | IN("auth", "integrity", "local_io")) then ((.stages[0].hint // "") | length) > 0 else true end)
     and (($ct == "") or (tojson | contains($ct) | not))
     and (($pw == "") or (tojson | contains($pw) | not))' "$outfile" > /dev/null
}

test_secretprotector_e2e() {
  local sp_dir="$TMPDIR_E2E/sp"
  if [[ "$IS_WINDOWS" -eq 1 ]]; then
    # secretprotector deliberately rejects %TEMP% even with strict DACLs; place keys outside %TEMP%.
    sp_dir="$(win_path "$REPO_ROOT/.e2e_sp_tmp.$$")"
    SP_DIR_CLEANUP="$sp_dir"
  fi
  local key_ok="$sp_dir/master.key"
  local key_wrong="$sp_dir/wrong.key"
  local key_open="$sp_dir/open.key"
  local cfg_ok="$sp_dir/winrm-enc.json"
  local cfg_bad="$sp_dir/winrm-tampered.json"
  local cfg_proxy="$sp_dir/winrm-proxy.json"
  local cfg_proxy_bad="$sp_dir/winrm-proxy-bad.json"
  local fail_out="$sp_dir/fail.json"
  local enc_pw enc_proxy tampered_pw tampered_proxy out
  local sp_env=(env -u WINRM_PASSWORD -u SECRETPROTECTOR_MASTER_KEY -u WINRM_MASTER_KEY_FILE -u WINRM_MASTER_KEY_ENV -u WINRM_CONFIG)
  mkdir -p "$sp_dir"
  restrict_private_dir "$sp_dir"

  openssl rand -hex 32 > "$key_ok" || return $?
  openssl rand -hex 32 > "$key_wrong" || return $?
  cp "$key_ok" "$key_open" || return $?
  restrict_private_file "$key_ok" 0400
  restrict_private_file "$key_wrong" 0400
  broaden_file_acl "$key_open"

  # Encrypt via winrm-cli encrypt-secret (canonical lowercased host/user AAD)
  enc_pw="$(printf '%s\n' "$WINRM_PASSWORD" | "${sp_env[@]}" "$BIN" encrypt-secret --master-key-file "$key_ok" --host "$HOST" --username "$WINRM_USER")" || return $?
  [[ "$enc_pw" == v1:gcm:* ]] || {
    echo "error: expected v1:gcm: ciphertext" >&2
    return 1
  }

  sp_write_cfg "$cfg_ok" "$enc_pw" "$key_ok" || return $?

  # Positive: check + exec authenticate with encrypted_password (without WINRM_PASSWORD in env)
  "${sp_env[@]}" "$BIN" check --config "$cfg_ok" --json > /dev/null || return $?
  out="$(MSYS_NO_PATHCONV=1 "${sp_env[@]}" "$BIN" exec --config "$cfg_ok" -- cmd /c echo sp-e2e-ok)" || return $?
  [[ "$out" == *"sp-e2e-ok"* ]] || {
    echo "error: unexpected exec output: $out" >&2
    return 1
  }

  # Positive: encrypted_proxy (nil AAD) decrypts and passes URL validation before dialing unreachable port -> exit 3 (network)
  enc_proxy="$(printf '%s\n' "http://pxuser:PxDummyPass1@127.0.0.1:1" | "${sp_env[@]}" "$BIN" encrypt-secret --master-key-file "$key_ok")" || return $?
  sp_write_cfg "$cfg_proxy" "$enc_pw" "$key_ok" "$enc_proxy" || return $?
  sp_assert_fail_json 3 "network" "$fail_out" "$enc_proxy" \
    "${sp_env[@]}" "$BIN" check --config "$cfg_proxy" --json || return $?

  # Negative: tampered GCM payload (password) -> exit 7 (integrity)
  local body="${enc_pw#v1:gcm:}"
  local ch="${body:10:1}"
  local repl="A"
  if [[ "$ch" == "A" ]]; then repl="B"; fi
  tampered_pw="v1:gcm:${body:0:10}${repl}${body:11}"
  sp_write_cfg "$cfg_bad" "$tampered_pw" "$key_ok" || return $?
  sp_assert_fail_json 7 "integrity" "$fail_out" "$tampered_pw" \
    "${sp_env[@]}" "$BIN" check --config "$cfg_bad" --json || return $?

  # Negative: tampered encrypted_proxy -> exit 7 (integrity)
  local pbody="${enc_proxy#v1:gcm:}"
  local pch="${pbody:10:1}"
  local prepl="A"
  if [[ "$pch" == "A" ]]; then prepl="B"; fi
  tampered_proxy="v1:gcm:${pbody:0:10}${prepl}${pbody:11}"
  sp_write_cfg "$cfg_proxy_bad" "$enc_pw" "$key_ok" "$tampered_proxy" || return $?
  sp_assert_fail_json 7 "integrity" "$fail_out" "$tampered_proxy" \
    "${sp_env[@]}" "$BIN" check --config "$cfg_proxy_bad" --json || return $?

  # Negative: wrong master key -> exit 7 (integrity)
  sp_assert_fail_json 7 "integrity" "$fail_out" "$enc_pw" \
    "${sp_env[@]}" "$BIN" check --config "$cfg_ok" --master-key-file "$key_wrong" --json || return $?

  # Negative: AAD mismatch via --host override -> exit 7 (integrity)
  sp_assert_fail_json 7 "integrity" "$fail_out" "$enc_pw" \
    "${sp_env[@]}" "$BIN" check --config "$cfg_ok" --host "other-host.invalid" --json || return $?

  # Negative: 0644 master key file -> exit 8 (local_io)
  sp_assert_fail_json 8 "local_io" "$fail_out" "$enc_pw" \
    "${sp_env[@]}" "$BIN" check --config "$cfg_ok" --master-key-file "$key_open" --json || return $?

  # Negative: missing master key with v1:gcm: in WINRM_PASSWORD -> exit 5 (auth)
  sp_assert_fail_json 5 "auth" "$fail_out" "$enc_pw" \
    "${sp_env[@]}" WINRM_PASSWORD="$enc_pw" \
    "$BIN" check --host "$HOST" --https --cacert "$CA" --auth ntlm --username "$WINRM_USER" --json || return $?

  # Optional interop with standalone secretprotector CLI (-aad) when installed
  if command -v secretprotector > /dev/null 2>&1; then
    local host_lc user_lc sp_ct cfg_sp="$sp_dir/winrm-sp-cli.json"
    host_lc="$(printf '%s' "$HOST" | tr '[:upper:]' '[:lower:]')"
    user_lc="$(printf '%s' "$WINRM_USER" | tr '[:upper:]' '[:lower:]')"
    sp_ct="$(printf '%s\n' "$WINRM_PASSWORD" | secretprotector -key-file "$key_ok" -aad "winrm-cli:${host_lc}:${user_lc}" -encrypt -)" || return $?
    sp_write_cfg "$cfg_sp" "$sp_ct" "$key_ok" || return $?
    "${sp_env[@]}" "$BIN" check --config "$cfg_sp" --json > /dev/null || return $?
  fi
  return 0
}
run_test "secretprotector encrypted_password, AAD & negative exit codes (5/7/8)" test_secretprotector_e2e

# 13. Optional large transfer benchmark (BENCH_MB=1..100)
if [[ "$BENCH_MB" != "0" ]]; then
  if [[ ! "$BENCH_MB" =~ ^[1-9][0-9]*$ || "$BENCH_MB" -gt 100 ]]; then
    echo "error: BENCH_MB must be 0 (disabled) or an integer between 1 and 100, got '$BENCH_MB'" >&2
    exit 1
  fi
  bench_workers="${BENCH_CONCURRENCY:-4}"
  test_transfer_bench() {
    local rc=0
    local bench_remote="${REMOTE_TMP}\\winrm-e2e-bench-$$.bin"
    local escaped_remote="${bench_remote//\'/\'\'}"
    local bench_timeout=$((BENCH_MB * 60))
    if [[ "$bench_timeout" -lt 120 ]]; then
      bench_timeout=120
    fi
    head -c $((BENCH_MB * 1024 * 1024)) /dev/urandom > "$TMPDIR_E2E/bench.bin" || return $?
    restrict_private_file "$TMPDIR_E2E/bench.bin" 0644
    local env_args=()
    if [[ -n "$BENCH_ENVELOPE" ]]; then
      env_args=(--envelope-size "$BENCH_ENVELOPE")
    fi
    local dl_args=("${env_args[@]}" --download-concurrency "$bench_workers")
    local t0="$SECONDS"
    "$BIN" upload "${COMMON_HTTPS[@]}" --auth ntlm --retries 2 --max-transfer-mb "$BENCH_MB" "${env_args[@]}" \
      --cmd-timeout "${bench_timeout}s" --local-root "$TMPDIR_E2E" --force bench.bin "$bench_remote" || return $?
    local up_s=$((SECONDS - t0))
    t0="$SECONDS"
    if ! "$BIN" download "${COMMON_HTTPS[@]}" --auth ntlm --retries 2 --max-transfer-mb "$BENCH_MB" "${dl_args[@]}" \
      --cmd-timeout "${bench_timeout}s" --local-root "$TMPDIR_E2E" --force "$bench_remote" bench-dl.bin; then
      rc=$?
    elif ! cmp -s "$TMPDIR_E2E/bench.bin" "$TMPDIR_E2E/bench-dl.bin"; then
      echo "error: benchmark downloaded file differs from uploaded file" >&2
      rc=1
    fi
    local dl_s=$((SECONDS - t0))
    "$BIN" exec "${COMMON_HTTPS[@]}" --auth ntlm --powershell \
      "Remove-Item -LiteralPath '$escaped_remote' -Force -ErrorAction SilentlyContinue" > /dev/null 2>&1 || true
    if [[ "$rc" -eq 0 ]]; then
      local kib=$((BENCH_MB * 1024))
      local up_kibs=$((kib / (up_s > 0 ? up_s : 1)))
      local dl_kibs=$((kib / (dl_s > 0 ? dl_s : 1)))
      printf '    bench %d MiB (download workers=%d): upload=%ds (%d KiB/s) download=%ds (%d KiB/s)\n' "$BENCH_MB" "$bench_workers" "$up_s" "$up_kibs" "$dl_s" "$dl_kibs"
    fi
    return "$rc"
  }
  run_test "transfer benchmark (${BENCH_MB} MiB round-trip, download workers=${bench_workers})" test_transfer_bench
else
  skip_test "transfer benchmark" "BENCH_MB=0"
fi

printf '\n========================================\n'
printf 'E2E Summary: %d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"
printf '========================================\n'

[[ "$FAIL" -eq 0 ]]
