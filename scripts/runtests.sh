#!/usr/bin/env bash
# Portable test, race, coverage, and linting runner (Linux, macOS, Windows/WSL).
# Writes coverage profiles and optional E2E binary to temp files cleaned up on exit.
#
# Optional env vars:
#   MIN_COVERAGE      Minimum total statement coverage percent (default: 80.0)
#   REQUIRE_LINT      Set to 1 to fail if optional linters are not installed
#   RUN_E2E           Set to 1 to run live Windows E2E tests (scripts/e2e_winrm.sh)
#   BIN               Path to winrm-cli binary for RUN_E2E=1 (built to temp if unset)
#   CREDSSP_INSECURE  Passed to e2e_winrm.sh when RUN_E2E=1 (default: 1 for lab SSP cert)

set -euo pipefail

CALLER_PWD="$PWD"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MIN_COVERAGE="${MIN_COVERAGE:-80.0}"
REQUIRE_LINT="${REQUIRE_LINT:-0}"
RUN_E2E="${RUN_E2E:-0}"

if [[ ! "$MIN_COVERAGE" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  echo "error: MIN_COVERAGE must be a non-negative number, got '$MIN_COVERAGE'" >&2
  exit 2
fi

HOST_GOOS="$(go env GOOS)"

# Convert MSYS/Git Bash paths (e.g. /tmp/...) for native Windows go.exe when needed.
to_go_path() {
  local p="$1"
  if [[ "$HOST_GOOS" == "windows" ]] && command -v cygpath > /dev/null 2>&1; then
    cygpath -m "$p"
  else
    printf '%s' "$p"
  fi
}

resolve_caller_path() {
  local p="$1"
  if [[ -z "$p" || "$p" = /* || "$p" =~ ^[A-Za-z]:[\\/] ]]; then
    printf '%s' "$p"
  else
    printf '%s/%s' "$CALLER_PWD" "$p"
  fi
}

COV_FILE="$(mktemp)"
COV_GO_PATH="$(to_go_path "$COV_FILE")"
E2E_BIN=""

cleanup() {
  rm -f "$COV_FILE"
  if [[ -n "$E2E_BIN" ]]; then
    rm -f "$E2E_BIN"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

find_tool() {
  local name="$1"
  if command -v "$name" > /dev/null 2>&1; then
    command -v "$name"
  elif [[ -x "/u01/tools/$name" ]]; then
    printf '/u01/tools/%s\n' "$name"
  fi
}

has_c_compiler() {
  local cc="${CC:-}"
  if [[ -n "$cc" ]] && command -v "$cc" > /dev/null 2>&1; then
    return 0
  fi
  command -v gcc > /dev/null 2>&1 || command -v cc > /dev/null 2>&1 || command -v clang > /dev/null 2>&1
}

run_linter() {
  local name="$1"
  shift
  local bin
  bin="$(find_tool "$name" || true)"
  if [[ -z "$bin" ]]; then
    if [[ "$REQUIRE_LINT" == "1" ]]; then
      echo "error: required linter '$name' not found in PATH or /u01/tools" >&2
      return 1
    fi
    printf '==> [SKIP] %s (not installed)\n' "$name"
    return 0
  fi
  printf '==> [LINT] %s\n' "$name"
  "$bin" "$@"
}

printf '==> [VET ] linux & windows\n'
go vet ./...
GOOS=windows go vet ./...

TEST_FLAGS=(-trimpath -buildvcs=false -coverprofile="$COV_GO_PATH")
if [[ "$(go env CGO_ENABLED)" == "1" ]] && has_c_compiler; then
  TEST_FLAGS=(-race "${TEST_FLAGS[@]}")
else
  printf '==> [WARN] CGO_ENABLED=0 or no C compiler found; running tests without -race\n'
fi

printf '==> [TEST] go test %s ./...\n' "${TEST_FLAGS[*]}"
go test "${TEST_FLAGS[@]}" ./...

COV_OUTPUT="$(go tool cover -func="$COV_GO_PATH")"
printf '%s\n' "$COV_OUTPUT"
TOTAL_PCT="$(printf '%s\n' "$COV_OUTPUT" | awk '/^total:/ {gsub("%","",$3); print $3}')"
if [[ -z "$TOTAL_PCT" ]]; then
  echo "error: failed to parse total coverage from cover profile" >&2
  exit 1
fi
printf '==> [COV ] total=%s%% (target>=%s%%)\n' "$TOTAL_PCT" "$MIN_COVERAGE"
awk -v got="$TOTAL_PCT" -v min="$MIN_COVERAGE" 'BEGIN { exit !(got + 0 >= min + 0) }' || {
  echo "error: total coverage ${TOTAL_PCT}% is below target ${MIN_COVERAGE}%" >&2
  exit 1
}

run_linter golangci-lint run ./...
run_linter staticcheck ./...
run_linter gosec -quiet ./...
run_linter nilness ./...
run_linter shellcheck scripts/*.sh

if [[ "$RUN_E2E" == "1" ]]; then
  printf '==> [E2E ] running scripts/e2e_winrm.sh\n'
  if [[ -n "${BIN:-}" ]]; then
    BIN="$(resolve_caller_path "$BIN")"
  else
    E2E_BIN="$(mktemp)"
    if [[ "$HOST_GOOS" == "windows" ]]; then
      E2E_BIN_EXE="${E2E_BIN}.exe"
      mv -f "$E2E_BIN" "$E2E_BIN_EXE"
      E2E_BIN="$E2E_BIN_EXE"
    fi
    go build -buildvcs=false -trimpath -o "$(to_go_path "$E2E_BIN")" ./cmd/winrm-cli
    BIN="$E2E_BIN"
  fi
  BIN="$BIN" CREDSSP_INSECURE="${CREDSSP_INSECURE:-1}" bash "$REPO_ROOT/scripts/e2e_winrm.sh"
fi
