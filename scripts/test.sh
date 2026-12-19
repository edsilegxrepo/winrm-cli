#!/usr/bin/env bash
# Portable test, race, coverage, and linting runner (Linux, macOS, Windows/WSL).
# Writes coverage profiles to a temp file cleaned up on exit so the repo stays clean.
#
# Optional env vars:
#   MIN_COVERAGE  Minimum total statement coverage percent (default: 80.0)
#   REQUIRE_LINT  Set to 1 to fail if optional linters are not installed
#   RUN_E2E          Set to 1 to run live Windows E2E tests (scripts/e2e_winrm.sh)
#   CREDSSP_INSECURE Passed to e2e_winrm.sh when RUN_E2E=1 (default: 1 for lab SSP cert)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MIN_COVERAGE="${MIN_COVERAGE:-80.0}"
REQUIRE_LINT="${REQUIRE_LINT:-0}"
RUN_E2E="${RUN_E2E:-0}"

COV_FILE="$(mktemp)"
trap 'rm -f "$COV_FILE"' EXIT

find_tool() {
    local name="$1"
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
    elif [[ -x "/u01/tools/$name" ]]; then
        printf '/u01/tools/%s\n' "$name"
    fi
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

TEST_FLAGS=(-trimpath -buildvcs=false -coverprofile="$COV_FILE")
if [[ "$(go env CGO_ENABLED)" == "1" ]]; then
    TEST_FLAGS=(-race "${TEST_FLAGS[@]}")
else
    printf '==> [WARN] CGO_ENABLED=0; running tests without -race\n'
fi

printf '==> [TEST] go test %s ./...\n' "${TEST_FLAGS[*]}"
go test "${TEST_FLAGS[@]}" ./...

COV_OUTPUT="$(go tool cover -func="$COV_FILE")"
printf '%s\n' "$COV_OUTPUT"
TOTAL_PCT="$(printf '%s\n' "$COV_OUTPUT" | awk '/^total:/ {gsub("%","",$3); print $3}')"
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
    if [[ ! -x "$REPO_ROOT/bin/winrm-cli" ]]; then
        make build
    fi
    CREDSSP_INSECURE="${CREDSSP_INSECURE:-1}" bash "$REPO_ROOT/scripts/e2e_winrm.sh"
fi
