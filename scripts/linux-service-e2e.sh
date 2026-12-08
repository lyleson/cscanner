#!/usr/bin/env bash
#
# Runs the CScanner agent's Linux systemd end-to-end harness against a real unit.
#
# Creates a throwaway unit in /run/systemd/system, starts and stops it, installs
# new builds and lets the agent restart its own unit, then removes the unit again.
# See DEVELOPMENT.md section 4. Run as root on a host where systemd is init:
#
#   sudo scripts/linux-service-e2e.sh
#
# GO_EXE selects the Go binary (default: .toolchain/go/bin/go when present,
# otherwise go from PATH) and TIMEOUT_SECONDS overrides the go test timeout.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "The systemd harness installs, starts, stops and removes a unit, so it needs root." >&2
    echo "Run it through sudo:" >&2
    echo "  sudo scripts/linux-service-e2e.sh" >&2
    exit 2
fi

if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl was not found; this harness needs a systemd host." >&2
    exit 2
fi
if ! systemctl show --property=Version --value >/dev/null 2>&1; then
    echo "systemd is not running as init on this host (containers usually are not), so there is no unit to exercise." >&2
    exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

go_exe=${GO_EXE:-}
if [ -z "$go_exe" ]; then
    if [ -x "$root/.toolchain/go/bin/go" ]; then
        go_exe="$root/.toolchain/go/bin/go"
    else
        go_exe=go
    fi
fi
if ! "$go_exe" version >/dev/null 2>&1; then
    echo "Go was not found or does not run ($go_exe). Set GO_EXE to the go binary." >&2
    exit 1
fi

export CSCANNER_E2E=1
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export CSCANNER_E2E_GO="$go_exe"

timeout=${TIMEOUT_SECONDS:-600}

echo "CScanner Linux systemd end-to-end harness"
echo "  repository: $root"
echo "  go:         $go_exe"
echo "  builds the agent, installs and removes a throwaway unit, prints unit transitions."
echo

cd "$root"
exec "$go_exe" test -v -count=1 -timeout "${timeout}s" -run '^TestLinuxServiceEndToEnd$' ./internal/update
