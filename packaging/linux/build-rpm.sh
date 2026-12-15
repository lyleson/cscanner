#!/usr/bin/env bash
#
# Builds the CScanner Linux agent .rpm (DEVELOPMENT.md section 4, increment 13).
#
#   VERSION=1.1.0 ARCH=x86_64 packaging/linux/build-rpm.sh
#
# The package installs the agent, the systemd unit with its supervisor retry policy and
# the default /etc/cscanner/agent.conf. It needs rpmbuild (rpm-build) and a Go
# toolchain; it does not need root, because rpmbuild writes into dist/.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
version=${VERSION:-0.0.0}
# RPM does not allow a hyphen in Version. A SemVer pre-release such as
# 0.1.0-alpha.1 becomes 0.1.0~alpha.1, which RPM sorts before 0.1.0.
rpm_version=${version/-/\~}
arch=${ARCH:-x86_64}
go_exe=${GO_EXE:-}
dist="$root/dist"
payload="$dist/packaging/linux-$arch"
topdir="$dist/packaging/rpm"

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild was not found; build the .rpm on a Fedora/RHEL/openSUSE host (or in a container)." >&2
    exit 1
fi
if [ "$version" = "0.0.0" ]; then
    echo "warning: building development version 0.0.0; set VERSION for a release" >&2
fi

# The spec's %install copies the binary and unit from %{payload}; the Go target names
# differ from the RPM architecture names.
case "$arch" in
    x86_64) goarch=amd64 ;;
    aarch64) goarch=arm64 ;;
    *) goarch="$arch" ;;
esac

if [ -z "$go_exe" ]; then
    if [ -x "$root/.toolchain/go/bin/go" ]; then
        go_exe="$root/.toolchain/go/bin/go"
    else
        go_exe=go
    fi
fi

echo "building cscanner-agent $version for linux/$goarch ($arch)"
mkdir -p "$payload"
cd "$root"
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOTOOLCHAIN=local "$go_exe" build -trimpath \
    -ldflags "-s -w -X cscanner/internal/buildinfo.Version=$version" \
    -o "$payload/cscanner-agent" ./cmd/cscanner-agent
install -m 0644 "$root/packaging/linux/cscanner-agent.service" "$payload/cscanner-agent.service"
install -m 0600 "$root/packaging/linux/agent.conf" "$payload/agent.conf"
install -m 0644 "$root/LICENSE" "$payload/LICENSE"

mkdir -p "$topdir/BUILD" "$topdir/BUILDROOT" "$topdir/RPMS" "$topdir/SOURCES" "$topdir/SPECS" "$topdir/SRPMS"
# Isolate outputs from previous builds, including other architectures.
rpmdir=$(mktemp -d "$topdir/RPMS/run.XXXXXXXX")
rpmbuild -bb "$root/packaging/linux/cscanner-agent.spec" \
    --define "_rpmdir $rpmdir" \
    --define "_topdir $topdir" \
    --define "agent_version $rpm_version" \
    --define "payload $payload" \
    --target "$arch"

shopt -s nullglob
packages=("$rpmdir"/*/cscanner-agent-*."$arch".rpm)
if [ "${#packages[@]}" -ne 1 ]; then
    echo "expected exactly one agent RPM under $rpmdir" >&2
    exit 1
fi
package=${packages[0]}
mv "$package" "$dist/"
out="$dist/$(basename "$package")"
rmdir "$(dirname "$package")" "$rpmdir"
echo "built $out"
echo "contents:"
rpm -qlp "$out" | sed 's/^/  /'
sha256sum "$out"
if [ "${1:-}" = --print-path ]; then
    printf '%s\n' "$out" >&3
fi
