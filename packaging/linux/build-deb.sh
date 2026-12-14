#!/usr/bin/env bash
#
# Builds the CScanner Linux agent .deb (DEVELOPMENT.md section 4, increment 13).
#
#   VERSION=1.1.0 ARCH=amd64 packaging/linux/build-deb.sh
#
# The package installs the agent, the systemd unit with its supervisor retry policy and
# the default /etc/cscanner/agent.conf. It needs dpkg-deb and a Go toolchain; it does
# not need root, because the archive is assembled in dist/ and only the installed paths
# belong to root.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
version=${VERSION:-0.0.0}
arch=${ARCH:-amd64}
go_exe=${GO_EXE:-}
dist="$root/dist"
stage="$dist/packaging/deb-$arch"
payload="$dist/packaging/linux-$arch"

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "dpkg-deb was not found; build the .deb on a Debian/Ubuntu host (or in a container)." >&2
    exit 1
fi
if [ -z "$go_exe" ]; then
    if [ -x "$root/.toolchain/go/bin/go" ]; then
        go_exe="$root/.toolchain/go/bin/go"
    else
        go_exe=go
    fi
fi
if [ "$version" = "0.0.0" ]; then
    echo "warning: building development version 0.0.0; set VERSION for a release" >&2
fi

echo "building cscanner-agent $version for linux/$arch"
mkdir -p "$payload"
cd "$root"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOTOOLCHAIN=local "$go_exe" build -trimpath \
    -ldflags "-s -w -X cscanner/internal/buildinfo.Version=$version" \
    -o "$payload/cscanner-agent" ./cmd/cscanner-agent

rm -rf "$stage"
install -d -m 0755 "$stage/DEBIAN" \
    "$stage/usr/libexec/cscanner" \
    "$stage/lib/systemd/system" \
    "$stage/etc/cscanner"
install -m 0755 "$payload/cscanner-agent" "$stage/usr/libexec/cscanner/cscanner-agent"
install -m 0644 "$root/packaging/linux/cscanner-agent.service" \
    "$stage/lib/systemd/system/cscanner-agent.service"
install -m 0600 "$root/packaging/linux/agent.conf" "$stage/etc/cscanner/agent.conf"
install -D -m 0644 "$root/LICENSE" "$stage/usr/share/doc/cscanner-agent/copyright"

sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" \
    "$root/packaging/linux/deb/control" >"$stage/DEBIAN/control"
# Let dpkg retain operator edits on upgrade and remove the config only on purge.
printf '%s\n' /etc/cscanner/agent.conf >"$stage/DEBIAN/conffiles"
for script in postinst prerm postrm; do
    install -m 0755 "$root/packaging/linux/deb/$script" "$stage/DEBIAN/$script"
done

out="$dist/cscanner-agent_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage" "$out" >/dev/null

echo "built $out"
echo "contents:"
dpkg-deb --contents "$out" | sed 's/^/  /'
sha256sum "$out"
