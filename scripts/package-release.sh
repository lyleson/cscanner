#!/usr/bin/env bash
#
# Builds one version's release artifacts and their checksums (DEVELOPMENT.md section 8).
#
#   VERSION=1.0.0 scripts/package-release.sh
#
# This is the packaging step, not the release: it builds the binaries, the Windows MSI,
# the Linux .deb and .rpm and the container image, then writes dist/release/SHA256SUMS.
# It tags nothing, signs nothing and publishes nothing. Signing is
# scripts/sign-windows.ps1 (Windows) and the offline release key (TUF metadata); approve
# and publish are DEPLOYMENT.md section 2.
#
# Each package needs a host tool that may not be on this machine. A missing tool is
# reported by name, with the host it needs, and the script exits non-zero at the end even
# though the artifacts it could build are kept: a release is not a release with a missing
# package. The binaries always build, so the checksums of what did build are on disk.
set -uo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
version=${VERSION:-}
if [ -z "$version" ]; then
    echo "VERSION is required, for example: VERSION=1.0.0 scripts/package-release.sh" >&2
    exit 1
fi
case $version in
    *[!0-9A-Za-z.+-]* | .*)
        echo "VERSION must be a version such as 1.0.0, not '$version'" >&2
        exit 1
        ;;
esac

dist="$root/dist"
release="$dist/release"
status=0
missing=()

ok() { printf 'ok    %s\n' "$*"; }
skip() { printf 'SKIP  %s\n' "$*"; missing+=("$*"); status=1; }

echo "CScanner packaging for $version"
echo

# 1. Binaries. This also removes dist/release/<product>-v<version>/ first, so a rebuild
# never mixes two builds of the same version.
echo "binaries: linux/amd64, linux/arm64, windows/amd64, windows/arm64"
if VERSION="$version" bash "$root/scripts/build-release.sh"; then
    ok "binaries and per-product SHA256SUMS"
else
    echo "the binary build failed; nothing that depends on it was attempted" >&2
    exit 1
fi

# 2. Windows MSI. WiX is a Windows tool, so it is built from PowerShell when that is
# available; the MSI also carries the VERSIONINFO resource that must be stamped there.
echo
echo "windows agent MSI"
if command -v powershell.exe >/dev/null 2>&1; then
    wxs=$(cd -- "$root/packaging/windows" && pwd)
    if command -v cygpath >/dev/null 2>&1; then wxs=$(cygpath -w "$wxs"); fi
    if powershell.exe -NoProfile -ExecutionPolicy Bypass \
        -File "$wxs\\build-msi.ps1" -Version "$version"; then
        ok "MSI: dist/cscanner-agent-$version-x64.msi (left unsigned; scripts/sign-windows.ps1)"
    else
        skip "MSI: packaging/windows/build-msi.ps1 failed (needs WiX 5: dotnet tool install --global wix --version 5.*)"
    fi
else
    skip "MSI: needs a Windows host with WiX 5 (powershell.exe was not found)"
fi

# 3. Linux agent packages. dpkg-deb and rpmbuild are separate tools from separate
# distributions, so one host usually has only one of them.
echo
echo "linux agent packages (amd64/x86_64)"
if command -v dpkg-deb >/dev/null 2>&1; then
    if VERSION="$version" ARCH=amd64 bash "$root/packaging/linux/build-deb.sh" >/dev/null; then
        ok "deb: dist/cscanner-agent_${version}_amd64.deb"
    else
        skip ".deb: packaging/linux/build-deb.sh failed"
    fi
else
    skip ".deb: needs dpkg-deb (a Debian/Ubuntu host or container)"
fi
if command -v rpmbuild >/dev/null 2>&1; then
    # build-rpm.sh prints the path it actually wrote as "built <path>"; report that
    # path, not a guessed file name, so a wrong name is never shown as built.
    if rpm_out=$(VERSION="$version" ARCH=x86_64 bash "$root/packaging/linux/build-rpm.sh"); then
        rpm_path=$(printf '%s\n' "$rpm_out" | sed -n 's/^built //p' | tail -n 1)
        if [ -n "$rpm_path" ] && [ -f "$rpm_path" ]; then
            ok "rpm: ${rpm_path#"$root"/}"
        else
            skip ".rpm: packaging/linux/build-rpm.sh did not report a built package"
        fi
    else
        skip ".rpm: packaging/linux/build-rpm.sh failed"
    fi
else
    skip ".rpm: needs rpmbuild (a Fedora/RHEL/openSUSE host or container)"
fi

# 4. Server image. It is not signed here: the runtime image is distroless, so there is no
# shell in it to verify a signature with, and the trust for a container comes from the
# registry digest. The digest is what gets recorded.
echo
echo "server image"
engine=""
for candidate in docker podman; do
    if command -v "$candidate" >/dev/null 2>&1; then engine=$candidate; break; fi
done
image="cscanner-server:$version"
if [ -n "$engine" ]; then
    if "$engine" build -f "$root/packaging/server/Dockerfile" --build-arg "VERSION=$version" -t "$image" "$root" >/dev/null; then
        digest=$("$engine" image inspect --format '{{.Id}}' "$image" 2>/dev/null || true)
        ok "image: $image ${digest:-(id unavailable)}"
        printf '%s\n' "$image $digest" >"$dist/image-id.txt"
    else
        skip "image: $engine build failed"
    fi
else
    skip "image: needs docker or podman on a host that can run it"
fi

# 5. One checksum file over every artifact, relative to dist/, so a verifier can run
# `sha256sum -c dist/release/SHA256SUMS` from the repository root. The image is recorded
# by id outside this file, because an image id is not a file.
echo
echo "checksums"
if command -v sha256sum >/dev/null 2>&1; then
    : >"$release/SHA256SUMS"
    while IFS= read -r file; do
        hash=$(sha256sum "$file" | cut -d' ' -f1)
        printf '%s  %s\n' "$hash" "${file#"$root"/}" >>"$release/SHA256SUMS"
    done < <(find "$dist" -maxdepth 1 -type f \( -name '*.msi' -o -name '*.deb' -o -name '*.rpm' \) | sort)
    while IFS= read -r file; do
        hash=$(sha256sum "$file" | cut -d' ' -f1)
        printf '%s  %s\n' "$hash" "${file#"$root"/}" >>"$release/SHA256SUMS"
    done < <(find "$release" -type f -name 'cscanner-*' | sort)
    ok "dist/release/SHA256SUMS ($(wc -l <"$release/SHA256SUMS") files)"
else
    skip "checksums: needs sha256sum"
fi

echo
if [ "$status" -ne 0 ]; then
    echo "incomplete for $version. Build these on the host each one needs, then run this again:"
    printf '  - %s\n' "${missing[@]}"
    echo
fi
echo "next: sign the MSI and executable (scripts/sign-windows.ps1), sign the TUF metadata with"
echo "the offline release key, then tag. Nothing here publishes or declares a release"
echo "(DEVELOPMENT.md section 8 and 10)."
exit "$status"
