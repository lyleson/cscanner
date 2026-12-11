#!/usr/bin/env bash
#
# Builds the release binaries and their checksums (DEVELOPMENT.md section 8).
#
#   VERSION=1.0.0 scripts/build-release.sh
#
# Each product gets dist/release/<product>-v<version>/ holding static binaries for
# linux/amd64, linux/arm64, windows/amd64 and windows/arm64, plus a SHA256SUMS file.
# This is the reproducible-build step only. Packaging (.deb/.rpm/MSI and the container
# image), signing with the offline release key, and publication are separate steps;
# they need the host tools or key named in DEVELOPMENT.md section 8 and DEPLOYMENT.md,
# and none of them is approval to ship.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
version=${VERSION:-}
if [ -z "$version" ]; then
    echo "VERSION is required, for example: VERSION=1.0.0 scripts/build-release.sh" >&2
    exit 1
fi
# The version names a directory under dist/release that is removed before it is
# rebuilt, so it must not be able to name any other path: a slash, a leading dot
# or any other character outside a version is refused before anything is touched.
case $version in
    *[!0-9A-Za-z.+-]* | .*)
        echo "VERSION must be a version such as 1.0.0, not '$version'" >&2
        exit 1
        ;;
esac

go_exe=${GO_EXE:-}
if [ -z "$go_exe" ]; then
    if [ -x "$root/.toolchain/go/bin/go" ]; then
        go_exe="$root/.toolchain/go/bin/go"
    else
        go_exe=go
    fi
fi
if ! "$go_exe" version >/dev/null 2>&1; then
    echo "$go_exe was not found or is not runnable; install Go or set GO_EXE." >&2
    exit 1
fi
if ! command -v sha256sum >/dev/null 2>&1; then
    echo "sha256sum was not found; it is needed for the checksum file." >&2
    exit 1
fi

cd "$root"
for product in server agent cli; do
    outdir="$root/dist/release/$product-v$version"
    rm -rf "$outdir"
    mkdir -p "$outdir"
    for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
        goos=${target%%/*}
        goarch=${target##*/}
        ext=""
        [ "$goos" = windows ] && ext=.exe
        name="cscanner-$product-$goos-$goarch$ext"
        echo "building $name"
        CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOTOOLCHAIN=local "$go_exe" build \
            -trimpath -ldflags "-s -w -X cscanner/internal/buildinfo.Version=$version" \
            -o "$outdir/$name" "./cmd/cscanner-$product"
    done
    # The glob is expanded before the redirect creates the file, so the checksum
    # file never hashes itself.
    (cd "$outdir" && sha256sum cscanner-* >SHA256SUMS)
    echo "built $outdir"
done

echo
echo "next: package and sign each product (DEVELOPMENT.md section 8); nothing here publishes"
