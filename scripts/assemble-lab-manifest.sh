#!/usr/bin/env bash
# Collects one laboratory release's CI artifacts into a checksum manifest.
# Usage: scripts/assemble-lab-manifest.sh <artifact-dir> [version]
# Writes SHA256SUMS, RELEASE.txt and dist/acceptance/* under <artifact-dir>.
# SHA256SUMS covers the binaries, packages, RELEASE.txt, the server image digest
# and every acceptance evidence file. It never publishes anything.
set -euo pipefail
root=${1:?pass the directory containing downloaded workflow artifacts}
version=${2:-0.2.0-alpha.1}
root=$(cd -- "$root" && pwd)
cd "$root"
mkdir -p dist/acceptance
rm -f dist/acceptance/SHA256SUMS dist/acceptance/RELEASE.txt

# Evidence markdown and the server image digest from each job. upload-artifact
# keeps the path below the uploaded directory, so it is
# <artifact>/acceptance/<name>.
find . -mindepth 3 -type f -path '*/acceptance/*' \
    ! -path './dist/acceptance/*' -exec cp {} dist/acceptance/ \;
# An artifact that uploads a single evidence file puts it at its root.
find . -mindepth 2 -maxdepth 2 -type f \
    \( -name 'server-image.md' -o -name 'server-image-digest.txt' \) \
    -exec cp {} dist/acceptance/ \;

# Every evidence file and the image digest must be present before the manifest
# can claim to cover them.
for required in \
    dist/acceptance/linux-acceptance.md \
    dist/acceptance/linux-deb-package.md \
    dist/acceptance/linux-rpm-package.md \
    dist/acceptance/server-image.md \
    dist/acceptance/server-image-digest.txt \
    dist/acceptance/windows-msi-acceptance.md; do
    if [ ! -s "$required" ]; then
        echo "missing or empty acceptance artifact: $required" >&2
        exit 1
    fi
done
if ! grep -Eq '^sha256:[0-9a-f]{64}$' dist/acceptance/server-image-digest.txt; then
    echo "dist/acceptance/server-image-digest.txt is not a sha256 digest" >&2
    exit 1
fi

# Per-product binary directories. upload-artifact strips dist/release, so they
# arrive as <artifact>/agent-v<version>, <artifact>/cli-v<version>, and so on.
find . -mindepth 2 -maxdepth 2 -type d -name '*-v*' | while read -r dir; do
    cp -r "$dir" .
done

# Packages.
find . -mindepth 2 -type f \( -name '*.msi' -o -name '*.deb' -o -name '*.rpm' \) -exec cp {} . \;

digest=$(cat dist/acceptance/server-image-digest.txt)
{
    echo "product= CScanner"
    echo "publisher= Kline"
    echo "laboratory_version= $version"
    echo "production_target= 1.0.0"
    echo "signing= unsigned laboratory build; trusted signing deferred to production"
    echo "publication= not published; owner approval required"
    echo "tags= server-v$version win-agent-v$version linux-agent-v$version"
    echo "server_image= cscanner-server:$version"
    echo "server_image_digest= $digest"
} >RELEASE.txt

# One manifest over every binary, package, evidence file, the server image digest
# and RELEASE.txt produced by this run.
{
    find . -maxdepth 1 -type f \( -name '*.msi' -o -name '*.deb' -o -name '*.rpm' \)
    find . -mindepth 2 -maxdepth 2 -type f -path './*-v*/*'
    find dist/acceptance -maxdepth 1 -type f
    printf '%s\n' RELEASE.txt
} | LC_ALL=C sort | sed 's#^\./##' | xargs sha256sum >SHA256SUMS
sha256sum --strict -c SHA256SUMS >/dev/null

cat RELEASE.txt
cat SHA256SUMS
cp SHA256SUMS RELEASE.txt dist/acceptance/
