#!/usr/bin/env bash
# Collects one laboratory release's CI artifacts into a checksum manifest.
# Usage: scripts/assemble-lab-manifest.sh <artifact-dir> [version]
# Writes SHA256SUMS, RELEASE.txt and dist/acceptance/*.md under <artifact-dir>.
# It never publishes anything.
set -euo pipefail
root=${1:?pass the directory containing downloaded workflow artifacts}
version=${2:-0.2.0-alpha.1}
root=$(cd -- "$root" && pwd)
cd "$root"
mkdir -p dist/acceptance

# Evidence markdown from each job. upload-artifact keeps the path below the
# uploaded directory, so it is <artifact>/acceptance/<name>.md.
find . -mindepth 3 -type f -path '*/acceptance/*.md' \
    ! -path './dist/acceptance/*' -exec cp {} dist/acceptance/ \;
# An artifact that uploads a single evidence file puts it at its root.
find . -mindepth 2 -maxdepth 2 -type f -name 'server-image.md' -exec cp {} dist/acceptance/ \;

# Per-product binary directories. upload-artifact strips dist/release, so they
# arrive as <artifact>/agent-v<version>, <artifact>/cli-v<version>, and so on.
find . -mindepth 2 -maxdepth 2 -type d -name '*-v*' | while read -r dir; do
    cp -r "$dir" .
done

# Packages.
find . -mindepth 2 -type f \( -name '*.msi' -o -name '*.deb' -o -name '*.rpm' \) -exec cp {} . \;

# One manifest over every binary and package produced by this run.
{
    find . -maxdepth 1 -type f \( -name '*.msi' -o -name '*.deb' -o -name '*.rpm' \)
    find . -mindepth 2 -maxdepth 2 -type f -path './*-v*/*'
} | LC_ALL=C sort | sed 's#^\./##' | xargs sha256sum >SHA256SUMS
sha256sum --strict -c SHA256SUMS >/dev/null

{
    echo "product= CScanner"
    echo "publisher= Kline"
    echo "laboratory_version= $version"
    echo "production_target= 1.0.0"
    echo "signing= unsigned laboratory build; trusted signing deferred to production"
    echo "publication= not published; owner approval required"
    echo "tags= server-v$version win-agent-v$version linux-agent-v$version"
} >RELEASE.txt

cat RELEASE.txt
cat SHA256SUMS
cp SHA256SUMS RELEASE.txt dist/acceptance/
