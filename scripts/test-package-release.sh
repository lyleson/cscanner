#!/usr/bin/env bash
# Exercise the manifest logic in isolation, without invoking host package tools.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"/{scripts,bin,dist/release/agent-v9}
cp scripts/package-release.sh "$tmp/scripts/"
cd "$tmp"
for tool in bash dirname mkdir rm mktemp sha256sum mv wc; do
    ln -s "$(command -v "$tool")" "bin/$tool"
done
cat >scripts/build-release.sh <<'EOF'
set -eu
for product in agent cli server; do
    dir=dist/release/$product-v$VERSION
    mkdir -p "$dir"
    echo binary >"$dir/cscanner-$product-linux-amd64"
done
EOF
touch dist/release/agent-v9/cscanner-old dist/cscanner-agent_1.0.0_amd64.deb dist/image-id.txt
if PATH="$tmp/bin" VERSION=1.0.0 bash scripts/package-release.sh; then
    echo "missing packaging tools must fail the release" >&2
    exit 1
fi
test ! -e dist/image-id.txt
manifest=dist/release/SHA256SUMS
test "$(wc -l <"$manifest")" -eq 3
sha256sum --strict -c "$manifest"
test "$(grep -c -- '-v1.0.0/' "$manifest")" -eq 3
echo corrupt >>dist/release/agent-v1.0.0/cscanner-agent-linux-amd64
if sha256sum --strict -c "$manifest"; then
    echo "corrupt binary passed verification" >&2
    exit 1
fi
