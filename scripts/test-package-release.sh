#!/usr/bin/env bash
# Exercise the manifest logic in isolation, without invoking host package tools.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"/{scripts,bin,dist/release/agent-v9}
cp scripts/package-release.sh "$tmp/scripts/"
cd "$tmp"
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        # Git Bash cannot use symlinks here without extra privileges, and copied
        # binaries cannot find the MSYS runtime when PATH holds only this folder.
        # Wrapper scripts keep PATH limited to the listed tools and call the real
        # executable by absolute path, so they start through /usr/bin/bash.
        for tool in bash dirname mkdir rm mktemp sha256sum mv wc; do
            target=$(command -v "$tool")
            printf '#!/usr/bin/bash\nexec "%s" "$@"\n' "$target" >"bin/$tool"
            chmod +x "bin/$tool"
        done
        ;;
    *)
        for tool in bash dirname mkdir rm mktemp sha256sum mv wc; do
            ln -s "$(command -v "$tool")" "bin/$tool"
        done
        ;;
esac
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
