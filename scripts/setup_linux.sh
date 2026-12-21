#!/usr/bin/env bash
# Install the same community compiler build as rattle-web, never over a source build.
set -euo pipefail
cd "$(dirname "$0")/.."
source toolchain/pin.env
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Requires x86-64 Linux' >&2; exit 1; }
if [[ ! -e .rattle ]]; then
    checkout=$(mktemp -d .rattle.XXXXXXXX)
    trap 'rm -rf "$checkout"' EXIT
    git init -q "$checkout"
    git -C "$checkout" fetch --depth=1 "$RATTLE_REPO" "$RATTLE_REV"
    git -C "$checkout" checkout -q --detach "$RATTLE_REV"
    mv -T "$checkout" .rattle
    trap - EXIT
fi
[[ $(git -C .rattle rev-parse HEAD) == "$RATTLE_REV" ]] || { echo 'Wrong .rattle revision' >&2; exit 1; }
mkdir -p build/downloads .rattle/rattle/build
fetch() {
    if [[ ! -f $2 ]]; then
        curl --retry 3 -fsSL "$1" -o "$2.tmp"
        echo "$3  $2.tmp" | sha256sum -c -
        mv "$2.tmp" "$2"
    fi
    echo "$3  $2" | sha256sum -c -
}
version=$(cat .rattle/rattle/.bazelversion)
fetch "https://releases.bazel.build/$version/release/bazel-$version-linux-x86_64" build/downloads/bazel "$BAZEL_SHA"
chmod +x build/downloads/bazel
compiler=.rattle/rattle/build/rattle
if [[ ! -e $compiler ]]; then
    fetch "https://github.com/suryarajendhran/rattle-builds/releases/download/rattle-${RATTLE_REV:0:9}/rattle-x86_64-unknown-linux-musl.tar.gz" build/downloads/compiler.tgz "$RATTLE_ARCHIVE_SHA"
    tar -xOf build/downloads/compiler.tgz rattle-x86_64-unknown-linux-musl/rattle > "$compiler.tmp"
    echo "$RATTLE_BINARY_SHA  $compiler.tmp" | sha256sum -c -
    install -m755 "$compiler.tmp" "$compiler"
    rm "$compiler.tmp"
fi
echo "$RATTLE_BINARY_SHA  $compiler" | sha256sum -c -
