#!/bin/sh
# Download the Wireshark source, check it, and add the Clean View changes.
# Usage: packaging/get-source.sh [FOLDER]     (default: build/wireshark)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/versions.env"
src=${1:-$root/build/wireshark}

if [ -e "$src" ]; then
    echo "$src already exists. Remove it first to start again." >&2
    exit 1
fi
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "v$WIRESHARK_VERSION" \
    https://gitlab.com/wireshark/wireshark.git "$src"
got=$(git -C "$src" rev-parse HEAD)
if [ "$got" != "$WIRESHARK_COMMIT" ]; then
    echo "Wrong source: v$WIRESHARK_VERSION is commit $got, expected $WIRESHARK_COMMIT." >&2
    exit 1
fi
git -C "$src" apply "$root/patches/clean-view.patch"
cp "$root"/src/*.cpp "$root"/src/*.h "$src/ui/qt/"
echo "Wireshark $WIRESHARK_VERSION with Clean View is in $src"
