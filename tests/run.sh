#!/bin/sh
# Quick tests that need no compiled Wireshark: the plugin, the Linux network
# code and the scripts. Needs tshark, python3, g++, pkgconf, qt6-base-dev
# and shellcheck.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failed=0

check_scripts() {
    shellcheck -x -s sh packaging/*.sh packaging/cleanshark packaging/postinst tests/*.sh
}

check_network() {
    # shellcheck disable=SC2046
    g++ -std=c++17 -Wall -Wextra -Werror -fPIC src/clean_net_info.cpp tests/test_net_info.cpp \
        $(pkg-config --cflags --libs Qt6Core) -o "$tmp/net_info" && "$tmp/net_info"
}

check_plugin() {
    python3 tests/test_plugin.py tshark
}

# Run every part, even after one fails, so one run shows every problem.
for part in scripts network plugin; do
    echo "== $part"
    "check_$part" || { echo "FAILED: $part"; failed=1; }
done
exit $failed
