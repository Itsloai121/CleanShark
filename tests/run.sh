#!/bin/sh
# Quick tests that need no compiled Wireshark: the plugin, the Linux network
# code and the scripts. Needs tshark, python3, g++, pkgconf, qt6-base-dev
# and shellcheck.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "== scripts"
shellcheck -s sh packaging/*.sh packaging/cleanshark packaging/postinst tests/*.sh

echo "== Linux network details"
# shellcheck disable=SC2046
g++ -std=c++17 -Wall -Wextra -Werror -fPIC src/clean_net_info.cpp tests/test_net_info.cpp \
    $(pkg-config --cflags --libs Qt6Core) -o "$tmp/net_info"
"$tmp/net_info"

echo "== Clean View plugin"
python3 tests/test_plugin.py tshark
