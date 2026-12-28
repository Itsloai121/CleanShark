#!/bin/sh
# Quick tests that need no compiled Wireshark: the plugin, the Linux network
# code and the scripts. Needs tshark, python3, g++, pkgconf, qt6-base-dev
# and shellcheck. Run it as a normal user: Wireshark ignores scripts from root.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failed=0

# Every part runs, even after one fails, so one run shows every problem.
echo "== scripts"
shellcheck -x -s sh packaging/*.sh packaging/cleanshark packaging/postinst tests/*.sh || failed=1

echo "== Linux network details"
# Qt's own headers count as system files, so their warnings are not ours.
# shellcheck disable=SC2046
g++ -std=c++17 -Wall -Wextra -Werror -fPIC src/clean_net_info.cpp tests/test_net_info.cpp \
    $(pkg-config --cflags Qt6Core | sed 's/-I/-isystem /g') $(pkg-config --libs Qt6Core) \
    -o "$tmp/net_info" && "$tmp/net_info" || failed=1

echo "== Clean View plugin"
python3 tests/test_plugin.py tshark || failed=1

exit $failed
