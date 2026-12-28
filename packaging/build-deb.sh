#!/bin/sh
# Compile Wireshark with Clean View and put it in one Debian package.
# Run it on Kali after installing packaging/build-deps.txt and running
# packaging/get-source.sh. The result is dist/cleanshark_*.deb.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/versions.env"
src=$root/build/wireshark
out=$root/build/cmake
stage=$root/build/deb/cleanshark
prefix=/opt/cleanshark
version=$WIRESHARK_VERSION-$CLEANSHARK_REVISION
arch=$(dpkg --print-architecture)

# Build only the window and the capture helper. Kali's own packages already
# have the command-line tools.
off=""
for tool in tshark rawshark text2pcap mergecap reordercap editcap capinfos captype randpkt \
            dftest dcerpcidl2wrs androiddump sshdump ciscodump dpauxmon randpktdump wifidump \
            udpdump sharkd mmdbresolve; do
    off="$off -DBUILD_$tool=OFF"
done

export WIRESHARK_VERSION_EXTRA=-CleanView
# dumpcap gets network permissions, and Linux then ignores library paths that
# are relative to the program. That is why ENABLE_RPATH_ORIGIN is off.
# shellcheck disable=SC2086
cmake -G Ninja -S "$src" -B "$out" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=$prefix \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_EXE_LINKER_FLAGS="-Wl,-z,relro,-z,now" \
    -DENABLE_RPATH_ORIGIN=OFF \
    -DENABLE_CCACHE=ON \
    $off
cmake --build "$out"

rm -rf "$root/build/deb"
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/applications" \
         "$stage/usr/share/icons/hicolor/scalable/apps" "$stage/usr/share/doc/cleanshark"
DESTDIR=$stage cmake --install "$out" --strip >/dev/null

# Leave out what only developers or Kali's own Wireshark need.
rm -rf "$stage$prefix/include" "$stage$prefix/lib/pkgconfig" "$stage$prefix/lib/cmake" \
       "$stage$prefix/lib/wireshark/cmake" "$stage$prefix/share/man" "$stage$prefix/share/doc" \
       "$stage$prefix/share/applications" "$stage$prefix/share/icons" \
       "$stage$prefix/share/metainfo" "$stage$prefix/share/mime"

install -m 644 "$root/plugin/clean_view.lua" "$stage$prefix/lib/wireshark/plugins/clean_view.lua"
mkdir -p "$stage$prefix/share/wireshark/profiles/Clean View"
install -m 644 "$root/profile/Clean View"/* "$stage$prefix/share/wireshark/profiles/Clean View/"
install -m 755 "$root/packaging/cleanshark" "$stage/usr/bin/cleanshark"
install -m 644 "$root/packaging/cleanshark.desktop" "$stage/usr/share/applications/"
install -m 644 "$root/packaging/cleanshark.svg" "$stage/usr/share/icons/hicolor/scalable/apps/"
install -m 644 "$root/packaging/copyright" "$stage/usr/share/doc/cleanshark/copyright"
install -m 755 "$root/packaging/postinst" "$stage/DEBIAN/postinst"

# Let Debian's own tool work out which libraries the programs need.
work=$root/build/deb/shlibs
mkdir -p "$work/debian"
printf 'Source: cleanshark\n\nPackage: cleanshark\nArchitecture: any\nDescription: x\n' > "$work/debian/control"
find "$stage$prefix" -type f \( -perm -u+x -o -name '*.so*' \) | while read -r f; do
    if head -c 4 "$f" | grep -q ELF; then echo "$f"; fi
done > "$work/elf-files"
libs=$(cd "$work" && xargs -d '\n' dpkg-shlibdeps -O --ignore-missing-info \
    -l"$stage$prefix/lib" < elf-files | sed -n 's/^shlibs:Depends=//p')
[ -n "$libs" ] || { echo "No library dependencies found: something is wrong." >&2; exit 1; }

cat > "$stage/DEBIAN/control" <<CONTROL
Package: cleanshark
Version: $version
Architecture: $arch
Maintainer: Itsloai121 <192456436+Itsloai121@users.noreply.github.com>
Installed-Size: $(du -sk "$stage" | cut -f1)
Depends: $libs, libcap2-bin, adduser, qt6-qpa-plugins, qt6-svg-plugins, fonts-dejavu-core
Recommends: libqt6multimedia6
Section: net
Priority: optional
Homepage: https://github.com/Itsloai121/CleanShark
Description: Wireshark with a plain-language view of every packet
 CleanShark is an unofficial build of Wireshark that explains each packet in
 one plain sentence and warns about risky traffic. It lives in /opt/cleanshark,
 next to the normal Wireshark, which it does not change.
CONTROL

mkdir -p "$root/dist"
dpkg-deb --root-owner-group --build "$stage" "$root/dist/cleanshark_${version}_${arch}.deb"
