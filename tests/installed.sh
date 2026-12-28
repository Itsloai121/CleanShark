#!/bin/sh
# Check the installed package the way a user would meet it. Run as root in a
# throwaway Kali machine: it adds two users.
# Usage: tests/installed.sh OUTPUT_FOLDER
# Needs xvfb, openbox, xdotool, imagemagick, tesseract-ocr and iputils-ping.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
app=/opt/cleanshark/bin
fail() { echo "FAIL  $*" >&2; exit 1; }
ok() { echo "ok    $*"; }

useradd -m -s /bin/sh -G wireshark member
useradd -m -s /bin/sh outsider
home_of() { getent passwd "$1" | cut -d: -f6; }
home=$(home_of member)
python3 "$here/make_sample.py" "$home/sample.pcap"
chown member "$home/sample.pcap"
as() { user=$1; shift; runuser -u "$user" -- env HOME="$(home_of "$user")" "$@"; }

if ldd $app/wireshark $app/dumpcap | grep -q 'not found'; then fail "a library is missing"; fi
ok "every library is found"

as member $app/wireshark --version | head -n 1 | grep -- '-CleanView' || fail "wrong version"

ping -i 0.2 -c 30 127.0.0.1 >/dev/null &
as member $app/dumpcap -q -i lo -c 3 -w "$home/live.pcapng" 2>/dev/null || fail "a member can't capture"
[ -s "$home/live.pcapng" ] || fail "the live capture is empty"
ok "a member of the wireshark group can capture"
if as outsider $app/dumpcap -D >/dev/null 2>&1; then fail "anyone can capture"; fi
ok "other users can't capture"

cat > "$out/session.sh" <<'SESSION'
#!/bin/sh
# Runs inside the hidden screen: open the capture and take pictures.
out=$1
openbox &
cleanshark -r "$HOME/sample.pcap" >"$out/app.log" 2>&1 &
for _ in $(seq 60); do
    win=$(xdotool search --onlyvisible --name 'sample.pcap' 2>/dev/null | head -n 1)
    [ -n "$win" ] && break
    sleep 1
done
[ -n "$win" ] || { echo "the window never opened" >&2; import -window root "$out/no-window.png"; exit 1; }
xdotool windowactivate --sync "$win" windowmove "$win" 0 0 windowsize "$win" 1400 860
sleep 3
xdotool mousemove 300 300 click 1 key ctrl+Home
n=1
for down in 0 7 8 2 3; do
    [ "$down" -gt 0 ] && xdotool key --delay 60 --repeat "$down" Down
    sleep 1.5
    import -window root "$out/screen-$n.png"
    n=$((n + 1))
done
SESSION
chmod 755 "$out/session.sh"; chmod 777 "$out"
as member QT_QPA_PLATFORM=xcb NO_AT_BRIDGE=1 xvfb-run -a -s "-screen 0 1400x860x24" "$out/session.sh" "$out" \
    || { cat "$out/app.log" >&2; fail "the window test did not finish"; }
[ -d "$home/.config/wireshark/profiles/Clean View" ] || fail "the profile was not added"
ok "the Clean View profile was added"

# Read the words on the pictures: the card has to explain the packets.
for i in 1 2 3 4 5; do
    convert "$out/screen-$i.png" -resize 200% -colorspace Gray -negate png:- \
        | tesseract - - --psm 11 2>/dev/null
done > "$out/words.txt"
for want in "Full details" "What happened" "shop.example.com" "password"; do
    grep -qi "$want" "$out/words.txt" || fail "\"$want\" is not on the screen"
    ok "the screen shows \"$want\""
done
