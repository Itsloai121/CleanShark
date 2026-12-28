#!/bin/sh
# Check the installed package the way a user would meet it. Run as root in a
# throwaway Kali machine: it adds two users.
# Usage: tests/installed.sh OUTPUT_FOLDER
# Needs xvfb, openbox, xdotool, imagemagick, tesseract-ocr, iputils-ping and hostname.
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
# Two samples: one from another computer, one with the addresses of this machine.
own_ip=$(hostname -I | cut -d' ' -f1)
own_router=$(python3 -c 'import socket, struct
for line in open("/proc/net/route"):
    cells = line.split()
    if cells[1] == "00000000":
        print(socket.inet_ntoa(struct.pack("<L", int(cells[2], 16)))); break')
mkdir -p "$home/captures"
python3 "$here/make_sample.py" "$home/captures/sample.pcap"
python3 "$here/make_sample.py" "$home/captures/own.pcap" "$own_ip" "$own_router"
chown -R member "$home/captures"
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
# Runs inside the hidden screen: open a capture, look at packets, take pictures.
out=$1; name=$2; steps=$3
openbox &
cleanshark -r "$HOME/captures/$name.pcap" >"$out/$name.log" 2>&1 &
for _ in $(seq 60); do
    win=$(xdotool search --onlyvisible --name "$name.pcap" 2>/dev/null | head -n 1)
    [ -n "$win" ] && break
    sleep 1
done
[ -n "$win" ] || { echo "the window never opened" >&2; import -window root "$out/no-window.png"; exit 1; }
xdotool windowactivate --sync "$win" windowmove "$win" 0 0 windowsize "$win" 1400 860
sleep 3
xdotool mousemove 300 300 click 1 key ctrl+Home
n=1
for down in $steps; do
    [ "$down" -gt 0 ] && xdotool key --delay 60 --repeat "$down" Down
    sleep 1.5
    import -window root "$out/$name-$n.png"
    n=$((n + 1))
done
SESSION
chmod 755 "$out/session.sh"; chmod 777 "$out"

# look NAME STEPS [SETTING]: open NAME.pcap, move down by STEPS, read every picture.
look() {
    name=$1; steps=$2; shift 2
    as member QT_QPA_PLATFORM=xcb NO_AT_BRIDGE=1 "$@" \
        xvfb-run -a -s "-screen 0 1400x860x24" "$out/session.sh" "$out" "$name" "$steps" \
        || { cat "$out/$name.log" >&2; fail "the window test did not finish"; }
    if grep -iE 'lua.*(error|warn)|clean_view\.lua|differs from its fontinfo' "$out/$name.log" >&2; then
        fail "the program complained about the plugin or the font"
    fi
    for picture in "$out/$name"-*.png; do
        convert "$picture" -resize 200% -colorspace Gray -negate png:- | tesseract - - --psm 11 2>/dev/null
    done > "$out/$name.txt"
}
shows() {
    grep -qi "$2" "$out/$1.txt" || fail "\"$2\" is not on the screen ($1)"
    ok "the screen shows \"$2\" ($1)"
}

look sample "0 7 8 2 3" CLEANVIEW_ME="ips=192.168.1.10;gw=192.168.1.1;dns=192.168.1.1"
[ -d "$home/.config/wireshark/profiles/Clean View" ] || fail "the profile was not added"
ok "the Clean View profile was added"
for want in "Full details" "What happened" "shop.example.com" "password" "Your PC"; do shows sample "$want"; done

# Without any setting it has to find out by itself which computer this is.
look own "0 2"
shows own "Your PC"
shows own "your router"
