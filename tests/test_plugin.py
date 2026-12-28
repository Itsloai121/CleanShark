#!/usr/bin/env python3
"""Run the Clean View plugin in tshark on the sample capture and check it.

Usage: test_plugin.py [TSHARK] [--installed]
  --installed   the tshark already loads the plugin, so don't pass it again
"""

import csv
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(os.path.dirname(HERE), "plugin", "clean_view.lua")
BUTTONS = os.path.join(os.path.dirname(HERE), "profile", "Clean View", "dfilter_buttons")
sys.path.insert(0, HERE)
import make_sample  # noqa: E402

# packet number: (kind, text in the sentence, text in the alert, text in the problem)
EXPECTED = {
    1: ("Network upkeep", "asks the local network: who has", "", ""),
    3: ("Name lookup", "what is the address of shop.example.com?", "", ""),
    4: ("Name lookup", "shop.example.com is at 203.0.113.43", "", ""),
    5: ("Connection", "wants to open a connection", "", ""),
    8: ("Encrypted", "starts a secure (encrypted) connection to shop.example.com", "", ""),
    10: ("Encrypted", "contents are hidden by encryption", "", ""),
    12: ("Name lookup", "DNS answer: old.example.com", "", "DNS lookup failed"),
    16: ("Unencrypted web", "www.example.com for GET /news", "", ""),
    17: ("Unencrypted web", "replies: 200 OK", "", ""),
    18: ("Unencrypted web", "POST /login", "password was sent without encryption", ""),
    19: ("Network upkeep", "pings", "", ""),
    21: ("Connection", "port 4444", "risky port", ""),
    22: ("Connection", "resets the connection", "", "Connection reset"),
}
FIELDS = ["frame.number", "cleanview.kind", "cleanview.what", "cleanview.alert",
          "cleanview.problem", "cleanview.noise", "cleanview.src_name", "cleanview.card"]


def main():
    args = [a for a in sys.argv[1:] if a != "--installed"]
    installed = "--installed" in sys.argv
    tshark = args[0] if args else "tshark"
    if not installed and hasattr(os, "geteuid") and os.geteuid() == 0:
        print("Run this as a normal user: Wireshark ignores plugin scripts from root.")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        sample = os.path.join(tmp, "sample.pcap")
        make_sample.main(sample)
        env = dict(os.environ, CLEANVIEW_ME="ips=192.168.1.10;gw=192.168.1.1;dns=192.168.1.1",
                   WIRESHARK_CONFIG_DIR=os.path.join(tmp, "config"))
        cmd = [tshark, "-r", sample, "-T", "fields", "-E", "separator=/t"]
        if not installed:
            env["WIRESHARK_PLUGIN_DIR"] = tmp        # ignore any copy that is already installed
            cmd += ["-X", "lua_script:" + PLUGIN]
        for f in FIELDS:
            cmd += ["-e", f]
        run = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8")
        shown = {}
        with open(BUTTONS, encoding="utf-8", newline="") as f:
            for _, label, expression, _ in csv.reader(f):
                got = subprocess.run(cmd[:cmd.index("-e")] + ["-e", "frame.number", "-Y", expression],
                                     env=env, capture_output=True, text=True, encoding="utf-8")
                shown[label] = [int(n) for n in got.stdout.split()] if got.returncode == 0 else got.stderr
    if run.returncode or "Lua" in run.stderr:
        print(run.stderr)
        return 1
    rows = {}
    for line in run.stdout.splitlines():
        cells = line.split("\t")
        if cells[0].isdigit():
            rows[int(cells[0])] = dict(zip(FIELDS, cells))

    failed = 0
    noise = [n for n, row in rows.items() if row["cleanview.noise"]]
    for label, want in (("Hide noise", [n for n in rows if n not in noise]),
                        ("Security alerts", [n for n, row in rows.items() if row["cleanview.alert"]]),
                        ("Problems", [n for n, row in rows.items() if row["cleanview.problem"]])):
        good = shown.get(label) == want and 0 < len(want) < len(rows)
        print("%s button %-16s shows packets %s" % ("ok  " if good else "FAIL", label, shown.get(label)))
        failed += not good
    total = len(make_sample.packets())
    if len(rows) != total:
        print("FAIL  expected %d packets, got %d" % (total, len(rows)))
        failed += 1
    for number, row in rows.items():
        why = []
        try:
            card = json.loads(row["cleanview.card"])
            if card["no"] != number:
                why.append("card is for packet %s" % card["no"])
        except (ValueError, KeyError) as e:
            why.append("card is not valid JSON: %s" % e)
        kind, what, alert, problem = EXPECTED.get(number, (None, "", "", ""))
        if kind and row["cleanview.kind"] != kind:
            why.append("kind is %r, not %r" % (row["cleanview.kind"], kind))
        for field, want in (("cleanview.what", what), ("cleanview.alert", alert),
                            ("cleanview.problem", problem)):
            if want not in row[field]:
                why.append("%s is %r, without %r" % (field, row[field], want))
            if kind and not want and field != "cleanview.what" and row[field]:
                why.append("unexpected %s: %r" % (field, row[field]))
        print("%s  %2d  %-16s %s" % ("FAIL" if why else "ok  ", number, row["cleanview.kind"],
                                     row["cleanview.what"]))
        for w in why:
            print("          " + w)
        failed += bool(why)
    if rows.get(1, {}).get("cleanview.src_name") != "Your PC":
        print("FAIL  this computer is not called 'Your PC'")
        failed += 1
    print("%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
