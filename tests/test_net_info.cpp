// Checks clean_net_info.cpp against fixed text and against this computer.
// Built and run by tests/run.sh. Needs only Qt Core.
//
// SPDX-License-Identifier: GPL-2.0-or-later

#include "../src/clean_net_info.h"

#include <cstdio>

static int failures = 0;

static void check(const char *name, const QStringList &got, const QStringList &want)
{
    const bool ok = got == want;
    printf("%s  %s\n", ok ? "ok  " : "FAIL", name);
    if (!ok) {
        printf("      got  %s\n      want %s\n", qPrintable(got.join(" ")), qPrintable(want.join(" ")));
        failures++;
    }
}

int main()
{
    using namespace CleanNetInfo;

    check("IPv4 router", gatewaysV4(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"), { "10.0.2.2" });
    check("default route without a router", gatewaysV4("tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"), {});
    check("broken IPv4 table", gatewaysV4("eth0 00000000 zz 0003\neth0\n\n"), {});

    check("IPv6 router", gatewaysV6(
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
        "fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"
        "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"), { "fe80::1" });
    check("no IPv6 router", gatewaysV6(
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"), {});

    check("DNS servers", nameservers("# comment\nsearch lan\nnameserver 192.0.2.53\nnameserver\tfe80::1%eth0\noptions edns0\n"),
          { "192.0.2.53", "fe80::1" });
    check("empty DNS file", nameservers(""), {});

    printf("this computer: %s\n", qPrintable(describe()));
    printf("%d failed\n", failures);
    return failures ? 1 : 0;
}
