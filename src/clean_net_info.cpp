/* clean_net_info.cpp
 *
 * Clean View: Linux network details. See clean_net_info.h.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "clean_net_info.h"

#ifdef __linux__

#include <QFile>
#include <QList>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstring>

namespace {

QByteArray readFile(const char *path)
{
    QFile f(QString::fromLatin1(path));
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

QString addressText(int family, const void *address)
{
    char out[INET6_ADDRSTRLEN] = { 0 };
    return inet_ntop(family, address, out, sizeof out) ? QString::fromLatin1(out) : QString();
}

QString join(QStringList list)
{
    list.removeAll(QString());
    list.removeDuplicates();
    return list.join(QLatin1Char(','));
}

} // namespace

namespace CleanNetInfo {

QStringList gatewaysV4(const QByteArray &routeTable)
{
    // Iface  Destination  Gateway  Flags ...   (addresses are hex, in network byte order)
    const uint kViaGateway = 0x2; // RTF_GATEWAY
    QStringList out;
    for (const QByteArray &line : routeTable.split('\n')) {
        const QList<QByteArray> col = line.simplified().split(' ');
        if (col.size() < 4 || col.at(1) != "00000000") continue;
        bool gatewayOk = false, flagsOk = false;
        in_addr gateway;
        gateway.s_addr = col.at(2).toUInt(&gatewayOk, 16);
        const uint flags = col.at(3).toUInt(&flagsOk, 16);
        if (gatewayOk && flagsOk && (flags & kViaGateway)) out << addressText(AF_INET, &gateway);
    }
    return out;
}

QStringList gatewaysV6(const QByteArray &routeTable)
{
    // destination  prefix length  source  source length  next hop ...
    const QByteArray none(32, '0');
    QStringList out;
    for (const QByteArray &line : routeTable.split('\n')) {
        const QList<QByteArray> col = line.simplified().split(' ');
        if (col.size() < 5 || col.at(0) != none || col.at(1) != "00" || col.at(4) == none) continue;
        const QByteArray raw = QByteArray::fromHex(col.at(4));
        if (raw.size() != int(sizeof(in6_addr))) continue;
        in6_addr gateway;
        memcpy(&gateway, raw.constData(), sizeof gateway);
        out << addressText(AF_INET6, &gateway);
    }
    return out;
}

QStringList nameservers(const QByteArray &resolvConf)
{
    QStringList out;
    for (const QByteArray &line : resolvConf.split('\n')) {
        const QList<QByteArray> col = line.simplified().split(' ');
        if (col.size() < 2 || col.at(0) != "nameserver") continue;
        out << QString::fromLatin1(col.at(1)).section(QLatin1Char('%'), 0, 0); // fe80::1%eth0
    }
    return out;
}

QStringList localAddresses()
{
    QStringList out;
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) != 0) return out;
    for (const ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) continue;
        if (i->ifa_addr->sa_family == AF_INET) {
            out << addressText(AF_INET, &reinterpret_cast<const sockaddr_in *>(i->ifa_addr)->sin_addr);
        } else if (i->ifa_addr->sa_family == AF_INET6) {
            out << addressText(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(i->ifa_addr)->sin6_addr);
        }
    }
    freeifaddrs(list);
    return out;
}

QString describe()
{
    // systemd-resolved puts its own local address in /etc/resolv.conf and
    // keeps the real servers in the second file.
    const QStringList dns = nameservers(readFile("/etc/resolv.conf"))
                          + nameservers(readFile("/run/systemd/resolve/resolv.conf"));
    const QStringList gateways = gatewaysV4(readFile("/proc/net/route"))
                               + gatewaysV6(readFile("/proc/net/ipv6_route"));
    return QStringLiteral("ips=%1;gw=%2;dns=%3").arg(join(localAddresses()), join(gateways), join(dns));
}

} // namespace CleanNetInfo

#endif // __linux__
