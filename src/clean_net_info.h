/** @file
 *
 * Clean View: finds this computer's own addresses, its router and its DNS
 * servers on Linux, so packets can say "Your PC" and "Your router".
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef CLEAN_NET_INFO_H
#define CLEAN_NET_INFO_H

#ifdef __linux__

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace CleanNetInfo {

/** Default routers listed in the text of /proc/net/route. */
QStringList gatewaysV4(const QByteArray &routeTable);

/** Default routers listed in the text of /proc/net/ipv6_route. */
QStringList gatewaysV6(const QByteArray &routeTable);

/** DNS servers listed in the text of a resolv.conf file. */
QStringList nameservers(const QByteArray &resolvConf);

/** Addresses of every interface that is up, without loopback. */
QStringList localAddresses();

/** Everything above for this computer, as "ips=a,b;gw=c;dns=d". */
QString describe();

} // namespace CleanNetInfo

#endif // __linux__

#endif // CLEAN_NET_INFO_H
