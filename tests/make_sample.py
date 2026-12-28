#!/usr/bin/env python3
"""Write a small made-up capture that shows what Clean View explains.

Usage: make_sample.py OUT.pcap

Every address is reserved for documentation or home networks, and every name
ends in example.com, so nothing here belongs to a real person or computer.
"""

import struct
import sys

PC, ROUTER = "192.168.1.10", "192.168.1.1"
SECURE, WEB, ODD = "203.0.113.43", "203.0.113.80", "198.51.100.66"
PC_MAC, ROUTER_MAC = bytes.fromhex("020000000010"), bytes.fromhex("020000000001")

SYN, RST, PSH, ACK = 2, 4, 8, 16


def ip4(text):
    return bytes(int(p) for p in text.split("."))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(src, kind, payload):
    from_pc = src == PC
    macs = ROUTER_MAC + PC_MAC if from_pc else PC_MAC + ROUTER_MAC
    return macs + struct.pack("!H", kind) + payload


def ip(src, dst, proto, payload):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0,
                       ip4(src), ip4(dst))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return ethernet(src, 0x0800, head + payload)


def transport_checksum(src, dst, proto, segment):
    return checksum(ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, len(segment)) + segment)


def udp(src, sport, dst, dport, data):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    seg = seg[:6] + struct.pack("!H", transport_checksum(src, dst, 17, seg)) + seg[8:]
    return ip(src, dst, 17, seg)


def tcp(src, sport, dst, dport, seq, ack, flags, data=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    seg = seg[:16] + struct.pack("!H", transport_checksum(src, dst, 6, seg)) + seg[18:]
    return ip(src, dst, 6, seg)


def arp(op, src, src_mac, dst, dst_mac):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + src_mac + ip4(src) + dst_mac + ip4(dst)
    return ethernet(src, 0x0806, body)


def ping(src, dst, kind):
    body = struct.pack("!BBHHH", kind, 0, 0, 7, 1) + b"abcdefghijklmnopqrstuvwx"
    body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
    return ip(src, dst, 1, body)


def dns(number, name, answer=None, rcode=0, reply=False):
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    flags = 0x8180 | rcode if reply else 0x0100
    out = struct.pack("!HHHHHH", number, flags, 1, 1 if answer else 0, 0, 0)
    out += question + struct.pack("!HH", 1, 1)
    if answer:
        out += struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + ip4(answer)
    return out


def client_hello(name):
    def ext(kind, data):
        return struct.pack("!HH", kind, len(data)) + data

    host = name.encode()
    exts = ext(0, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
    exts += ext(43, b"\x04\x03\x04\x03\x03")             # TLS 1.3 and 1.2
    exts += ext(10, b"\x00\x02\x00\x1d")                 # x25519
    exts += ext(13, b"\x00\x02\x08\x04")
    body = b"\x03\x03" + bytes(range(32)) + b"\0" + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hello = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello


def handshake(server, sport, dport):
    return [tcp(PC, sport, server, dport, 1000, 0, SYN),
            tcp(server, dport, PC, sport, 5000, 1001, SYN | ACK),
            tcp(PC, sport, server, dport, 1001, 5001, ACK)]


def packets():
    hello = client_hello("shop.example.com")
    secret = b"\x17\x03\x03\x01\x00" + bytes((i * 73 + 41) % 256 for i in range(256))
    get = b"GET /news HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: DemoBrowser\r\n\r\n"
    page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
    form = b"user=demo&password=not-a-real-one"
    post = (b"POST /login HTTP/1.1\r\nHost: www.example.com\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: %d\r\n\r\n" % len(form)) + form
    return ([
        arp(1, PC, PC_MAC, ROUTER, bytes(6)),
        arp(2, ROUTER, ROUTER_MAC, PC, PC_MAC),
        udp(PC, 50001, ROUTER, 53, dns(1, "shop.example.com")),
        udp(ROUTER, 53, PC, 50001, dns(1, "shop.example.com", SECURE, reply=True)),
    ] + handshake(SECURE, 51000, 443) + [
        tcp(PC, 51000, SECURE, 443, 1001, 5001, PSH | ACK, hello),
        tcp(SECURE, 443, PC, 51000, 5001, 1001 + len(hello), ACK),
        tcp(SECURE, 443, PC, 51000, 5001, 1001 + len(hello), PSH | ACK, secret),
        udp(PC, 50002, ROUTER, 53, dns(2, "old.example.com")),
        udp(ROUTER, 53, PC, 50002, dns(2, "old.example.com", rcode=3, reply=True)),
    ] + handshake(WEB, 51001, 80) + [
        tcp(PC, 51001, WEB, 80, 1001, 5001, PSH | ACK, get),
        tcp(WEB, 80, PC, 51001, 5001, 1001 + len(get), PSH | ACK, page),
        tcp(PC, 51001, WEB, 80, 1001 + len(get), 5001 + len(page), PSH | ACK, post),
        ping(PC, ROUTER, 8),
        ping(ROUTER, PC, 0),
        tcp(PC, 51002, ODD, 4444, 1000, 0, SYN),
        tcp(ODD, 4444, PC, 51002, 0, 1001, RST | ACK),
    ])


def main(path, pc=PC, router=ROUTER):
    global PC, ROUTER
    PC, ROUTER = pc, router
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, data in enumerate(packets()):
            when = 1767225600 * 1000000 + i * 180000     # 1 January 2026
            f.write(struct.pack("<IIII", when // 1000000, when % 1000000, len(data), len(data)))
            f.write(data)


if __name__ == "__main__":
    main(*sys.argv[1:])      # FILE [PC_ADDRESS ROUTER_ADDRESS]
