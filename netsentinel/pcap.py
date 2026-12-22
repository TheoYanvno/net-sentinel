"""Reading packet captures with nothing to install: classic .pcap (either byte order, micro- or nanosecond) and
.pcapng, from Ethernet (with VLAN tags), raw IP, Linux "any" (SLL) and loopback links. IPv4 and IPv6, with TCP,
UDP and ICMP headers. Payloads are never kept: only addresses, ports, flags and sizes.

Also writes classic .pcap files, which the practice lab uses to make safe sample captures.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

TCP_FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: str          # tcp, udp, icmp, other
    sport: int = 0
    dport: int = 0
    flags: str = ""     # TCP flags present, e.g. "SA"
    length: int = 0     # bytes on the wire


class CaptureError(ValueError):
    pass


def _ip_layer(data: bytes, ts: float, wire: int) -> Packet | None:
    if not data:
        return None
    version = data[0] >> 4
    if version == 4 and len(data) >= 20:
        ihl = (data[0] & 0x0F) * 4
        proto = data[9]
        frag = struct.unpack("!H", data[6:8])[0] & 0x1FFF
        src, dst = str(ipaddress.IPv4Address(data[12:16])), str(ipaddress.IPv4Address(data[16:20]))
        rest = data[ihl:] if frag == 0 else b""
    elif version == 6 and len(data) >= 40:
        proto = data[6]
        src, dst = str(ipaddress.IPv6Address(data[8:24])), str(ipaddress.IPv6Address(data[24:40]))
        rest = data[40:]
        for _ in range(8):  # skip extension headers: hop-by-hop, routing, destination options
            if proto in (0, 43, 60) and len(rest) >= 8:
                proto, rest = rest[0], rest[(rest[1] + 1) * 8:]
            elif proto == 44 and len(rest) >= 8:  # a fragment: ports only in the first one
                first = (struct.unpack("!H", rest[2:4])[0] >> 3) == 0
                proto, rest = rest[0], rest[8:] if first else b""
            else:
                break
    else:
        return None
    p = Packet(ts, src, dst, "other", length=wire)
    if proto == 6 and len(rest) >= 14:
        p.proto = "tcp"
        p.sport, p.dport = struct.unpack("!HH", rest[:4])
        p.flags = "".join(k for k, bit in TCP_FLAGS.items() if rest[13] & bit)
    elif proto == 17 and len(rest) >= 4:
        p.proto = "udp"
        p.sport, p.dport = struct.unpack("!HH", rest[:4])
    elif proto in (1, 58):
        p.proto = "icmp"
    return p


def _link(linktype: int, data: bytes) -> bytes | None:
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            return None
        etype, off = struct.unpack("!H", data[12:14])[0], 14
        while etype in (0x8100, 0x88A8) and len(data) >= off + 4:  # VLAN tags
            etype, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
        return data[off:] if etype in (0x0800, 0x86DD) else None
    if linktype in (101, 12, 14, 228, 229):  # raw IP
        return data
    if linktype == 113:  # Linux cooked (SLL)
        return data[16:] if len(data) >= 16 and struct.unpack("!H", data[14:16])[0] in (0x0800, 0x86DD) else None
    if linktype == 276:  # Linux cooked v2
        return data[20:] if len(data) >= 20 and struct.unpack("!H", data[0:2])[0] in (0x0800, 0x86DD) else None
    if linktype in (0, 108):  # BSD loopback: a 4-byte address family
        return data[4:]
    return None


def _classic(f: BinaryIO, head: bytes) -> Iterator[Packet]:
    magic = head[:4]
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}[magic]
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = f.read(20)
    if len(rest) < 20:
        raise CaptureError("the capture's header is cut short")
    linktype = struct.unpack(order + "I", rest[16:20])[0] & 0x0FFFFFFF
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl, orig = struct.unpack(order + "IIII", rec)
        if incl > 262144 * 4:
            raise CaptureError("a packet record is corrupt (impossible length)")
        data = f.read(incl)
        if len(data) < incl:
            return  # a capture that was cut off mid-packet: keep what was read
        ip = _link(linktype, data)
        if ip is not None and (p := _ip_layer(ip, sec + frac / (1e9 if nano else 1e6), orig)):
            yield p


def _pcapng(f: BinaryIO, head: bytes) -> Iterator[Packet]:
    data = head + f.read()
    pos, order, links = 0, "<", []
    while pos + 12 <= len(data):
        btype = struct.unpack("<I", data[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:  # section header: its byte-order magic decides the rest
            order = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        blen = struct.unpack(order + "I", data[pos + 4:pos + 8])[0]
        if blen < 12 or pos + blen > len(data):
            return
        body = data[pos + 8:pos + blen - 4]
        btype = struct.unpack(order + "I", data[pos:pos + 4])[0]
        if btype == 1 and len(body) >= 8:  # interface description
            linktype = struct.unpack(order + "H", body[:2])[0]
            resol = 1e-6
            opt = 8
            while opt + 4 <= len(body):  # if_tsresol option
                code, olen = struct.unpack(order + "HH", body[opt:opt + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = body[opt + 4]
                    resol = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                opt += 4 + olen + (-olen % 4)
            links.append((linktype, resol))
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            iface, hi, lo, incl, orig = struct.unpack(order + "IIIII", body[:20])
            if iface < len(links):
                linktype, resol = links[iface]
                ip = _link(linktype, body[20:20 + incl])
                if ip is not None and (p := _ip_layer(ip, ((hi << 32) | lo) * resol, orig)):
                    yield p
        elif btype == 3 and len(body) >= 4 and links:  # simple packet
            orig = struct.unpack(order + "I", body[:4])[0]
            ip = _link(links[0][0], body[4:4 + orig])
            if ip is not None and (p := _ip_layer(ip, 0.0, orig)):
                yield p
        pos += blen


def read(path: str | Path) -> Iterator[Packet]:
    """Every IP packet in a capture, in file order."""
    with open(path, "rb") as f:
        head = f.read(4)
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            yield from _classic(f, head)
        elif head == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(f, head)
        else:
            raise CaptureError("not a packet capture (.pcap or .pcapng)")


# ---------- writing (for the practice lab and the tests) ----------
def build(p: Packet, payload: int = 0) -> bytes:
    """An Ethernet frame for a Packet (IPv4 or IPv6), with `payload` zero bytes after the header."""
    v6 = ":" in p.src
    num = {"tcp": 6, "udp": 17, "icmp": 58 if v6 else 1}.get(p.proto, 255)
    if p.proto == "tcp":
        flags = sum(TCP_FLAGS[c] for c in p.flags)
        l4 = struct.pack("!HHIIBBHHH", p.sport, p.dport, 1, 0, 5 << 4, flags, 65535, 0, 0)
    elif p.proto == "udp":
        l4 = struct.pack("!HHHH", p.sport, p.dport, 8 + payload, 0)
    else:
        l4 = struct.pack("!BBHI", 8, 0, 0, 0)
    l4 += b"\0" * payload
    if v6:
        ip = struct.pack("!IHBB", 6 << 28, len(l4), num, 64) + ipaddress.IPv6Address(p.src).packed + ipaddress.IPv6Address(p.dst).packed
        etype = 0x86DD
    else:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(l4), 0, 0x4000, 64, num, 0) + ipaddress.IPv4Address(p.src).packed + ipaddress.IPv4Address(p.dst).packed
        etype = 0x0800
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01" + struct.pack("!H", etype) + ip + l4


def write(path: str | Path, packets: list[tuple[Packet, int]]) -> None:
    """A classic little-endian .pcap of (packet, payload bytes) pairs."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for p, payload in packets:
            frame = build(p, payload)
            sec = int(p.ts)
            f.write(struct.pack("<IIII", sec, int(round((p.ts - sec) * 1e6)), len(frame), len(frame)))
            f.write(frame)
