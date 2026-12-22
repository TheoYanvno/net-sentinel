"""Turning packets into flows: one conversation between two endpoints on one protocol and port pair, in both
directions, split after two minutes of silence. Each flow knows who started it and how a TCP connection went:
established, closed, half-open (answered, but the starter never
finished the handshake), rejected (the other side answered with a reset) or unanswered (no reply to the SYN)."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable

from .pcap import Packet

IDLE = 120.0


@dataclass
class Flow:
    proto: str
    src: str            # who started it
    sport: int
    dst: str
    dport: int
    start: float
    end: float
    packets: int = 0
    bytes_out: int = 0  # from src to dst
    bytes_in: int = 0
    syn: bool = False
    synack: bool = False
    ack_after: bool = False
    rst_from_dst: bool = False
    fin: bool = False
    minutes: dict = field(default_factory=dict)  # minute -> bytes, for spike detection

    @property
    def bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    @property
    def state(self) -> str:
        if self.proto != "tcp":
            return self.proto
        if self.synack and self.ack_after:
            return "closed" if self.fin else "established"
        if self.synack:
            return "half-open"  # the other side answered but the starter never finished: typical of a SYN scan
        if self.rst_from_dst:
            return "rejected"
        if self.syn and not self.synack:
            return "unanswered"
        return "partial"  # the capture started mid-conversation

    @property
    def failed(self) -> bool:
        return self.state in ("rejected", "unanswered")

    def as_dict(self) -> dict:
        return {"proto": self.proto, "src": self.src, "sport": self.sport, "dst": self.dst, "dport": self.dport, "start": self.start, "end": self.end,
                "packets": self.packets, "bytesOut": self.bytes_out, "bytesIn": self.bytes_in, "state": self.state}


# Inside networks: private ranges (RFC 1918 and IPv6 unique-local), loopback and link-local. Python's is_private also
# counts the documentation ranges, which the lab uses for the outside world, so the list is spelled out.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
                                              "::1/128", "fc00::/7", "fe80::/10")]


def is_internal(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return any(a in n for n in INTERNAL if n.version == a.version)


def build(packets: Iterable[Packet], idle: float = IDLE) -> list[Flow]:
    open_: dict[tuple, Flow] = {}
    done: list[Flow] = []
    for p in packets:
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (p.proto,) + tuple(sorted([a, b]))
        f = open_.get(key)
        if f and p.ts - f.end > idle:
            done.append(f)
            f = None
        if f is None:
            # A SYN-ACK seen first means the other side started it.
            if p.proto == "tcp" and "S" in p.flags and "A" in p.flags:
                f = Flow(p.proto, p.dst, p.dport, p.src, p.sport, p.ts, p.ts)
            else:
                f = Flow(p.proto, p.src, p.sport, p.dst, p.dport, p.ts, p.ts)
            open_[key] = f
        forward = (p.src, p.sport) == (f.src, f.sport)
        f.end = max(f.end, p.ts)
        f.packets += 1
        if forward:
            f.bytes_out += p.length
        else:
            f.bytes_in += p.length
        minute = int(p.ts // 60) * 60
        f.minutes[minute] = f.minutes.get(minute, 0) + p.length
        if p.proto == "tcp":
            if forward and p.flags == "S" or (forward and "S" in p.flags and "A" not in p.flags):
                f.syn = True
            elif not forward and "S" in p.flags and "A" in p.flags:
                f.synack = True
            elif forward and "A" in p.flags and f.synack:
                f.ack_after = True
            if not forward and "R" in p.flags and not f.synack:
                f.rst_from_dst = True
            if "F" in p.flags:
                f.fin = True
    return sorted(done + list(open_.values()), key=lambda f: f.start)
