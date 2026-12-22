"""A safe practice lab: made-up captures and logs with ordinary traffic and the attacks NetSentinel looks for, so
it can be tried and tested without touching a real network. Addresses come from the private and documentation
ranges, which aren't anyone's real machines."""
from __future__ import annotations

import json
import random
from pathlib import Path

from .pcap import Packet, write

START = 1797757200.0  # 2026-12-20 09:00 UTC


def _tcp(out: list, t: float, src: str, sport: int, dst: str, dport: int, data_out: int = 0, data_in: int = 0, mss: int = 1400) -> float:
    """A complete TCP conversation: handshake, data both ways, and a close."""
    out += [(Packet(t, src, dst, "tcp", sport, dport, "S"), 0), (Packet(t + 0.01, dst, src, "tcp", dport, sport, "SA"), 0),
            (Packet(t + 0.02, src, dst, "tcp", sport, dport, "A"), 0)]
    t += 0.03
    while data_out > 0 or data_in > 0:
        if data_out > 0:
            n = min(mss, data_out)
            out.append((Packet(t, src, dst, "tcp", sport, dport, "PA"), n))
            data_out -= n
        if data_in > 0:
            n = min(mss, data_in)
            out.append((Packet(t + 0.001, dst, src, "tcp", dport, sport, "PA"), n))
            data_in -= n
        t += 0.002
    out += [(Packet(t, src, dst, "tcp", sport, dport, "FA"), 0), (Packet(t + 0.01, dst, src, "tcp", dport, sport, "FA"), 0)]
    return t


def normal(rng: random.Random, minutes: int = 15) -> list:
    out: list = []
    hosts = [f"10.0.0.{i}" for i in range(10, 15)]
    sites = [("198.51.100.10", 443), ("198.51.100.11", 443), ("203.0.113.80", 443), ("198.51.100.12", 80)]
    for m in range(minutes):
        for _ in range(12):
            t = START + m * 60 + rng.uniform(0, 59)
            h = rng.choice(hosts)
            port = rng.randint(40000, 60000)
            out.append((Packet(t, h, "10.0.0.1", "udp", port, 53), 40))
            out.append((Packet(t + 0.005, "10.0.0.1", h, "udp", 53, port), 80))
            d, port = rng.choice(sites)
            _tcp(out, t + 0.01, h, rng.randint(40000, 60000), d, port, rng.randint(400, 2000), rng.randint(5000, 60000))
    return out


def attacks(rng: random.Random) -> list:
    out: list = []
    t = START + 5 * 60
    for port in range(1, 101):  # a port scan of the file server: three ports answer
        out.append((Packet(t, "203.0.113.50", "10.0.0.5", "tcp", 51515, port, "S"), 0))
        if port in (21, 22, 80):
            out += [(Packet(t + 0.002, "10.0.0.5", "203.0.113.50", "tcp", port, 51515, "SA"), 0), (Packet(t + 0.003, "203.0.113.50", "10.0.0.5", "tcp", 51515, port, "R"), 0)]
        else:
            out.append((Packet(t + 0.002, "10.0.0.5", "203.0.113.50", "tcp", port, 51515, "RA"), 0))
        t += 0.2
    t = START + 7 * 60
    for i in range(100, 131):  # a sweep for Windows file sharing from an infected laptop
        out.append((Packet(t, "10.0.0.66", f"10.0.0.{i}", "tcp", 49000 + i, 445, "S"), 0))
        t += 0.5
    t = START + 9 * 60
    for i in range(15):  # remote desktop attempts that keep being refused
        out += [(Packet(t, "203.0.113.51", "10.0.0.5", "tcp", 52000 + i, 3389, "S"), 0), (Packet(t + 0.01, "10.0.0.5", "203.0.113.51", "tcp", 3389, 52000 + i, "RA"), 0)]
        t += 8
    _tcp(out, START + 11 * 60, "10.0.0.13", 50123, "198.51.100.99", 4444, 3000, 2000)  # a remote-access tool calling out
    _tcp(out, START + 13 * 60 + 5, "10.0.0.12", 50200, "192.0.2.200", 443, 9_000_000, 20_000)  # a big upload somewhere new
    return out


def make_capture(path: str | Path, with_attacks: bool = True, seed: int = 7) -> int:
    rng = random.Random(seed)
    pkts = normal(rng) + (attacks(rng) if with_attacks else [])
    pkts.sort(key=lambda x: x[0].ts)
    write(path, pkts)
    return len(pkts)


def make_weblog(path: str | Path, seed: int = 7) -> int:
    """A Caddy-style JSON access log with ordinary visitors and four attackers."""
    rng = random.Random(seed)
    pages = ["/", "/schedule", "/about", "/visit", "/api/health", "/assets/app.js", "/assets/styles.css", "/img/church.webp"]
    lines = []

    def line(t, ip, method, uri, status, size=1200, agent="Mozilla/5.0"):
        lines.append((t, json.dumps({"ts": t, "request": {"remote_ip": "127.0.0.1", "client_ip": ip, "method": method, "uri": uri, "host": "lab.example",
                                                           "headers": {"User-Agent": [agent]}}, "status": status, "size": size})))

    for i in range(600):
        line(START + rng.uniform(0, 3600), f"198.51.100.{rng.randint(20, 90)}", "GET", rng.choice(pages), 200, rng.randint(500, 40000))
    for j, path_ in enumerate(["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/health"]):
        line(START + 600 + j * 3, "203.0.113.60", "GET", path_, 404, 0, "zgrab/0.x")
    for j in range(25):
        line(START + 1200 + j * 4, "203.0.113.61", "POST", "/api/login", 401, 60, "python-requests/2.32")
    for j in range(350):
        line(START + 1800 + j * 0.1, "203.0.113.62", "GET", rng.choice(pages), 200, 800, "curl/8.0")
    for j in range(35):
        line(START + 2400 + j * 5, "203.0.113.63", "GET", f"/page-{j}.html", 404, 0, "crawler/1.0")
    lines.sort()
    Path(path).write_text("\n".join(x for _, x in lines) + "\n", encoding="utf-8")
    return len(lines)
