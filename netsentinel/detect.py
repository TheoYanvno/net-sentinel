"""Detection rules for flows. Every alert says what was seen, the threshold it crossed, and the evidence (ports,
hosts, counts, times), so a person can check it rather than take it on trust."""
from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .flows import Flow, is_internal

LIMITS = {
    "scan_ports": 15, "scan_window": 60, "scan_max_established": 0.2,  # NS001
    "sweep_hosts": 10, "sweep_window": 60,                              # NS002
    "failed": 10, "failed_window": 300,                                 # NS003
    "spike_sigma": 4.0, "spike_min_bytes": 5_000_000, "spike_history": 10,  # NS004
    "upload_new_bytes": 1_000_000,                                      # NS005, with a learned baseline
}
# Services that should rarely be reached on the internet from inside: remote desktop, file sharing, databases,
# telnet, VNC, IRC, and ports remote-access tools are known for.
RISKY_PORTS = {23: "Telnet", 445: "Windows file sharing (SMB)", 139: "NetBIOS", 3389: "Remote Desktop", 5900: "VNC", 1433: "SQL Server", 3306: "MySQL",
               5432: "PostgreSQL", 6379: "Redis", 6667: "IRC", 4444: "port 4444 (used by remote-access tools)",
               1337: "port 1337 (used by remote-access tools)", 31337: "port 31337 (used by remote-access tools)"}


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    detail: str
    at: float
    src: str
    target: str = ""
    evidence: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.rule}|{self.src}|{self.target}|{int(self.at // 600)}"

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "title": self.title, "detail": self.detail, "at": self.at, "src": self.src,
                "target": self.target, "evidence": self.evidence}


def stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _windows(items: list, window: float, key=lambda x: x.start):
    """Yield (first, items within `window` seconds of it) for a time-sorted list, sliding."""
    j = 0
    for i, first in enumerate(items):
        j = max(j, i)
        while j + 1 < len(items) and key(items[j + 1]) - key(first) <= window:
            j += 1
        yield first, items[i:j + 1]


def port_scans(flows: list[Flow], L=LIMITS) -> list[Alert]:
    out = []
    by = defaultdict(list)
    for f in flows:
        if f.proto in ("tcp", "udp"):
            by[(f.src, f.dst)].append(f)
    for (src, dst), fs in by.items():
        best = None
        for first, win in _windows(fs, L["scan_window"]):
            ports = {f.dport for f in win}
            if len(ports) >= L["scan_ports"] and (best is None or len(ports) > len(best[1])):
                best = (first, ports, win)
        if best:
            first, ports, win = best
            est = sum(1 for f in win if f.state in ("established", "closed"))
            if est / len(win) <= L["scan_max_established"]:
                opened = sorted({f.dport for f in win if f.synack})
                out.append(Alert("NS001", "high", f"Port scan of {dst}", f"{src} tried {len(ports)} different ports on {dst} within {L['scan_window']} seconds "
                                 f"(the limit is {L['scan_ports']}), and almost none connected. That's someone mapping which services are open.",
                                 first.start, src, dst, {"ports tried": len(ports), "sample": sorted(ports)[:25], "open (answered)": opened[:25],
                                                         "attempts": len(win), "from": stamp(first.start), "to": stamp(win[-1].start)}))
    return out


def host_sweeps(flows: list[Flow], L=LIMITS) -> list[Alert]:
    out = []
    by = defaultdict(list)
    for f in flows:
        if f.proto in ("tcp", "udp", "icmp"):
            by[(f.src, f.proto, f.dport)].append(f)
    for (src, proto, port), fs in by.items():
        for first, win in _windows(fs, L["sweep_window"]):
            hosts = {f.dst for f in win}
            if len(hosts) >= L["sweep_hosts"]:
                what = "ping" if proto == "icmp" else f"{proto.upper()} port {port}"
                out.append(Alert("NS002", "medium", f"Host sweep on {what}", f"{src} reached out to {len(hosts)} different hosts on {what} within "
                                 f"{L['sweep_window']} seconds (the limit is {L['sweep_hosts']}): looking for machines that run one service.",
                                 first.start, src, what, {"hosts": len(hosts), "sample": sorted(hosts)[:20], "answered": sum(1 for f in win if not f.failed),
                                                          "from": stamp(first.start)}))
                break
    return out


def failed_connections(flows: list[Flow], L=LIMITS) -> list[Alert]:
    out = []
    by = defaultdict(list)
    for f in flows:
        if f.proto == "tcp" and f.failed:
            by[(f.src, f.dst, f.dport)].append(f)
    for (src, dst, port), fs in by.items():
        for first, win in _windows(fs, L["failed_window"]):
            if len(win) >= L["failed"]:
                rejected = sum(1 for f in win if f.state == "rejected")
                out.append(Alert("NS003", "medium", f"Repeated failed connections to {dst}:{port}",
                                 f"{src} failed to connect to {dst} on port {port} {len(win)} times within {L['failed_window'] // 60} minutes (the limit is "
                                 f"{L['failed']}): {rejected} were refused and {len(win) - rejected} got no answer. Either something is hammering a closed "
                                 "service, or a program is misconfigured.", first.start, src, f"{dst}:{port}",
                                 {"attempts": len(win), "refused": rejected, "unanswered": len(win) - rejected, "from": stamp(first.start), "to": stamp(win[-1].start)}))
                break
    return out


def spikes(flows: list[Flow], L=LIMITS) -> list[Alert]:
    per_min: dict[int, int] = defaultdict(int)
    by_host: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for f in flows:
        for m, b in f.minutes.items():
            per_min[m] += b
            by_host[m][f.src] += b
    if not per_min:
        return []
    minutes = list(range(min(per_min), max(per_min) + 60, 60))
    series = [per_min.get(m, 0) for m in minutes]
    out = []
    for i in range(L["spike_history"], len(series)):
        past = series[:i]
        mean, sd = statistics.fmean(past), statistics.pstdev(past)
        limit = max(mean + L["spike_sigma"] * sd, L["spike_min_bytes"])
        if series[i] > limit:
            top = sorted(by_host[minutes[i]].items(), key=lambda kv: -kv[1])[:3]
            out.append(Alert("NS004", "medium", "Traffic spike", f"{series[i] / 1e6:.1f} MB moved in one minute, against a usual "
                             f"{mean / 1e6:.2f} MB (limit: {L['spike_sigma']:g} standard deviations above usual, and at least "
                             f"{L['spike_min_bytes'] / 1e6:g} MB). The biggest talker was {top[0][0]}.", minutes[i], top[0][0], "",
                             {"this minute (MB)": round(series[i] / 1e6, 2), "usual (MB)": round(mean / 1e6, 3), "limit (MB)": round(limit / 1e6, 2),
                              "top talkers": [f"{h} {b / 1e6:.1f} MB" for h, b in top], "minute": stamp(minutes[i])}))
    return out


def unusual_destinations(flows: list[Flow], known: set[tuple[str, int]] | None = None, L=LIMITS) -> list[Alert]:
    out, seen = [], set()
    for f in flows:
        if not (is_internal(f.src) and not is_internal(f.dst)) or f.proto not in ("tcp", "udp"):
            continue
        if f.dport in RISKY_PORTS and (f.src, f.dst, f.dport) not in seen:
            seen.add((f.src, f.dst, f.dport))
            out.append(Alert("NS005", "medium", f"Connection out to {RISKY_PORTS[f.dport]}", f"{f.src} connected to {f.dst} on port {f.dport} "
                             f"({RISKY_PORTS[f.dport]}) on the internet. That service is rarely used across the internet on purpose, and is how worms spread and data leaves.",
                             f.start, f.src, f"{f.dst}:{f.dport}", {"state": f.state, "bytes out": f.bytes_out, "bytes in": f.bytes_in, "at": stamp(f.start)}))
        elif known is not None and (f.dst, f.dport) not in known and f.bytes_out >= L["upload_new_bytes"] and (f.src, f.dst) not in seen:
            seen.add((f.src, f.dst))
            out.append(Alert("NS005", "low", "Large upload to a new destination", f"{f.src} sent {f.bytes_out / 1e6:.1f} MB to {f.dst}:{f.dport}, "
                             f"which wasn't in the learned normal traffic (the limit for new destinations is {L['upload_new_bytes'] / 1e6:g} MB).",
                             f.start, f.src, f"{f.dst}:{f.dport}", {"MB out": round(f.bytes_out / 1e6, 2), "at": stamp(f.start)}))
    return out


def check(flows: list[Flow], known: set[tuple[str, int]] | None = None, limits: dict | None = None) -> list[Alert]:
    L = {**LIMITS, **(limits or {})}
    alerts = port_scans(flows, L) + host_sweeps(flows, L) + failed_connections(flows, L) + spikes(flows, L) + unusual_destinations(flows, known, L)
    return sorted(alerts, key=lambda a: a.at)
