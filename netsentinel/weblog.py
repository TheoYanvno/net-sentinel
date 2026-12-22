"""Web server logs: the part of network intrusion detection a small public server can always do. Reads Caddy's
JSON access log and the common/combined format (Apache, nginx, IIS with W3C converted), and flags probing for
weak spots, request floods, sign-in hammering and bursts of missing pages."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote, urlsplit

from .detect import Alert, _windows, stamp

WEB_LIMITS = {"probe_paths": 3, "probe_window": 600, "flood": 300, "flood_window": 60, "signin": 20, "signin_window": 600,
              "missing": 30, "missing_window": 600}
# Paths that only attack tools ask for on a site that isn't WordPress, PHP or Java: leaked secrets, admin panels,
# and well-known vulnerable endpoints. A real visitor never asks for three of these.
PROBES = [r"/\.env", r"/\.git(/|$)", r"/\.aws/", r"/\.ssh/", r"/\.htpasswd", r"/wp-(admin|login|content|includes)", r"/xmlrpc\.php", r"/phpmyadmin",
          r"/pma/", r"/adminer", r"/cgi-bin/", r"/vendor/phpunit", r"/actuator", r"/server-status", r"/boaform", r"/hnap1", r"/config\.(json|php|yml)",
          r"/web\.config", r"/backup\.(zip|sql|tar)", r"\.sql$", r"/shell\.php", r"/eval-stdin\.php", r"/owa/", r"/autodiscover", r"/solr/", r"/console/",
          r"\.\./", r"/etc/passwd", r"/remote/login", r"/manager/html", r"/druid/", r"/telescope", r"/_ignition"]
PROBE_RE = re.compile("|".join(PROBES), re.I)
SIGNIN_RE = re.compile(r"(login|signin|sign-in|auth|session|token|password)", re.I)
COMBINED = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<m>[A-Z]+) (?P<u>\S+)[^"]*" (?P<s>\d{3}) (?P<b>\S+)(?: "[^"]*" "(?P<ua>[^"]*)")?')


@dataclass
class Request:
    ts: float
    ip: str
    method: str
    path: str
    status: int
    size: int = 0
    host: str = ""
    agent: str = ""


def parse_line(line: str) -> Request | None:
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except ValueError:
            return None
        req = d.get("request") or {}
        ip = req.get("client_ip") or req.get("remote_ip") or d.get("ip") or d.get("remote_addr") or ""
        uri = req.get("uri") or d.get("uri") or d.get("path") or ""
        if not ip or not uri:
            return None
        ts = d.get("ts") or d.get("time") or 0
        if isinstance(ts, str):
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            except ValueError:
                ts = 0
        agent = (req.get("headers") or {}).get("User-Agent") or [""]
        return Request(float(ts), ip.split(":")[0] if ip.count(":") == 1 else ip, req.get("method") or d.get("method") or "GET",
                       urlsplit(uri).path or "/", int(d.get("status") or 0), int(d.get("size") or 0), req.get("host") or "", agent[0] if isinstance(agent, list) else str(agent))
    m = COMBINED.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["t"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None
    return Request(ts, m["ip"], m["m"], urlsplit(m["u"]).path or "/", int(m["s"]), int(m["b"]) if m["b"].isdigit() else 0, agent=m["ua"] or "")


def parse(lines) -> list[Request]:
    return sorted((r for r in (parse_line(x) for x in lines) if r), key=lambda r: r.ts)


def is_probe(path: str) -> bool:
    return bool(PROBE_RE.search(unquote(path)))


def check(reqs: list[Request], limits: dict | None = None) -> list[Alert]:
    L = {**WEB_LIMITS, **(limits or {})}
    by = defaultdict(list)
    for r in reqs:
        by[r.ip].append(r)
    out: list[Alert] = []
    key = lambda r: r.ts  # noqa: E731
    for ip, rs in by.items():
        probes = [r for r in rs if is_probe(r.path)]
        for first, win in _windows(probes, L["probe_window"], key):
            paths = sorted({r.path for r in win})
            if len(paths) >= L["probe_paths"]:
                hits = [r for r in win if 200 <= r.status < 300]
                out.append(Alert("NS101", "high" if hits else "medium", "Probing for weak spots", f"{ip} asked for {len(paths)} paths that only attack "
                                 f"tools look for (leaked settings files, admin panels, known-vulnerable pages) within {L['probe_window'] // 60} minutes "
                                 f"(the limit is {L['probe_paths']})." + (f" {len(hits)} of them got a real answer: check those first." if hits else " None of them were found."),
                                 first.ts, ip, first.host, {"paths": paths[:20], "answered": sorted({r.path for r in hits})[:10], "requests": len(win), "from": stamp(first.ts),
                                                            "agent": first.agent[:120]}))
                break
        for first, win in _windows(rs, L["flood_window"], key):
            if len(win) >= L["flood"]:
                out.append(Alert("NS102", "medium", "Request flood", f"{ip} made {len(win)} requests within {L['flood_window']} seconds (the limit is {L['flood']}).",
                                 first.ts, ip, first.host, {"requests": len(win), "top paths": _top([r.path for r in win]), "from": stamp(first.ts)}))
                break
        fails = [r for r in rs if r.method == "POST" and SIGNIN_RE.search(r.path) and r.status in (400, 401, 403, 429)]
        for first, win in _windows(fails, L["signin_window"], key):
            if len(win) >= L["signin"]:
                out.append(Alert("NS103", "high", "Sign-in hammering", f"{ip} had {len(win)} refused sign-in attempts within {L['signin_window'] // 60} minutes "
                                 f"(the limit is {L['signin']}): password guessing.", first.ts, ip, first.host,
                                 {"attempts": len(win), "paths": sorted({r.path for r in win}), "statuses": _top([str(r.status) for r in win]), "from": stamp(first.ts)}))
                break
        missing = [r for r in rs if r.status == 404]
        for first, win in _windows(missing, L["missing_window"], key):
            if len(win) >= L["missing"]:
                out.append(Alert("NS104", "low", "Many missing pages", f"{ip} asked for {len(win)} pages that don't exist within {L['missing_window'] // 60} "
                                 f"minutes (the limit is {L['missing']}): usually a crawler guessing addresses.", first.ts, ip, first.host,
                                 {"404s": len(win), "sample": sorted({r.path for r in win})[:15], "from": stamp(first.ts)}))
                break
    return sorted(out, key=lambda a: a.at)


def _top(items: list[str], n: int = 5) -> list[str]:
    counts: dict[str, int] = defaultdict(int)
    for i in items:
        counts[i] += 1
    return [f"{k} ×{v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:n]]
