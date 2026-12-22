"""Reading captures and logs into the store, learning normal traffic, and the dashboard's summary."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from . import detect, pcap, weblog
from .flows import build
from .store import Store, iso

MAX_LOG_READ = 50 * 1024 * 1024  # at most this much new log per run


class Monitor:
    def __init__(self, store: Store):
        self.s = store

    def known(self) -> set[tuple[str, int]] | None:
        rows = self.s.q("SELECT dst, dport FROM known")
        return {(r["dst"], r["dport"]) for r in rows} if rows else None

    def learn(self, path: str | Path) -> int:
        """Record a capture of normal traffic: the outside destinations it reaches become 'known'."""
        flows = build(pcap.read(path))
        rows = {(f.dst, f.dport) for f in flows if f.proto in ("tcp", "udp") and not f.failed}
        self.s.many("INSERT OR IGNORE INTO known (dst, dport, learned) VALUES (?, ?, ?)", [(d, p, iso()) for d, p in rows])
        return len(rows)

    def analyze_capture(self, path: str | Path, limits: dict | None = None) -> dict:
        packets = list(pcap.read(path))
        flows = build(packets)
        alerts = detect.check(flows, self.known(), limits)
        sid = self.s.run("INSERT INTO sources (kind, name, read_at, items, flows, first, last) VALUES ('capture', ?, ?, ?, ?, ?, ?)",
                         Path(path).name, iso(), len(packets), len(flows), packets[0].ts if packets else None, packets[-1].ts if packets else None)
        self.s.many("""INSERT INTO flows (source_id, proto, src, sport, dst, dport, start, end, packets, bytes_out, bytes_in, state)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [(sid, f.proto, f.src, f.sport, f.dst, f.dport, f.start, f.end, f.packets, f.bytes_out, f.bytes_in, f.state) for f in flows])
        per = defaultdict(int)
        for f in flows:
            for m, b in f.minutes.items():
                per[m] += b
        self.s.many("INSERT INTO minutes (minute, bytes) VALUES (?, ?) ON CONFLICT(minute) DO UPDATE SET bytes = bytes + excluded.bytes", list(per.items()))
        new = [a for a in alerts if self.s.add_alert(a, sid)]
        self.s.run("UPDATE sources SET alerts = ? WHERE id = ?", len(new), sid)
        return {"packets": len(packets), "flows": len(flows), "alerts": [a.as_dict() for a in new]}

    def analyze_log(self, path: str | Path, limits: dict | None = None, follow_from_last: bool = True) -> dict:
        """Read a web server log. With follow_from_last, only what was added since the last run (a log that was
        rotated or replaced, and so got smaller, is read from the start)."""
        p = Path(path)
        size = p.stat().st_size
        offsets = self.s.meta("log-offsets", {})
        start = offsets.get(str(p.resolve()), 0) if follow_from_last else 0
        if start > size:
            start = 0
        with open(p, "rb") as f:
            f.seek(start)
            chunk = f.read(MAX_LOG_READ)
        end = chunk.rfind(b"\n") + 1  # only whole lines; the rest waits for the next run
        lines = chunk[:end].decode("utf-8", errors="replace").splitlines()
        offsets[str(p.resolve())] = start + end
        self.s.set_meta("log-offsets", offsets)
        reqs = weblog.parse(lines)
        alerts = weblog.check(reqs, limits)
        sid = self.s.run("INSERT INTO sources (kind, name, read_at, items, first, last) VALUES ('weblog', ?, ?, ?, ?, ?)",
                         p.name, iso(), len(reqs), reqs[0].ts if reqs else None, reqs[-1].ts if reqs else None)
        new = [a for a in alerts if self.s.add_alert(a, sid)]
        self.s.run("UPDATE sources SET alerts = ? WHERE id = ?", len(new), sid)
        return {"lines": len(lines), "requests": len(reqs), "alerts": [a.as_dict() for a in new], "readTo": start + end, "size": size}

    def acknowledge(self, alert_id: int) -> None:
        self.s.run("UPDATE alerts SET acknowledged = ? WHERE id = ? AND acknowledged IS NULL", iso(), alert_id)

    def status(self) -> dict:
        alerts = self.s.q("SELECT * FROM alerts ORDER BY at DESC LIMIT 200")
        for a in alerts:
            a["evidence"] = json.loads(a["evidence"])
        talkers = self.s.q("""SELECT src AS host, SUM(bytes_out) AS out, SUM(bytes_in) AS inb, COUNT(*) AS flows FROM flows
                              GROUP BY src ORDER BY out + inb DESC LIMIT 8""")
        return {
            "sources": self.s.q("SELECT * FROM sources ORDER BY id DESC LIMIT 20"),
            "alerts": alerts,
            "open": sum(1 for a in alerts if not a["acknowledged"]),
            "flows": self.s.q("SELECT COUNT(*) AS n FROM flows")[0]["n"],
            "states": {r["state"]: r["n"] for r in self.s.q("SELECT state, COUNT(*) AS n FROM flows GROUP BY state")},
            "talkers": talkers,
            "recentFlows": self.s.q("SELECT * FROM flows ORDER BY start DESC LIMIT 150"),
            "minutes": self.s.q("SELECT minute, bytes FROM minutes ORDER BY minute DESC LIMIT 120")[::-1],
            "known": self.s.q("SELECT COUNT(*) AS n FROM known")[0]["n"],
            "limits": {**detect.LIMITS, **weblog.WEB_LIMITS},
        }
