"""python -m netsentinel <command>   (each takes --db, default netsentinel.db)

  analyze FILE.pcap|FILE.pcapng       read a capture: flows, then the detection rules
  weblog FILE [--all]                 read a web server log (only what's new since last time, unless --all)
  learn FILE.pcap                     a capture of normal traffic: its destinations become "known"
  flows FILE.pcap [--state S]         list a capture's flows without saving anything
  alerts [--open]                     the alerts so far
  ack ID                              acknowledge an alert
  serve [--port 8768]                 the dashboard, on this computer only
  lab capture FILE | lab normal FILE | lab weblog FILE    safe practice files with (or without) attacks
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from . import lab, pcap
from .flows import build
from .monitor import Monitor
from .server import serve
from .store import Store


def when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def show(alerts: list[dict]) -> None:
    for a in alerts:
        print(f"[{a['severity'].upper()}] {a['rule']} {a['title']}  ({when(a['at'])} UTC)")
        print(f"    {a['detail']}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="netsentinel", description="Network intrusion detection from packet captures and web server logs.")
    ap.add_argument("--db", default="netsentinel.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("analyze", "learn"):
        sub.add_parser(name).add_argument("file")
    w = sub.add_parser("weblog")
    w.add_argument("file")
    w.add_argument("--all", action="store_true", help="read the whole log again")
    fl = sub.add_parser("flows")
    fl.add_argument("file")
    fl.add_argument("--state")
    al = sub.add_parser("alerts")
    al.add_argument("--open", action="store_true")
    ak = sub.add_parser("ack")
    ak.add_argument("id", type=int)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8768)
    lb = sub.add_parser("lab")
    lb.add_argument("what", choices=["capture", "normal", "weblog"])
    lb.add_argument("file")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        if a.cmd == "lab":
            n = lab.make_weblog(a.file) if a.what == "weblog" else lab.make_capture(a.file, with_attacks=a.what == "capture")
            print(f"Wrote {n} {'log lines' if a.what == 'weblog' else 'packets'} to {a.file}.")
            return 0
        if a.cmd == "flows":
            for f in build(pcap.read(a.file)):
                if not a.state or f.state == a.state:
                    print(f"{when(f.start)}  {f.proto:4} {f.src}:{f.sport} -> {f.dst}:{f.dport}  {f.state:11} {f.packets} pkts  {f.bytes_out}/{f.bytes_in} bytes")
            return 0
        if a.cmd == "serve":
            serve(a.db, a.port)
            return 0
        store = Store(a.db)
        m = Monitor(store)
        try:
            if a.cmd == "analyze":
                res = m.analyze_capture(a.file)
                print(f"{res['packets']} packets in {res['flows']} flows; {len(res['alerts'])} new alerts.")
                show(res["alerts"])
                return 2 if res["alerts"] else 0
            if a.cmd == "weblog":
                res = m.analyze_log(a.file, follow_from_last=not a.all)
                print(f"{res['requests']} requests read (up to byte {res['readTo']} of {res['size']}); {len(res['alerts'])} new alerts.")
                show(res["alerts"])
                return 2 if res["alerts"] else 0
            if a.cmd == "learn":
                print(f"Learned {m.learn(a.file)} normal destinations.")
            elif a.cmd == "alerts":
                rows = store.q("SELECT * FROM alerts " + ("WHERE acknowledged IS NULL " if a.open else "") + "ORDER BY at")
                for r in rows:
                    r["evidence"] = json.loads(r["evidence"])
                show(rows)
            elif a.cmd == "ack":
                m.acknowledge(a.id)
                print(f"Alert {a.id} acknowledged.")
        finally:
            store.close()
    except (pcap.CaptureError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
