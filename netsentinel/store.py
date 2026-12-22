"""Everything NetSentinel knows, in one SQLite file: the captures and logs it has read, their flows, the alerts
(only ever added to; each one acknowledged by a person), the learned normal destinations, and how far it has
read each log."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS sources (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, read_at TEXT NOT NULL, items INTEGER NOT NULL,
       flows INTEGER NOT NULL DEFAULT 0, first REAL, last REAL, alerts INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER,
       start REAL, end REAL, packets INTEGER, bytes_out INTEGER, bytes_in INTEGER, state TEXT)""",
    """CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, source_id INTEGER, rule TEXT NOT NULL, severity TEXT NOT NULL,
       title TEXT NOT NULL, detail TEXT NOT NULL, at REAL NOT NULL, src TEXT, target TEXT, evidence TEXT NOT NULL, found TEXT NOT NULL, acknowledged TEXT)""",
    "CREATE TABLE IF NOT EXISTS known (dst TEXT NOT NULL, dport INTEGER NOT NULL, learned TEXT NOT NULL, PRIMARY KEY (dst, dport))",
    "CREATE TABLE IF NOT EXISTS minutes (minute INTEGER PRIMARY KEY, bytes INTEGER NOT NULL)",
]


def iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock, self.db:
            for s in SCHEMA:
                self.db.execute(s)

    def q(self, sql: str, *args) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def run(self, sql: str, *args) -> int:
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def many(self, sql: str, rows: list[tuple]) -> None:
        with self.lock, self.db:
            self.db.executemany(sql, rows)

    def meta(self, key: str, default=None):
        r = self.q("SELECT value FROM meta WHERE key = ?", key)
        return json.loads(r[0]["value"]) if r else default

    def set_meta(self, key: str, value) -> None:
        self.run("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, json.dumps(value))

    def add_alert(self, a, source_id: int | None) -> bool:
        """False if this alert (same rule, source, target and ten-minute window) is already recorded."""
        with self.lock, self.db:
            cur = self.db.execute("""INSERT OR IGNORE INTO alerts (key, source_id, rule, severity, title, detail, at, src, target, evidence, found)
                                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                  (a.key, source_id, a.rule, a.severity, a.title, a.detail, a.at, a.src, a.target, json.dumps(a.evidence), iso()))
            return cur.rowcount == 1

    def close(self) -> None:
        self.db.close()
