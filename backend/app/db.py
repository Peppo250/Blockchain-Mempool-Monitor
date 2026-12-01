"""SQLite persistence (WAL mode, one short-lived connection per operation; safe across threads)."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin')),
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_hash TEXT NOT NULL,
    sender TEXT NOT NULL,
    suspect TEXT,
    suspect_role TEXT,
    recipient TEXT,
    value_wei TEXT NOT NULL DEFAULT '0',
    score REAL NOT NULL,
    model_score REAL,
    rule_score REAL,
    reasons TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'monitor',
    status TEXT NOT NULL DEFAULT 'flagged',
    proposal_id INTEGER,
    onchain_tx TEXT,
    error TEXT,
    created_by TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_sender ON alerts(sender);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_tx_source ON alerts(tx_hash, source);
"""

ALERT_COLUMNS = (
    "id", "tx_hash", "sender", "suspect", "suspect_role", "recipient", "value_wei", "score", "model_score", "rule_score",
    "reasons", "source", "status", "proposal_id", "onchain_tx", "error", "created_by", "created_at",
)


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
            cols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
            for col in ("suspect", "suspect_role"):  # migrate databases created before these columns existed
                if col not in cols:
                    c.execute(f"ALTER TABLE alerts ADD COLUMN {col} TEXT")

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ---- users ----
    def get_user(self, username: str) -> Optional[sqlite3.Row]:
        with self.connect() as c:
            return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def create_user(self, username: str, password_hash: str, role: str) -> int:
        with self.connect() as c:
            cur = c.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                (username, password_hash, role, int(time.time())),
            )
            return int(cur.lastrowid)

    def list_users(self) -> list[dict]:
        with self.connect() as c:
            return [dict(r) for r in c.execute("SELECT id, username, role, created_at FROM users ORDER BY id")]

    def count_users(self) -> int:
        with self.connect() as c:
            return int(c.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    # ---- alerts ----
    def insert_alert(self, **fields: Any) -> Optional[int]:
        """Insert an alert; returns None if (tx_hash, source) already exists."""
        fields.setdefault("created_at", int(time.time()))
        if isinstance(fields.get("reasons"), (list, dict)):
            fields["reasons"] = json.dumps(fields["reasons"])
        cols = [k for k in fields if k in ALERT_COLUMNS and k != "id"]
        with self.connect() as c:
            cur = c.execute(
                f"INSERT OR IGNORE INTO alerts ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                [fields[k] for k in cols],
            )
            return int(cur.lastrowid) if cur.rowcount else None

    def update_alert(self, alert_id: int, **fields: Any) -> None:
        cols = [k for k in fields if k in ALERT_COLUMNS and k != "id"]
        if not cols:
            return
        with self.connect() as c:
            c.execute(f"UPDATE alerts SET {', '.join(f'{k}=?' for k in cols)} WHERE id=?", [fields[k] for k in cols] + [alert_id])

    def list_alerts(self, limit: int = 100, offset: int = 0, sender: Optional[str] = None) -> list[dict]:
        q, args = "SELECT * FROM alerts", []
        if sender:
            q += " WHERE lower(sender)=lower(?)"
            args.append(sender)
        q += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        args += [limit, offset]
        with self.connect() as c:
            return [self._alert_row(r) for r in c.execute(q, args)]

    def get_alert(self, alert_id: int) -> Optional[dict]:
        with self.connect() as c:
            r = c.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
            return self._alert_row(r) if r else None

    def stats(self) -> dict:
        with self.connect() as c:
            total = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            by_status = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status")}
            last_24h = c.execute("SELECT COUNT(*) FROM alerts WHERE created_at >= ?", (int(time.time()) - 86400,)).fetchone()[0]
        return {"total": total, "last_24h": last_24h, "by_status": by_status}

    @staticmethod
    def _alert_row(r: sqlite3.Row) -> dict:
        d = dict(r)
        try:
            d["reasons"] = json.loads(d.get("reasons") or "[]")
        except ValueError:
            d["reasons"] = []
        return d
