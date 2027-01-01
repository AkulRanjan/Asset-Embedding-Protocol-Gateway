"""The gateway's durable state: one SQLite file, written through on every change.

Memory still answers every read, so exactly one process may own a file. The exclusive
lock makes a second one fail at startup instead of silently missing revocations.
shortcut: one gateway process per file, move reads into the database when it must scale out.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


class Storage:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, timeout=0.5, check_same_thread=False)
        try:
            self._db.execute("PRAGMA locking_mode = EXCLUSIVE")
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = FULL")   # a revocation must survive a power cut
            with self._db:
                self._db.execute("BEGIN EXCLUSIVE")
                self._db.execute(
                    "CREATE TABLE IF NOT EXISTS state (kind TEXT, key TEXT, value TEXT NOT NULL,"
                    " expires REAL, PRIMARY KEY (kind, key)) WITHOUT ROWID")
                self._db.execute("CREATE INDEX IF NOT EXISTS state_expires ON state (expires)")
        except sqlite3.Error:
            self._db.close()
            raise

    def put(self, kind: str, key: str, value: Any, *, ttl: float | None = None) -> None:
        """Committed to disk when this returns."""
        now = time.time()
        with self._lock, self._db:
            if ttl is not None:
                self._db.execute("DELETE FROM state WHERE expires < ?", (now,))
            self._db.execute("INSERT OR REPLACE INTO state VALUES (?, ?, ?, ?)",
                             (kind, key, json.dumps(value, default=str), None if ttl is None else now + ttl))

    def delete(self, kind: str, key: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM state WHERE kind = ? AND key = ?", (kind, key))

    def items(self, kind: str) -> dict[str, Any]:
        with self._lock:
            rows = self._db.execute(
                "SELECT key, value FROM state WHERE kind = ? AND (expires IS NULL OR expires >= ?)",
                (kind, time.time())).fetchall()
        return {key: json.loads(value) for key, value in rows}

    def close(self) -> None:
        self._db.close()
