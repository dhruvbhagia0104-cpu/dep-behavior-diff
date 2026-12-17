"""SQLite storage for scan reports."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

DEFAULT_DB = Path(os.environ.get("DEPDIFF_DB", Path.home() / ".local" / "share" / "depdiff" / "scans.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    old_version TEXT NOT NULL,
    new_version TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    report TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC);
"""


class Store:
    def __init__(self, path: Path | str = DEFAULT_DB):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    def save(self, report: dict) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?)",
                (report["id"], report["package"], report["old_version"], report["new_version"],
                 report["verdict"], report["risk_score"], report["created_at"], json.dumps(report)),
            )

    def list(self, limit: int = 200) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT id, package, old_version, new_version, verdict, risk_score, created_at, "
                "json_extract(report, '$.duration_s') AS duration_s, "
                "json_array_length(json_extract(report, '$.findings')) AS finding_count "
                "FROM scans ORDER BY created_at DESC LIMIT ?", (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get(self, scan_id: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT report FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return json.loads(row["report"]) if row else None

    def delete(self, scan_id: str) -> bool:
        with self._conn() as c:
            return c.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0
