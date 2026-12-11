"""SQLite persistence for PhishNet scan reports and per-client history."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

_DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "phishnet.db"
_write_lock = threading.Lock()


def _db_path() -> Path:
    env_path = os.environ.get("PHISHNET_DB", "").strip()
    return Path(env_path) if env_path else _DEFAULT_DB_PATH


def _connect() -> sqlite3.Connection:
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init() -> None:
    """Create the scans table and client/timestamp index if they do not exist."""
    with _write_lock:
        with _connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    client_id TEXT,
                    url TEXT,
                    domain TEXT,
                    risk INTEGER,
                    verdict TEXT,
                    created_at TEXT,
                    report TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_client_created
                ON scans (client_id, created_at DESC)
                """
            )
            conn.commit()


def save(report: dict[str, Any], client_id: str) -> None:
    """Persist a scan report for the given client_id."""
    verdict_raw = report.get("verdict")
    verdict_str = (
        str(verdict_raw.get("id", ""))
        if isinstance(verdict_raw, dict)
        else str(verdict_raw or "")
    )
    payload = json.dumps(report)

    with _write_lock:
        with _connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (id, client_id, url, domain, risk, verdict, created_at, report)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["id"],
                    client_id,
                    report.get("url", ""),
                    report.get("domain", ""),
                    int(report.get("risk", 0)),
                    verdict_str,
                    report.get("created_at", ""),
                    payload,
                ),
            )
            conn.commit()


def get(scan_id: str) -> dict[str, Any] | None:
    """Return the full report dict for scan_id, or None if not found."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT report FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    if row is None:
        return None
    return json.loads(row["report"])


def history(client_id: str, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent scan summaries for client_id ordered newest-first."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, url, domain, risk, verdict, created_at
            FROM scans
            WHERE client_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (client_id, int(limit)),
        ).fetchall()
    return [dict(row) for row in rows]


def clear(client_id: str) -> int:
    """Delete all scan records for client_id and return the number deleted."""
    with _write_lock:
        with _connect() as conn:
            cur = conn.execute(
                "DELETE FROM scans WHERE client_id = ?", (client_id,)
            )
            conn.commit()
            return int(cur.rowcount)
