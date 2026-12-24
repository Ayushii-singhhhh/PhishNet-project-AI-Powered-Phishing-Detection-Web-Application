"""Saved scan reports: in Postgres when DATABASE_URL is set, otherwise in a local SQLite file.

A scan must work even when nothing can be saved, so save() reports failure instead of raising.
Every call opens its own connection: free Postgres hosts close idle ones without warning.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg

_log = logging.getLogger("phishnet")

_DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "phishnet.db"
_CONNECT_SECONDS = 3
_RETRY_SECONDS = 30.0  # after a failed connection, scans stop waiting for the database this long
_CLEANUP_SECONDS = 6 * 3600.0

_SCHEMA = (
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
    """,
    "CREATE INDEX IF NOT EXISTS idx_scans_client_created ON scans (client_id, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_scans_created ON scans (created_at)",
    # Deleting a scan deletes what people said about it.
    """
    CREATE TABLE IF NOT EXISTS feedback (
        scan_id TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
        client_id TEXT NOT NULL,
        label TEXT NOT NULL,
        comment TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (scan_id, client_id)
    )
    """,
)
_SUMMARY = ("id", "url", "domain", "risk", "verdict", "created_at")

_setup_lock = threading.Lock()
_ready: set[str] = set()  # databases whose table is known to exist
_retry_at = 0.0
_working = True
_next_cleanup = 0.0


class Unavailable(RuntimeError):
    """Saved scans cannot be reached right now."""


def _positive_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, "")))
    except ValueError:
        return default


def keep_days() -> int:
    return _positive_int("KEEP_SCANS_DAYS", 90)


def _max_scans() -> int:
    return _positive_int("MAX_SAVED_SCANS", 100_000)


def _postgres_url() -> str:
    """Return DATABASE_URL, also when it was pasted as Neon's whole `psql '...'` command."""
    raw = os.environ.get("DATABASE_URL", "").strip()
    found = re.search(r"postgres(?:ql)?://[^\s'\"]+", raw)
    return found.group() if found else raw


def _connect() -> tuple[str, Any]:
    url = _postgres_url()
    if url:
        return url, psycopg.connect(
            url,
            autocommit=True,
            connect_timeout=_CONNECT_SECONDS,
            tcp_user_timeout=10_000,
            prepare_threshold=None,  # connection poolers may not support prepared statements
        )
    path = Path(os.environ.get("PHISHNET_DB", "").strip() or _DEFAULT_DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON")
    return str(path), conn


def _run(conn: Any, sql: str, params: tuple = ()) -> Any:
    if isinstance(conn, psycopg.Connection):
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


@contextmanager
def _database() -> Iterator[Any]:
    """Open the database with its table in place. Every failure becomes Unavailable."""
    global _retry_at, _working
    if time.monotonic() < _retry_at:
        raise Unavailable
    try:
        target, conn = _connect()
        with closing(conn):
            if target not in _ready:
                with _setup_lock:
                    for statement in _SCHEMA:
                        _run(conn, statement)
                    _ready.add(target)
            yield conn
        _working = True
    except (psycopg.Error, sqlite3.Error, OSError) as exc:
        if isinstance(exc, (psycopg.OperationalError, sqlite3.OperationalError, OSError)):
            _retry_at = time.monotonic() + _RETRY_SECONDS
        _working = False
        # Only the kind of error: the message can contain the address and password.
        _log.warning("Saved scans are unavailable (%s)", type(exc).__name__)
        raise Unavailable from None


def init() -> None:
    """Create the table and remove expired scans. The app still starts if this fails."""
    if os.environ.get("RENDER") and not _postgres_url():
        _log.warning("DATABASE_URL is not set: saved reports are lost when the server restarts")
    _delete_old(force=True)


def status() -> str:
    """Say where scans are saved, from the last attempt. Never contacts the database."""
    if not _working:
        return "failing"
    return "postgres" if _postgres_url() else "file"


def _delete_old(force: bool = False) -> None:
    """Every few hours, delete scans past their age limit and the oldest ones over the cap."""
    global _next_cleanup
    if not force and time.monotonic() < _next_cleanup:
        return
    _next_cleanup = time.monotonic() + _CLEANUP_SECONDS
    oldest = (datetime.now(timezone.utc) - timedelta(days=keep_days())).isoformat()
    try:
        with _database() as conn:
            _run(conn, "DELETE FROM scans WHERE created_at < ?", (oldest,))
            _run(
                conn,
                "DELETE FROM scans WHERE created_at <= "
                "(SELECT created_at FROM scans ORDER BY created_at DESC LIMIT 1 OFFSET ?)",
                (_max_scans(),),
            )
    except Unavailable:
        pass


def _text(value: Any) -> str:
    """Drop what Postgres text cannot hold: NUL and half characters."""
    return str(value or "").replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


def save(report: dict[str, Any], client_id: str) -> bool:
    """Save a scan report. Return False if it could not be saved."""
    row = (
        report["id"],
        client_id,
        _text(report.get("url")),
        _text(report.get("domain")),
        int(report.get("risk", 0)),
        _text(report.get("verdict", {}).get("id")),
        report.get("created_at", ""),
        json.dumps(report),
    )
    try:
        with _database() as conn:
            _run(
                conn,
                "INSERT INTO scans (id, client_id, url, domain, risk, verdict, created_at, report) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                row,
            )
    except Unavailable:
        return False
    _delete_old()
    return True


def get(scan_id: str) -> dict[str, Any] | None:
    """Return the full report for scan_id, or None if it does not exist."""
    with _database() as conn:
        row = _run(conn, "SELECT report FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return json.loads(row[0]) if row else None


def history(client_id: str, limit: int = 500) -> list[dict[str, Any]]:
    """Return this browser's recent scans, newest first."""
    with _database() as conn:
        rows = _run(
            conn,
            f"SELECT {', '.join(_SUMMARY)} FROM scans WHERE client_id = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (client_id, limit),
        ).fetchall()
    return [dict(zip(_SUMMARY, row)) for row in rows]


def clear(client_id: str) -> int:
    """Delete this browser's scans and return how many there were."""
    with _database() as conn:
        return _run(conn, "DELETE FROM scans WHERE client_id = ?", (client_id,)).rowcount


def delete(scan_id: str, client_id: str) -> bool:
    """Delete one of this browser's scans. Return False if it is not theirs or does not exist."""
    with _database() as conn:
        gone = _run(
            conn, "DELETE FROM scans WHERE id = ? AND client_id = ?", (scan_id, client_id)
        )
        return gone.rowcount > 0


def add_feedback(scan_id: str, client_id: str, label: str, comment: str) -> bool:
    """Record what a visitor says a link really was. Return False if the scan does not exist.

    Answering again replaces the earlier answer from the same browser.
    """
    now = datetime.now(timezone.utc).isoformat()
    with _database() as conn:
        added = _run(
            conn,
            "INSERT INTO feedback (scan_id, client_id, label, comment, created_at) "
            "SELECT id, ?, ?, ?, ? FROM scans WHERE id = ? "
            "ON CONFLICT (scan_id, client_id) DO UPDATE SET "
            "label = excluded.label, comment = excluded.comment, created_at = excluded.created_at",
            (client_id, label, _text(comment), now, scan_id),
        )
        return added.rowcount > 0
