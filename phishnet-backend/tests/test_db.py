"""Saved scans, on SQLite and on Postgres.

The Postgres half needs PHISHNET_TEST_DATABASE_URL: a throwaway database on this machine, because
these tests empty the table.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from app import db

SECRET_URL = "postgresql://someone:hunter2@127.0.0.1:1/none"


def report(scan_id: str, days_old: float = 0, **extra) -> dict:
    created = datetime.now(timezone.utc) - timedelta(days=days_old)
    return {
        "id": scan_id,
        "url": f"https://{scan_id}.com/",
        "domain": f"{scan_id}.com",
        "risk": 12,
        "verdict": {"id": "safe", "label": "No strong warning signs"},
        "created_at": created.isoformat(),
        **extra,
    }


@pytest.fixture(autouse=True)
def fresh(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    for name in ("DATABASE_URL", "KEEP_SCANS_DAYS", "MAX_SAVED_SCANS", "RENDER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PHISHNET_DB", str(tmp_path / "test.db"))
    monkeypatch.setattr(db, "_ready", set())
    monkeypatch.setattr(db, "_retry_at", 0.0)
    monkeypatch.setattr(db, "_working", True)
    monkeypatch.setattr(db, "_next_cleanup", 0.0)


@pytest.fixture(params=["file", "postgres"])
def store(request, monkeypatch: pytest.MonkeyPatch) -> str:
    if request.param == "postgres":
        url = os.environ.get("PHISHNET_TEST_DATABASE_URL")
        if not url:
            pytest.skip("PHISHNET_TEST_DATABASE_URL is not set")
        assert psycopg.conninfo.conninfo_to_dict(url)["host"] in ("localhost", "127.0.0.1")
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute("DROP TABLE IF EXISTS feedback, scans")
        monkeypatch.setenv("DATABASE_URL", url)
    db.init()
    return request.param


def test_save_and_read_back(store: str) -> None:
    saved = report("one", signals=[{"title": "नकली साइट", "points": 40}])
    assert db.save(saved, "me") is True
    assert db.get("one") == saved
    assert db.get("missing") is None
    assert db.status() == store


def test_history_is_private_newest_first_and_limited(store: str) -> None:
    for age, name in enumerate(["new", "middle", "old"]):
        db.save(report(name, days_old=age), "me")
    db.save(report("theirs"), "someone-else")
    assert [r["id"] for r in db.history("me")] == ["new", "middle", "old"]
    assert db.history("me", limit=1)[0] == {
        "id": "new",
        "url": "https://new.com/",
        "domain": "new.com",
        "risk": 12,
        "verdict": "safe",
        "created_at": db.get("new")["created_at"],
    }


def test_clear_only_removes_my_scans(store: str) -> None:
    for name, owner in (("a", "me"), ("b", "me"), ("c", "someone-else")):
        db.save(report(name), owner)
    assert db.clear("me") == 2
    assert db.history("me") == [] and db.get("c")


def test_delete_one_only_if_it_is_mine(store: str) -> None:
    db.save(report("mine"), "me")
    db.save(report("theirs"), "them")
    db.add_feedback("mine", "me", "phishing", "")
    assert db.delete("theirs", "me") is False and db.get("theirs")
    assert db.delete("mine", "me") is True and db.get("mine") is None
    assert feedback_rows() == []
    assert db.delete("mine", "me") is False


def test_old_scans_are_deleted(store: str) -> None:
    db.save(report("fresh", days_old=89), "me")
    db.save(report("expired", days_old=91), "me")
    db.init()
    assert [r["id"] for r in db.history("me")] == ["fresh"]


def test_oldest_scans_go_first_when_full(store: str, monkeypatch) -> None:
    monkeypatch.setenv("MAX_SAVED_SCANS", "2")
    for age in range(4):
        db.save(report(f"s{age}", days_old=age), "me")
    db.init()
    assert [r["id"] for r in db.history("me")] == ["s0", "s1"]


def test_cleanup_also_runs_while_the_server_stays_up(store: str, monkeypatch) -> None:
    db.save(report("expired", days_old=91), "me")
    assert db.get("expired")
    monkeypatch.setattr(db, "_next_cleanup", 0.0)
    db.save(report("fresh"), "me")
    assert db.get("expired") is None


def feedback_rows() -> list[tuple]:
    with db._database() as conn:
        return db._run(conn, "SELECT scan_id, client_id, label, comment FROM feedback").fetchall()


def test_feedback_is_kept_once_per_browser_and_goes_with_the_scan(store: str) -> None:
    db.save(report("one"), "me")
    assert db.add_feedback("one", "me", "phishing", "") is True
    assert db.add_feedback("one", "me", "legitimate", "my shop") is True
    assert [tuple(r) for r in feedback_rows()] == [("one", "me", "legitimate", "my shop")]
    assert db.add_feedback("missing", "me", "phishing", "") is False
    db.clear("me")
    assert feedback_rows() == []


def test_odd_characters_can_be_saved(store: str) -> None:
    assert db.save(report("odd", url="https://a.com/\x00\ud800%s?"), "me") is True
    assert db.history("me")[0]["url"] == "https://a.com/?%s?"


def test_database_down_does_not_break_or_slow_scans(monkeypatch, caplog) -> None:
    monkeypatch.setenv("DATABASE_URL", SECRET_URL)
    attempts = []
    connect = psycopg.connect
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: attempts.append(1) or connect(*a, **k))
    db.init()
    assert [db.save(report(str(i)), "me") for i in range(5)] == [False] * 5
    assert len(attempts) == 1 and db.status() == "failing"
    with pytest.raises(db.Unavailable):
        db.history("me")
    assert caplog.text and "hunter2" not in caplog.text


@pytest.mark.parametrize("bad", ["hunter2", "postgres//u:hunter2@host", "postgresql://u:hunter2@h:port/x"])
def test_mistyped_address_is_not_written_to_the_log(monkeypatch, caplog, bad: str) -> None:
    monkeypatch.setenv("DATABASE_URL", bad)
    db.init()
    assert db.save(report("x"), "me") is False
    assert caplog.text and "hunter2" not in caplog.text


def test_saving_resumes_after_an_outage(monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_URL", SECRET_URL)
    assert db.save(report("lost"), "me") is False
    monkeypatch.delenv("DATABASE_URL")
    assert db.save(report("too-soon"), "me") is False
    monkeypatch.setattr(db, "_retry_at", 0.0)
    assert db.save(report("back"), "me") is True and db.status() == "file"


def test_neon_psql_command_is_accepted(monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "psql 'postgresql://u:p@ep-x.neon.tech/db?sslmode=require'")
    assert db._postgres_url() == "postgresql://u:p@ep-x.neon.tech/db?sslmode=require"
