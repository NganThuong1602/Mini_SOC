
"""
Automated tests for Mini SOC Source Health.
"""

import os

import pytest

from datetime import datetime, timezone, timedelta

from src.live_store import connect

from src.source_health import (
    get_source_health,
    get_source_summary
)


NOW = datetime(
    2026, 12, 7,
    1, 0, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def db(tmp_path):

    connection = connect(
        tmp_path / "test_source_health.sqlite3"
    )

    yield connection

    connection.close()


def make_source(
    name="test-source",
    kind="windows",
    path=None,
    enabled=True
):

    source = {
        "name": name,
        "kind": kind,
        "device": "Test Device",
        "enabled": enabled
    }

    if path is not None:
        source["path"] = str(path)

    return source


def write_test_file(path, age=0):

    path.write_text(
        "Synthetic test metadata\n",
        encoding="utf-8"
    )

    modified = (
        NOW - timedelta(seconds=age)
    ).timestamp()

    os.utime(
        path,
        (modified, modified)
    )

    return path


def insert_source_status(
    db,
    source,
    status="OK",
    poll_age=5,
    success_age=5
):

    last_poll = (
        NOW - timedelta(seconds=poll_age)
    ).isoformat()

    last_success = (
        None
        if success_age is None
        else (
            NOW - timedelta(seconds=success_age)
        ).isoformat()
    )

    db.execute("""
        INSERT INTO sources (
            name,
            device,
            kind,
            status,
            last_poll,
            last_success,
            detail
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        source["name"],
        source["device"],
        source["kind"],
        status,
        last_poll,
        last_success,
        "Synthetic test source"
    ))

    db.commit()


def inspect_source(db, source):

    config = {
        "interval": 5,
        "sources": [source]
    }

    return get_source_health(
        db,
        config,
        now=NOW
    )[0]


def test_active_source(db, tmp_path):

    path = write_test_file(
        tmp_path / "active.jsonl",
        age=10
    )

    source = make_source(path=path)

    insert_source_status(db, source)

    result = inspect_source(db, source)

    assert result["status"] == "ACTIVE"
    assert result["file_exists"] is True
    assert result["file_age"] == 10
    assert result["poll_age"] == 5


def test_stale_file(db, tmp_path):

    path = write_test_file(
        tmp_path / "stale.jsonl",
        age=120
    )

    source = make_source(path=path)

    insert_source_status(db, source)

    result = inspect_source(db, source)

    assert result["status"] == "STALE"
    assert result["collector_status"] == "OK"
    assert result["file_age"] == 120


def test_stale_collector(db, tmp_path):

    path = write_test_file(
        tmp_path / "fresh.jsonl",
        age=5
    )

    source = make_source(path=path)

    insert_source_status(
        db,
        source,
        poll_age=60,
        success_age=60
    )

    result = inspect_source(db, source)

    assert result["status"] == "STALE"
    assert "polling" in result["reason"]
    assert result["file_age"] == 5


def test_disabled_source(db):

    source = make_source(
        enabled=False
    )

    # A previous collector status must not
    # override disabled configuration.

    insert_source_status(db, source)

    result = inspect_source(db, source)

    assert result["status"] == "DISABLED"
    assert result["enabled"] is False


def test_waiting_source(db, tmp_path):

    source = make_source(
        path=tmp_path / "missing.jsonl"
    )

    insert_source_status(
        db,
        source,
        status="WAITING",
        success_age=None
    )

    result = inspect_source(db, source)

    assert result["status"] == "WAITING"
    assert result["file_exists"] is False


def test_error_source(db):

    source = make_source()

    insert_source_status(
        db,
        source,
        status="ERROR"
    )

    result = inspect_source(db, source)

    assert result["status"] == "ERROR"


def test_unknown_source(db):

    source = make_source()

    result = inspect_source(db, source)

    assert result["status"] == "UNKNOWN"
    assert result["collector_status"] is None


def test_quiet_journal_source(db):

    source = make_source(
        name="kali-journal",
        kind="journal"
    )

    insert_source_status(db, source)

    result = inspect_source(db, source)

    # No new events does not necessarily mean
    # that a journal source is unhealthy.

    assert result["status"] == "ACTIVE"
    assert result["file_age"] is None


def test_source_health_summary(db, tmp_path):

    active = make_source(
        name="active",
        kind="journal"
    )

    stale = make_source(
        name="stale",
        path=write_test_file(
            tmp_path / "old.jsonl",
            age=120
        )
    )

    error = make_source(
        name="error"
    )

    disabled = make_source(
        name="disabled",
        enabled=False
    )

    unknown = make_source(
        name="unknown"
    )

    insert_source_status(db, active)

    insert_source_status(db, stale)

    insert_source_status(
        db,
        error,
        status="ERROR"
    )

    sources = get_source_health(
        db,
        {
            "interval": 5,
            "sources": [
                active,
                stale,
                error,
                disabled,
                unknown
            ]
        },
        now=NOW
    )

    summary = get_source_summary(sources)

    assert summary["total"] == 5
    assert summary["enabled"] == 4
    assert summary["active"] == 1
    assert summary["stale"] == 1
    assert summary["error"] == 1
    assert summary["waiting"] == 0
    assert summary["disabled"] == 1
    assert summary["unknown"] == 1
