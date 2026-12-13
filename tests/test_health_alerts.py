
"""
Automated tests for Mini SOC Health Alert Engine.
"""

import sqlite3
import pytest

from datetime import datetime, timezone, timedelta

from src.health_alerts import (
    initialize_health_alerts,
    sync_health_alerts,
    get_alert_summary
)


NOW = datetime(
    2026, 12, 13,
    12, 0, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def db():

    connection = sqlite3.connect(":memory:")

    connection.row_factory = sqlite3.Row

    initialize_health_alerts(connection)

    yield connection

    connection.close()


def make_device(status="ONLINE"):

    return {
        "device_id": "DEV-001",
        "device_name": "Windows Host",
        "status": status,
        "heartbeat_age_text": "120s"
    }


def make_source(status="ACTIVE"):

    return {
        "name": "windows-suricata",
        "device": "Windows Host",
        "status": status,
        "reason": "Synthetic health test"
    }


def get_alerts(db):

    return [
        dict(row)
        for row in db.execute("""
            SELECT *
            FROM health_alerts
            ORDER BY id
        """)
    ]


def test_offline_device_alert(db):

    result = sync_health_alerts(
        db,
        [make_device("OFFLINE")],
        [],
        now=NOW
    )

    alerts = get_alerts(db)

    assert result["created"] == 1
    assert len(alerts) == 1

    assert alerts[0]["rule"] == "SOC-HEALTH-01"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["state"] == "OPEN"


def test_stale_source_alert(db):

    sync_health_alerts(
        db,
        [make_device()],
        [make_source("STALE")],
        now=NOW
    )

    alert = get_alerts(db)[0]

    assert alert["rule"] == "SOC-HEALTH-03"
    assert alert["severity"] == "MEDIUM"
    assert alert["target_type"] == "SOURCE"


def test_alert_deduplication(db):

    devices = [make_device("OFFLINE")]

    sync_health_alerts(
        db,
        devices,
        [],
        now=NOW
    )

    result = sync_health_alerts(
        db,
        devices,
        [],
        now=NOW + timedelta(seconds=10)
    )

    alerts = get_alerts(db)

    assert len(alerts) == 1
    assert result["created"] == 0
    assert result["updated"] == 1

    assert alerts[0]["first_seen"] == NOW.isoformat()

    assert alerts[0]["last_seen"] == (
        NOW + timedelta(seconds=10)
    ).isoformat()


def test_alert_recovery(db):

    sync_health_alerts(
        db,
        [make_device("OFFLINE")],
        [],
        now=NOW
    )

    result = sync_health_alerts(
        db,
        [make_device("ONLINE")],
        [],
        now=NOW + timedelta(seconds=20)
    )

    alert = get_alerts(db)[0]

    assert result["resolved"] == 1
    assert alert["state"] == "RESOLVED"
    assert alert["closed_at"] is not None

    assert alert["resolution_reason"] == (
        "Recovered to ONLINE"
    )


def test_repeated_failure_creates_new_alert(db):

    sync_health_alerts(
        db,
        [],
        [make_source("STALE")],
        now=NOW
    )

    sync_health_alerts(
        db,
        [],
        [make_source("ACTIVE")],
        now=NOW + timedelta(seconds=10)
    )

    sync_health_alerts(
        db,
        [],
        [make_source("STALE")],
        now=NOW + timedelta(seconds=20)
    )

    alerts = get_alerts(db)

    assert len(alerts) == 2
    assert alerts[0]["state"] == "RESOLVED"
    assert alerts[1]["state"] == "OPEN"


def test_condition_escalation(db):

    sync_health_alerts(
        db,
        [],
        [make_source("STALE")],
        now=NOW
    )

    sync_health_alerts(
        db,
        [],
        [make_source("ERROR")],
        now=NOW + timedelta(seconds=10)
    )

    alerts = get_alerts(db)

    assert len(alerts) == 1
    assert alerts[0]["condition"] == "ERROR"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["rule"] == "SOC-HEALTH-04"


def test_disabled_source_closes_alert(db):

    sync_health_alerts(
        db,
        [],
        [make_source("STALE")],
        now=NOW
    )

    sync_health_alerts(
        db,
        [],
        [make_source("DISABLED")],
        now=NOW + timedelta(seconds=10)
    )

    alert = get_alerts(db)[0]

    assert alert["state"] == "CLOSED"

    assert alert["resolution_reason"] == (
        "Source disabled in configuration"
    )


def test_unknown_does_not_resolve_alert(db):

    sync_health_alerts(
        db,
        [make_device("OFFLINE")],
        [],
        now=NOW
    )

    sync_health_alerts(
        db,
        [make_device("UNKNOWN")],
        [],
        now=NOW + timedelta(seconds=10)
    )

    alert = get_alerts(db)[0]

    assert alert["state"] == "OPEN"


def test_removed_target_closes_alert(db):

    sync_health_alerts(
        db,
        [],
        [make_source("WAITING")],
        now=NOW
    )

    sync_health_alerts(
        db,
        [],
        [],
        now=NOW + timedelta(seconds=10)
    )

    alert = get_alerts(db)[0]

    assert alert["state"] == "CLOSED"

    assert alert["resolution_reason"] == (
        "Target no longer configured"
    )


def test_health_alert_summary(db):

    sync_health_alerts(
        db,
        [make_device("OFFLINE")],
        [make_source("STALE")],
        now=NOW
    )

    summary = get_alert_summary(db)

    assert summary["total"] == 2
    assert summary["open"] == 2
    assert summary["resolved"] == 0

    sync_health_alerts(
        db,
        [make_device("ONLINE")],
        [make_source("STALE")],
        now=NOW + timedelta(seconds=10)
    )

    summary = get_alert_summary(db)

    assert summary["total"] == 2
    assert summary["open"] == 1
    assert summary["resolved"] == 1
