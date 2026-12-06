
"""
Automated tests for Mini SOC Device Health.
"""

from datetime import datetime, timezone, timedelta

import pytest

from src.live_store import connect

from src.device_manager import sync_registry

from src.device_health import (
    calculate_status,
    get_device_health,
    get_health_summary
)


NOW = datetime(
    2026, 12, 7,
    1, 0, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def db(tmp_path):

    connection = connect(
        tmp_path / "test_health.sqlite3"
    )

    sync_registry(connection, [
        {
            "device_id": "DEV-001",
            "device_name": "Windows Host",
            "device_type": "Workstation",
            "os_family": "Windows"
        },
        {
            "device_id": "DEV-002",
            "device_name": "Kali Linux",
            "device_type": "SOC Server",
            "os_family": "Kali Linux"
        }
    ])

    yield connection

    connection.close()


def insert_event(
    db,
    event_id,
    device,
    timestamp,
    category="heartbeat",
    source="heartbeat"
):

    db.execute("""
        INSERT INTO events (
            id,
            timestamp,
            source,
            device,
            category,
            level,
            message,
            protocol,
            bytes,
            ingested_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event_id,
        timestamp,
        source,
        device,
        category,
        "INFO",
        "Synthetic health test",
        "",
        0,
        NOW.isoformat()
    ))

    db.commit()


def test_online_device():

    timestamp = (
        NOW - timedelta(seconds=15)
    ).isoformat()

    status, age = calculate_status(
        timestamp,
        now=NOW
    )

    assert status == "ONLINE"
    assert age == 15


def test_offline_device():

    timestamp = (
        NOW - timedelta(seconds=120)
    ).isoformat()

    status, age = calculate_status(
        timestamp,
        now=NOW
    )

    assert status == "OFFLINE"
    assert age == 120


def test_unknown_device():

    status, age = calculate_status(
        None,
        now=NOW
    )

    assert status == "UNKNOWN"
    assert age is None


def test_clock_error():

    timestamp = (
        NOW + timedelta(seconds=60)
    ).isoformat()

    status, age = calculate_status(
        timestamp,
        now=NOW
    )

    assert status == "CLOCK ERROR"
    assert age == -60


def test_status_boundary():

    timestamp = (
        NOW - timedelta(seconds=90)
    ).isoformat()

    assert calculate_status(
        timestamp,
        now=NOW
    )[0] == "ONLINE"

    timestamp = (
        NOW - timedelta(seconds=91)
    ).isoformat()

    assert calculate_status(
        timestamp,
        now=NOW
    )[0] == "OFFLINE"

    timestamp = (
        NOW + timedelta(seconds=30)
    ).isoformat()

    assert calculate_status(
        timestamp,
        now=NOW
    )[0] == "ONLINE"


def test_invalid_timestamp(db):

    insert_event(
        db,
        "invalid-001",
        "Windows Host",
        "invalid-timestamp"
    )

    insert_event(
        db,
        "invalid-002",
        "Windows Host",
        "2026-12-07T01:00:00"
    )

    devices = get_device_health(db, now=NOW)

    windows = devices[0]

    assert windows["status"] == "UNKNOWN"
    assert windows["heartbeat_count"] == 2
    assert windows["valid_heartbeat_count"] == 0


def test_latest_heartbeat(db):

    insert_event(
        db,
        "heartbeat-001",
        "Windows Host",
        "2026-12-07T07:58:00+07:00"
    )

    insert_event(
        db,
        "heartbeat-002",
        "Windows Host",
        "2026-12-07T00:59:55Z"
    )

    devices = get_device_health(db, now=NOW)

    windows = devices[0]

    assert windows["heartbeat_count"] == 2
    assert windows["heartbeat_age"] == 5
    assert windows["status"] == "ONLINE"


def test_device_health_summary(db):

    insert_event(
        db,
        "heartbeat-win",
        "Windows Host",
        (NOW - timedelta(seconds=10)).isoformat()
    )

    insert_event(
        db,
        "heartbeat-kali",
        "Kali Linux",
        (NOW - timedelta(seconds=300)).isoformat()
    )

    # Recent system logs must not make an
    # overdue heartbeat appear online.

    insert_event(
        db,
        "journal-kali",
        "Kali Linux",
        NOW.isoformat(),
        category="system",
        source="journal"
    )

    # Devices that were not registered are excluded.

    insert_event(
        db,
        "other-device",
        "Unregistered Device",
        NOW.isoformat()
    )

    devices = get_device_health(db, now=NOW)

    assert len(devices) == 2

    assert devices[0]["status"] == "ONLINE"
    assert devices[1]["status"] == "OFFLINE"

    assert devices[1]["offline_duration"] == 210

    summary = get_health_summary(devices)

    assert summary["total_devices"] == 2
    assert summary["online"] == 1
    assert summary["offline"] == 1
    assert summary["unknown"] == 0
    assert summary["clock_error"] == 0
