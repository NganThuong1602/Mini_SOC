
"""
Automated tests for Mini SOC Device Statistics.
"""

import pytest

from datetime import datetime, timezone

from src.live_store import connect

from src.device_manager import sync_registry

from src.device_statistics import (
    format_bytes,
    get_device_statistics,
    get_statistics_summary
)


NOW = datetime(
    2026, 12, 7,
    1, 0, 0,
    tzinfo=timezone.utc
)


@pytest.fixture
def db(tmp_path):

    connection = connect(
        tmp_path / "statistics.sqlite3"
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


def add_event(
    db,
    event_id,
    device="Windows Host",
    source="windows",
    category="system",
    size=0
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
        NOW.isoformat(),
        source,
        device,
        category,
        "INFO",
        "Synthetic statistics test",
        "",
        size,
        NOW.isoformat()
    ))

    db.commit()


def add_alert(
    db,
    event_id,
    rule,
    severity
):

    db.execute("""
        INSERT INTO alerts (
            event_id,
            rule,
            severity,
            title
        )
        VALUES (?, ?, ?, ?)
    """, (
        event_id,
        rule,
        severity,
        "Synthetic test alert"
    ))

    db.commit()


def test_empty_statistics(db):

    devices = get_device_statistics(
        db,
        now=NOW
    )

    assert len(devices) == 2

    for device in devices:

        assert device["total_events"] == 0
        assert device["total_alerts"] == 0
        assert device["total_heartbeats"] == 0
        assert device["suricata_flow_bytes"] == 0
        assert device["wireshark_frame_bytes"] == 0


def test_events_by_device(db):

    add_event(db, "win-001")
    add_event(db, "win-002")

    add_event(
        db,
        "kali-001",
        device="Kali Linux",
        source="journal"
    )

    devices = get_device_statistics(
        db,
        now=NOW
    )

    assert devices[0]["total_events"] == 2
    assert devices[1]["total_events"] == 1


def test_alert_statistics(db):

    add_event(db, "event-001")
    add_event(db, "event-002")

    add_alert(
        db,
        "event-001",
        "TEST-01",
        "HIGH"
    )

    add_alert(
        db,
        "event-002",
        "TEST-02",
        "MEDIUM"
    )

    add_alert(
        db,
        "event-002",
        "TEST-03",
        "LOW"
    )

    device = get_device_statistics(
        db,
        now=NOW
    )[0]

    assert device["total_events"] == 2
    assert device["total_alerts"] == 3

    assert device["high_alerts"] == 1
    assert device["medium_alerts"] == 1
    assert device["low_alerts"] == 1


def test_heartbeat_statistics(db):

    add_event(
        db,
        "heartbeat-001",
        source="heartbeat",
        category="heartbeat"
    )

    add_event(
        db,
        "heartbeat-002",
        source="heartbeat",
        category="heartbeat"
    )

    add_event(
        db,
        "system-001"
    )

    device = get_device_statistics(
        db,
        now=NOW
    )[0]

    assert device["total_heartbeats"] == 2
    assert device["total_events"] == 3
    assert device["status"] == "ONLINE"


def test_network_statistics(db):

    add_event(
        db,
        "flow-001",
        source="suricata",
        category="flow",
        size=1024
    )

    add_event(
        db,
        "flow-002",
        source="suricata",
        category="flow",
        size=2048
    )

    add_event(
        db,
        "frame-001",
        source="wireshark",
        category="packet_metadata",
        size=512
    )

    add_event(
        db,
        "frame-002",
        source="wireshark",
        category="packet_metadata",
        size=512
    )

    # Non-flow Suricata records must not
    # inflate Suricata flow statistics.

    add_event(
        db,
        "alert-001",
        source="suricata",
        category="alert",
        size=9999
    )

    device = get_device_statistics(
        db,
        now=NOW
    )[0]

    assert device["suricata_flow_bytes"] == 3072
    assert device["wireshark_frame_bytes"] == 1024

    assert device["suricata_flow_size"] == "3.00 KiB"
    assert device["wireshark_frame_size"] == "1.00 KiB"


def test_source_statistics(db):

    sources = [
        {
            "name": "windows-host",
            "device": "Windows Host",
            "enabled": True,
            "status": "ACTIVE"
        },
        {
            "name": "windows-wireshark",
            "device": "Windows Host",
            "enabled": True,
            "status": "STALE"
        },
        {
            "name": "windows-heartbeat",
            "device": "Windows Host",
            "enabled": True,
            "status": "ACTIVE"
        },
        {
            "name": "disabled-source",
            "device": "Windows Host",
            "enabled": False,
            "status": "DISABLED"
        }
    ]

    device = get_device_statistics(
        db,
        sources,
        now=NOW
    )[0]

    assert device["total_sources"] == 4
    assert device["enabled_sources"] == 3
    assert device["active_sources"] == 2


def test_events_by_source_and_summary(db):

    add_event(db, "win-001")
    add_event(db, "win-002")

    add_event(
        db,
        "suricata-001",
        source="suricata",
        category="flow",
        size=100
    )

    add_event(
        db,
        "kali-001",
        device="Kali Linux",
        source="journal"
    )

    # Unregistered devices are excluded.

    add_event(
        db,
        "other-001",
        device="Unregistered Device"
    )

    devices = get_device_statistics(
        db,
        now=NOW
    )

    windows = devices[0]

    assert windows["events_by_source"] == {
        "windows": 2,
        "suricata": 1
    }

    summary = get_statistics_summary(
        devices
    )

    assert summary["total_devices"] == 2
    assert summary["total_events"] == 4
    assert summary["suricata_flow_bytes"] == 100


def test_format_bytes():

    assert format_bytes(0) == "0 B"
    assert format_bytes(512) == "512 B"
    assert format_bytes(1024) == "1.00 KiB"

    assert format_bytes(
        1024 ** 2
    ) == "1.00 MiB"

    assert format_bytes(
        1024 ** 3
    ) == "1.00 GiB"

    assert format_bytes(
        1024 ** 4
    ) == "1.00 TiB"
