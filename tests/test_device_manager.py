
"""
Automated tests for Mini SOC Device Registry.
"""

import pytest

from src.live_store import connect

from src.device_manager import (
    initialize_device_table,
    validate_devices,
    sync_registry,
    list_devices
)


def sample_devices():

    return [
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
    ]


@pytest.fixture
def db(tmp_path):

    connection = connect(
        tmp_path / "test_devices.sqlite3"
    )

    initialize_device_table(connection)

    yield connection

    connection.close()


def test_device_registration(db):

    new_count, existing_count = sync_registry(
        db,
        sample_devices()
    )

    assert new_count == 2
    assert existing_count == 0

    devices = list_devices(db)

    assert len(devices) == 2

    assert devices[0]["device_id"] == "DEV-001"
    assert devices[1]["device_id"] == "DEV-002"


def test_device_deduplication(db):

    sync_registry(db, sample_devices())

    before = list_devices(db)

    new_count, existing_count = sync_registry(
        db,
        sample_devices()
    )

    after = list_devices(db)

    assert new_count == 0
    assert existing_count == 2

    assert len(after) == 2
    assert before == after


def test_duplicate_device_id():

    devices = sample_devices()

    devices[1]["device_id"] = "DEV-001"

    with pytest.raises(
        ValueError,
        match="Duplicate device ID"
    ):
        validate_devices(devices)


def test_duplicate_device_name():

    devices = sample_devices()

    devices[1]["device_name"] = "Windows Host"

    with pytest.raises(
        ValueError,
        match="Duplicate device name"
    ):
        validate_devices(devices)


def test_missing_device_field():

    devices = sample_devices()

    del devices[0]["os_family"]

    with pytest.raises(
        ValueError,
        match="os_family"
    ):
        validate_devices(devices)


def test_update_device_information(db):

    devices = sample_devices()

    sync_registry(db, devices)

    devices[0]["os_family"] = "Windows 11"

    new_count, existing_count = sync_registry(
        db,
        devices
    )

    registered = list_devices(db)

    assert new_count == 0
    assert existing_count == 2

    assert registered[0]["os_family"] == "Windows 11"


def test_prevent_device_rename(db):

    devices = sample_devices()

    sync_registry(db, devices)

    devices[0]["device_name"] = "Different Device"

    with pytest.raises(
        ValueError,
        match="Cannot rename existing device"
    ):
        sync_registry(db, devices)

    assert list_devices(db)[0]["device_name"] == (
        "Windows Host"
    )


def test_existing_events_preserved(db):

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
        "test-event-001",
        "2026-12-07T00:00:00Z",
        "journal",
        "Kali Linux",
        "system",
        "INFO",
        "Synthetic test event",
        "",
        0,
        "2026-12-07T00:00:00Z"
    ))

    db.commit()

    sync_registry(db, sample_devices())

    count = db.execute("""
        SELECT COUNT(*) FROM events
    """).fetchone()[0]

    assert count == 1
