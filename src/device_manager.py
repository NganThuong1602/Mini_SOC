
"""
Mini SOC - Phase 7.1
Device Registry Management

Registers explicitly enrolled devices.
Preserves existing events, alerts and checkpoints.
"""

import argparse
import json
import os
import re

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

from .live_store import connect


ROOT = Path(__file__).resolve().parents[1]


def utc_now():
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def resolve_path(path):
    """Resolve a path relative to the project root."""
    path = Path(path).expanduser()

    if not path.is_absolute():
        path = ROOT / path

    return path


def initialize_device_table(db):
    """Create the device registry without deleting existing data."""

    db.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            device_name TEXT NOT NULL UNIQUE,
            device_type TEXT NOT NULL,
            os_family TEXT NOT NULL,
            registered_at TEXT NOT NULL
        )
    """)


def validate_devices(devices):
    """Validate device information before registration."""

    if not isinstance(devices, list):
        raise ValueError("Devices must be a list.")

    required_fields = (
        "device_id",
        "device_name",
        "device_type",
        "os_family"
    )

    seen_ids = set()
    seen_names = set()

    for device in devices:

        if not isinstance(device, dict):
            raise ValueError("Invalid device entry.")

        for field in required_fields:
            value = device.get(field)

            if (
                not isinstance(value, str)
                or not value.strip()
                or value != value.strip()
            ):
                raise ValueError(
                    f"Invalid or missing field: {field}"
                )

        device_id = device["device_id"]
        device_name = device["device_name"]

        if not re.fullmatch(r"DEV-[0-9]{3,}", device_id):
            raise ValueError(
                f"Invalid device ID: {device_id}"
            )

        if device_id in seen_ids:
            raise ValueError(
                f"Duplicate device ID: {device_id}"
            )

        if device_name in seen_names:
            raise ValueError(
                f"Duplicate device name: {device_name}"
            )

        seen_ids.add(device_id)
        seen_names.add(device_name)


def load_device_config(config_path):
    """Load the device registry configuration."""

    path = resolve_path(config_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Device configuration not found: {path}"
        )

    config = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    devices = config.get("devices")

    validate_devices(devices)

    return devices


def sync_registry(db, devices):
    """
    Register configured devices.

    Existing device IDs and names remain stable.
    Repeated synchronization does not create duplicates.
    """

    validate_devices(devices)

    initialize_device_table(db)

    new_count = 0
    existing_count = 0

    with db:

        for device in devices:

            device_id = device["device_id"]
            device_name = device["device_name"]

            existing = db.execute("""
                SELECT device_name
                FROM devices
                WHERE device_id = ?
            """, (device_id,)).fetchone()

            if existing is not None:
                if existing[0] != device_name:
                    raise ValueError(
                        f"Cannot rename existing device "
                        f"{device_id} without migration."
                    )

            name_owner = db.execute("""
                SELECT device_id
                FROM devices
                WHERE device_name = ?
            """, (device_name,)).fetchone()

            if (
                name_owner is not None
                and name_owner[0] != device_id
            ):
                raise ValueError(
                    f"Device name already registered: "
                    f"{device_name}"
                )

            if existing is None:

                db.execute("""
                    INSERT INTO devices (
                        device_id,
                        device_name,
                        device_type,
                        os_family,
                        registered_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    device_id,
                    device_name,
                    device["device_type"],
                    device["os_family"],
                    utc_now()
                ))

                new_count += 1

            else:

                db.execute("""
                    UPDATE devices
                    SET device_type = ?,
                        os_family = ?
                    WHERE device_id = ?
                """, (
                    device["device_type"],
                    device["os_family"],
                    device_id
                ))

                existing_count += 1

    return new_count, existing_count


def list_devices(db):
    """Return all registered devices."""

    rows = db.execute("""
        SELECT
            device_id,
            device_name,
            device_type,
            os_family,
            registered_at
        FROM devices
        ORDER BY device_id
    """).fetchall()

    return [dict(row) for row in rows]


def print_registry(db):
    """Display registered devices in the terminal."""

    devices = list_devices(db)

    print("\n" + "=" * 65)
    print(" MINI SOC - DEVICE REGISTRY")
    print("=" * 65)

    print(f"Total devices: {len(devices)}")

    for device in devices:

        print("\n" + "-" * 65)

        print("Device ID   :", device["device_id"])
        print("Device Name :", device["device_name"])
        print("Device Type :", device["device_type"])
        print("OS Family   :", device["os_family"])
        print("Registered  :", device["registered_at"])

    print("\n" + "=" * 65)


def main():

    parser = argparse.ArgumentParser(
        description="Mini SOC Device Registry"
    )

    parser.add_argument(
        "--config",
        default="config.devices.json"
    )

    parser.add_argument(
        "--database",
        default="data/private/live_v2.sqlite3"
    )

    args = parser.parse_args()

    os.umask(0o077)

    database = resolve_path(args.database)

    if not database.is_file():
        parser.error(
            f"Existing database not found: {database}"
        )

    try:

        devices = load_device_config(args.config)

        with closing(connect(database)) as db:

            new_count, existing_count = sync_registry(
                db,
                devices
            )

            print("\nDevice registry synchronized.")
            print(f"New devices      : {new_count}")
            print(f"Existing devices : {existing_count}")

            print_registry(db)

    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
