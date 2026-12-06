
"""
Mini SOC - Phase 7.3
Device Health Monitoring

Calculate device health from registered devices
and their recorded heartbeat events.
"""

import argparse
import sqlite3

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from contextlib import closing


ROOT = Path(__file__).resolve().parents[1]

OFFLINE_THRESHOLD = 90
CLOCK_TOLERANCE = 30


def utc_now():
    """Return current UTC time."""

    return datetime.now(timezone.utc)


def parse_timestamp(value):
    """Parse a timezone-aware timestamp into UTC."""

    if not isinstance(value, str) or not value:
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        return timestamp.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        return None


def calculate_status(
    last_seen,
    now=None,
    offline_threshold=OFFLINE_THRESHOLD,
    clock_tolerance=CLOCK_TOLERANCE
):
    """Calculate status and age of a heartbeat."""

    if offline_threshold <= 0 or clock_tolerance < 0:
        raise ValueError("Invalid heartbeat thresholds.")

    now = utc_now() if now is None else now

    if now.tzinfo is None:
        raise ValueError("Current time must have a timezone.")

    timestamp = parse_timestamp(last_seen)

    if timestamp is None:
        return "UNKNOWN", None

    age = (now - timestamp).total_seconds()

    if age < -clock_tolerance:
        return "CLOCK ERROR", round(age, 2)

    if age <= offline_threshold:
        return "ONLINE", round(age, 2)

    return "OFFLINE", round(age, 2)


def format_duration(seconds):
    """Convert seconds into a human-readable duration."""

    if seconds is None:
        return "N/A"

    if seconds < 0:
        return f"{abs(seconds):.1f}s ahead"

    seconds = int(seconds)

    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)

    parts = []

    if days:
        parts.append(f"{days}d")

    if hours:
        parts.append(f"{hours}h")

    if minutes:
        parts.append(f"{minutes}m")

    parts.append(f"{seconds}s")

    return " ".join(parts)


def get_device_health(db, now=None):
    """
    Return health information for registered devices.

    Only heartbeat events are used to calculate
    device responsiveness.
    """

    now = utc_now() if now is None else now

    devices = db.execute("""
        SELECT
            device_id,
            device_name,
            device_type,
            os_family,
            registered_at
        FROM devices
        ORDER BY device_id
    """).fetchall()

    results = []

    for device in devices:

        (
            device_id,
            device_name,
            device_type,
            os_family,
            registered_at
        ) = device

        heartbeat_count = 0
        valid_count = 0
        latest = None

        heartbeat_rows = db.execute("""
            SELECT timestamp
            FROM events
            WHERE device = ?
              AND category = 'heartbeat'
              AND source = 'heartbeat'
        """, (device_name,))

        for row in heartbeat_rows:

            heartbeat_count += 1

            timestamp = parse_timestamp(row[0])

            if timestamp is None:
                continue

            valid_count += 1

            if latest is None or timestamp > latest:
                latest = timestamp

        last_seen = (
            latest.isoformat()
            if latest is not None
            else None
        )

        status, age = calculate_status(
            last_seen,
            now=now
        )

        offline_duration = None

        if status == "OFFLINE":
            offline_duration = round(
                max(0, age - OFFLINE_THRESHOLD),
                2
            )

        results.append({
            "device_id": device_id,
            "device_name": device_name,
            "device_type": device_type,
            "os_family": os_family,
            "registered_at": registered_at,
            "heartbeat_count": heartbeat_count,
            "valid_heartbeat_count": valid_count,
            "last_seen": last_seen,
            "heartbeat_age": age,
            "heartbeat_age_text": format_duration(age),
            "offline_duration": offline_duration,
            "status": status
        })

    return results


def get_health_summary(devices):
    """Summarize health status across devices."""

    counts = Counter(
        device["status"]
        for device in devices
    )

    return {
        "total_devices": len(devices),
        "online": counts["ONLINE"],
        "offline": counts["OFFLINE"],
        "unknown": counts["UNKNOWN"],
        "clock_error": counts["CLOCK ERROR"]
    }


def print_health_report(devices):
    """Print device health report."""

    summary = get_health_summary(devices)

    print("\n" + "=" * 70)
    print(" MINI SOC - DEVICE HEALTH MONITORING")
    print("=" * 70)

    print("Total devices :", summary["total_devices"])
    print("Online        :", summary["online"])
    print("Offline       :", summary["offline"])
    print("Unknown       :", summary["unknown"])
    print("Clock errors  :", summary["clock_error"])

    for device in devices:

        print("\n" + "-" * 70)

        print("Device ID       :", device["device_id"])
        print("Device Name     :", device["device_name"])
        print("Device Type     :", device["device_type"])
        print("OS Family       :", device["os_family"])
        print("Status          :", device["status"])

        print(
            "Total Heartbeats:",
            device["heartbeat_count"]
        )

        print(
            "Valid Heartbeats:",
            device["valid_heartbeat_count"]
        )

        print(
            "Last Seen       :",
            device["last_seen"] or "N/A"
        )

        print(
            "Heartbeat Age   :",
            device["heartbeat_age_text"]
        )

        if device["status"] == "OFFLINE":

            print(
                "Overdue Duration:",
                format_duration(
                    device["offline_duration"]
                )
            )

    print("\n" + "=" * 70)


def main():

    parser = argparse.ArgumentParser(
        description="Mini SOC Device Health Monitor"
    )

    parser.add_argument(
        "--database",
        default="data/private/live_v2.sqlite3"
    )

    args = parser.parse_args()

    database = Path(args.database).expanduser()

    if not database.is_absolute():
        database = ROOT / database

    if not database.is_file():
        parser.error("Database not found.")

    database_uri = (
        database.resolve().as_uri() + "?mode=ro"
    )

    try:

        with closing(
            sqlite3.connect(
                database_uri,
                uri=True,
                timeout=10
            )
        ) as db:

            devices = get_device_health(db)

            print_health_report(devices)

    except (sqlite3.Error, ValueError) as exc:

        parser.error(str(exc))


if __name__ == "__main__":
    main()
