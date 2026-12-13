
"""
Mini SOC - Phase 7.7
Automated Health Alert Engine.

Monitor registered devices and configured sources.
Create, update and resolve operational alerts.
"""

import argparse
import sqlite3
import time
import os

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

from .live_monitor import load_config
from .device_health import get_device_health
from .source_health import get_source_health


ROOT = Path(__file__).resolve().parents[1]

RULES = {
    ("DEVICE", "OFFLINE"): (
        "SOC-HEALTH-01",
        "HIGH",
        "Device heartbeat is overdue"
    ),
    ("DEVICE", "CLOCK ERROR"): (
        "SOC-HEALTH-02",
        "MEDIUM",
        "Device clock mismatch detected"
    ),
    ("SOURCE", "STALE"): (
        "SOC-HEALTH-03",
        "MEDIUM",
        "Data source freshness threshold exceeded"
    ),
    ("SOURCE", "ERROR"): (
        "SOC-HEALTH-04",
        "HIGH",
        "Data source reported an error"
    ),
    ("SOURCE", "WAITING"): (
        "SOC-HEALTH-05",
        "LOW",
        "Data source is waiting for input"
    )
}


def utc_now():
    return datetime.now(timezone.utc)


def database_path(config):

    path = Path(config["database"]).expanduser()

    if not path.is_absolute():
        path = ROOT / path

    return path.resolve()


def initialize_health_alerts(db):
    """Create operational alert storage."""

    db.executescript("""
        CREATE TABLE IF NOT EXISTS health_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            target_name TEXT NOT NULL,
            device_name TEXT NOT NULL,

            rule TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            condition TEXT NOT NULL,
            detail TEXT NOT NULL,

            state TEXT NOT NULL
                CHECK (
                    state IN (
                        'OPEN',
                        'RESOLVED',
                        'CLOSED'
                    )
                ),

            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            closed_at TEXT,
            resolution_reason TEXT
        );

        CREATE UNIQUE INDEX IF NOT EXISTS
            idx_health_alert_open_target
        ON health_alerts (
            target_type,
            target_id
        )
        WHERE state = 'OPEN';

        CREATE INDEX IF NOT EXISTS
            idx_health_alert_state
        ON health_alerts (
            state,
            last_seen
        );
    """)

    db.commit()


def build_observations(devices, sources):
    """Convert health reports into alert observations."""

    observations = []

    for device in devices:

        observations.append({
            "target_type": "DEVICE",
            "target_id": device["device_id"],
            "target_name": device["device_name"],
            "device_name": device["device_name"],
            "status": device["status"],
            "detail": (
                "Heartbeat age: "
                + device.get(
                    "heartbeat_age_text",
                    "N/A"
                )
            )
        })

    for source in sources:

        observations.append({
            "target_type": "SOURCE",
            "target_id": source["name"],
            "target_name": source["name"],
            "device_name": source["device"],
            "status": source["status"],
            "detail": source.get("reason", "")
        })

    return observations


def sync_health_alerts(
    db,
    devices,
    sources,
    now=None
):
    """Maintain one open alert per affected target."""

    now = utc_now() if now is None else now
    timestamp = now.isoformat()

    observations = build_observations(
        devices,
        sources
    )

    result = {
        "created": 0,
        "updated": 0,
        "resolved": 0,
        "closed": 0
    }

    seen_targets = set()

    with db:

        db.execute("BEGIN IMMEDIATE")

        for item in observations:

            target_type = item["target_type"]
            target_id = item["target_id"]
            status = item["status"]

            seen_targets.add(
                (target_type, target_id)
            )

            existing = db.execute("""
                SELECT id
                FROM health_alerts
                WHERE target_type = ?
                  AND target_id = ?
                  AND state = 'OPEN'
            """, (
                target_type,
                target_id
            )).fetchone()

            rule_info = RULES.get(
                (target_type, status)
            )

            # Create or update an unhealthy condition.

            if rule_info is not None:

                rule, severity, title = rule_info

                if existing is None:

                    db.execute("""
                        INSERT INTO health_alerts (
                            target_type,
                            target_id,
                            target_name,
                            device_name,
                            rule,
                            severity,
                            title,
                            condition,
                            detail,
                            state,
                            first_seen,
                            last_seen
                        )
                        VALUES (
                            ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, 'OPEN', ?, ?
                        )
                    """, (
                        target_type,
                        target_id,
                        item["target_name"],
                        item["device_name"],
                        rule,
                        severity,
                        title,
                        status,
                        item["detail"],
                        timestamp,
                        timestamp
                    ))

                    result["created"] += 1

                else:

                    db.execute("""
                        UPDATE health_alerts
                        SET target_name = ?,
                            device_name = ?,
                            rule = ?,
                            severity = ?,
                            title = ?,
                            condition = ?,
                            detail = ?,
                            last_seen = ?
                        WHERE id = ?
                    """, (
                        item["target_name"],
                        item["device_name"],
                        rule,
                        severity,
                        title,
                        status,
                        item["detail"],
                        timestamp,
                        existing[0]
                    ))

                    result["updated"] += 1

                continue

            if existing is None:
                continue

            # Resolve only after confirmed recovery.

            recovered = (
                target_type == "DEVICE"
                and status == "ONLINE"
            ) or (
                target_type == "SOURCE"
                and status == "ACTIVE"
            )

            if recovered:

                db.execute("""
                    UPDATE health_alerts
                    SET state = 'RESOLVED',
                        closed_at = ?,
                        resolution_reason = ?
                    WHERE id = ?
                """, (
                    timestamp,
                    f"Recovered to {status}",
                    existing[0]
                ))

                result["resolved"] += 1

            elif status == "DISABLED":

                db.execute("""
                    UPDATE health_alerts
                    SET state = 'CLOSED',
                        closed_at = ?,
                        resolution_reason = ?
                    WHERE id = ?
                """, (
                    timestamp,
                    "Source disabled in configuration",
                    existing[0]
                ))

                result["closed"] += 1

            # UNKNOWN is not evidence of recovery.
            # Preserve the existing alert.

        # Close alerts for targets removed from
        # the current registry or configuration.

        open_rows = db.execute("""
            SELECT id, target_type, target_id
            FROM health_alerts
            WHERE state = 'OPEN'
        """).fetchall()

        for alert_id, target_type, target_id in open_rows:

            if (
                target_type,
                target_id
            ) not in seen_targets:

                db.execute("""
                    UPDATE health_alerts
                    SET state = 'CLOSED',
                        closed_at = ?,
                        resolution_reason = ?
                    WHERE id = ?
                """, (
                    timestamp,
                    "Target no longer configured",
                    alert_id
                ))

                result["closed"] += 1

    return result


def get_alert_summary(db):

    summary = {
        "total": 0,
        "open": 0,
        "resolved": 0,
        "closed": 0
    }

    rows = db.execute("""
        SELECT state, COUNT(*)
        FROM health_alerts
        GROUP BY state
    """)

    for state, count in rows:

        summary[state.lower()] = count
        summary["total"] += count

    return summary


def run_health_check(db, config):

    now = utc_now()

    # Read a consistent SQLite snapshot.
    # End the read transaction before writing.

    with db:

        db.execute("BEGIN")

        devices = get_device_health(
            db,
            now=now
        )

        sources = get_source_health(
            db,
            config,
            now=now
        )

    changes = sync_health_alerts(
        db,
        devices,
        sources,
        now=now
    )

    summary = get_alert_summary(db)

    print(
        f"[{now.strftime('%H:%M:%S UTC')}] "
        f"Created: {changes['created']} | "
        f"Updated: {changes['updated']} | "
        f"Resolved: {changes['resolved']} | "
        f"Closed: {changes['closed']} | "
        f"Open alerts: {summary['open']}",
        flush=True
    )


def main():

    parser = argparse.ArgumentParser(
        description="Mini SOC Health Alert Engine"
    )

    parser.add_argument(
        "--config",
        default="config.live.local.json"
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=10
    )

    parser.add_argument(
        "--once",
        action="store_true"
    )

    args = parser.parse_args()

    if not 5 <= args.interval <= 3600:

        parser.error(
            "Interval must be between 5 and 3600 seconds."
        )

    os.umask(0o077)

    config_path = Path(args.config).expanduser()

    if not config_path.is_absolute():
        config_path = ROOT / config_path

    try:

        config = load_config(config_path)

        database = database_path(config)

        if not database.is_file():
            raise FileNotFoundError(
                "Live database not found."
            )

        uri = database.as_uri() + "?mode=rw"

        with closing(
            sqlite3.connect(
                uri,
                uri=True,
                timeout=10
            )
        ) as db:

            db.execute("PRAGMA busy_timeout=10000")

            initialize_health_alerts(db)

            print("=" * 65)
            print(" MINI SOC - HEALTH ALERT ENGINE")
            print("=" * 65)
            print(f"Interval: {args.interval} seconds")
            print("Press Ctrl+C to stop.\n")

            while True:

                try:

                    config = load_config(
                        config_path
                    )

                    if database_path(config) != database:
                        raise ValueError(
                            "Database changed. "
                            "Restart Health Alert Engine."
                        )

                    run_health_check(
                        db,
                        config
                    )

                except (
                    sqlite3.Error,
                    OSError,
                    ValueError,
                    KeyError
                ) as exc:

                    db.rollback()

                    if args.once:
                        raise

                    print(
                        "Health check failed:",
                        type(exc).__name__,
                        flush=True
                    )

                if args.once:
                    break

                time.sleep(args.interval)

    except KeyboardInterrupt:

        print("\nHealth Alert Engine stopped.")

    except (
        sqlite3.Error,
        OSError,
        ValueError,
        KeyError
    ) as exc:

        parser.error(str(exc))


if __name__ == "__main__":
    main()
