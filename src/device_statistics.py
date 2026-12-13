
"""
Mini SOC - Phase 7.5
Device Statistics Monitoring.

Aggregate events, alerts, heartbeats,
network metadata and source health
for explicitly registered devices.
"""

import argparse
import sqlite3

from pathlib import Path
from contextlib import closing
from collections import defaultdict

from .live_monitor import load_config

from .device_health import (
    get_device_health
)

from .source_health import (
    get_source_health
)


ROOT = Path(__file__).resolve().parents[1]


def format_bytes(value):
    """Format byte counts using binary units."""

    size = float(value or 0)

    units = [
        "B",
        "KiB",
        "MiB",
        "GiB",
        "TiB"
    ]

    for unit in units:

        if size < 1024 or unit == "TiB":

            if unit == "B":
                return f"{size:.0f} B"

            return f"{size:.2f} {unit}"

        size /= 1024


def get_device_statistics(db, sources=None, now=None):
    """
    Return historical statistics for registered devices.

    Events and alerts are aggregated separately
    to prevent duplicate event counts.

    Suricata flow bytes and Wireshark frame bytes
    are intentionally kept separate.
    """

    sources = [] if sources is None else sources

    devices = get_device_health(
        db,
        now=now
    )

    event_stats = defaultdict(list)

    event_rows = db.execute("""
        SELECT
            e.device,
            e.source,
            COUNT(*) AS event_count,

            SUM(
                CASE
                    WHEN e.source = 'heartbeat'
                         AND e.category = 'heartbeat'
                    THEN 1
                    ELSE 0
                END
            ) AS heartbeat_count,

            SUM(
                CASE
                    WHEN e.source = 'suricata'
                         AND e.category = 'flow'
                    THEN e.bytes
                    ELSE 0
                END
            ) AS flow_bytes,

            SUM(
                CASE
                    WHEN e.source = 'wireshark'
                         AND e.category = 'packet_metadata'
                    THEN e.bytes
                    ELSE 0
                END
            ) AS frame_bytes

        FROM events e

        INNER JOIN devices d
            ON e.device = d.device_name

        GROUP BY e.device, e.source
    """)

    for row in event_rows:

        (
            device_name,
            source,
            event_count,
            heartbeat_count,
            flow_bytes,
            frame_bytes
        ) = row

        event_stats[device_name].append({
            "source": source,
            "events": event_count,
            "heartbeats": heartbeat_count or 0,
            "flow_bytes": flow_bytes or 0,
            "frame_bytes": frame_bytes or 0
        })

    alert_stats = defaultdict(dict)

    alert_rows = db.execute("""
        SELECT
            e.device,
            UPPER(a.severity),
            COUNT(*)

        FROM alerts a

        INNER JOIN events e
            ON a.event_id = e.id

        INNER JOIN devices d
            ON e.device = d.device_name

        GROUP BY e.device, UPPER(a.severity)
    """)

    for device_name, severity, count in alert_rows:

        alert_stats[device_name][severity] = count

    source_stats = defaultdict(list)

    for source in sources:

        source_stats[source["device"]].append(
            source
        )

    results = []

    for device in devices:

        name = device["device_name"]

        events = event_stats.get(name, [])

        alerts = alert_stats.get(name, {})

        device_sources = source_stats.get(
            name,
            []
        )

        enabled_sources = [
            source
            for source in device_sources
            if source.get("enabled", True)
        ]

        active_sources = [
            source
            for source in enabled_sources
            if source["status"] == "ACTIVE"
        ]

        total_events = sum(
            row["events"]
            for row in events
        )

        total_alerts = sum(
            alerts.values()
        )

        total_heartbeats = sum(
            row["heartbeats"]
            for row in events
        )

        suricata_bytes = sum(
            row["flow_bytes"]
            for row in events
        )

        wireshark_bytes = sum(
            row["frame_bytes"]
            for row in events
        )

        source_breakdown = {
            row["source"]: row["events"]
            for row in sorted(
                events,
                key=lambda item: (
                    -item["events"],
                    item["source"]
                )
            )
        }

        result = dict(device)

        result.update({
            "total_events": total_events,
            "total_alerts": total_alerts,

            "high_alerts": alerts.get("HIGH", 0),
            "medium_alerts": alerts.get("MEDIUM", 0),
            "low_alerts": alerts.get("LOW", 0),

            "other_alerts": sum(
                count
                for severity, count in alerts.items()
                if severity not in (
                    "HIGH",
                    "MEDIUM",
                    "LOW"
                )
            ),

            "total_heartbeats": total_heartbeats,

            "suricata_flow_bytes": suricata_bytes,
            "wireshark_frame_bytes": wireshark_bytes,

            "suricata_flow_size": format_bytes(
                suricata_bytes
            ),

            "wireshark_frame_size": format_bytes(
                wireshark_bytes
            ),

            "total_sources": len(device_sources),
            "enabled_sources": len(enabled_sources),
            "active_sources": len(active_sources),

            "events_by_source": source_breakdown,

            "alerts_by_severity": alerts,

            "source_details": device_sources
        })

        results.append(result)

    return results


def get_statistics_summary(devices):
    """Summarize statistics across enrolled devices."""

    fields = (
        "total_events",
        "total_alerts",
        "high_alerts",
        "medium_alerts",
        "low_alerts",
        "other_alerts",
        "total_heartbeats",
        "suricata_flow_bytes",
        "wireshark_frame_bytes",
        "total_sources",
        "enabled_sources",
        "active_sources"
    )

    summary = {
        "total_devices": len(devices)
    }

    for field in fields:

        summary[field] = sum(
            device[field]
            for device in devices
        )

    return summary


def print_statistics_report(devices):
    """Display device statistics in the terminal."""

    summary = get_statistics_summary(devices)

    print("\n" + "=" * 76)
    print(" MINI SOC - DEVICE STATISTICS")
    print("=" * 76)

    print(
        "Registered devices :",
        summary["total_devices"]
    )

    print(
        "Total events       :",
        summary["total_events"]
    )

    print(
        "Total alerts       :",
        summary["total_alerts"]
    )

    print(
        "Total heartbeats   :",
        summary["total_heartbeats"]
    )

    print(
        "Active sources     :",
        f'{summary["active_sources"]}/'
        f'{summary["enabled_sources"]}'
    )

    print(
        "Suricata Flow Bytes:",
        format_bytes(
            summary["suricata_flow_bytes"]
        )
    )

    print(
        "Wireshark Frames   :",
        format_bytes(
            summary["wireshark_frame_bytes"]
        )
    )

    for device in devices:

        print("\n" + "-" * 76)

        print("Device ID       :", device["device_id"])
        print("Device Name     :", device["device_name"])
        print("Device Type     :", device["device_type"])
        print("OS Family       :", device["os_family"])
        print("Status          :", device["status"])

        print(
            "Last Seen       :",
            device["last_seen"] or "N/A"
        )

        print(
            "Heartbeat Age   :",
            device["heartbeat_age_text"]
        )

        print("\n[EVENT STATISTICS]")

        print(
            "Total Events    :",
            device["total_events"]
        )

        print(
            "Heartbeats      :",
            device["total_heartbeats"]
        )

        print("\n[ALERT STATISTICS]")

        print("Total Alerts    :", device["total_alerts"])
        print("HIGH            :", device["high_alerts"])
        print("MEDIUM          :", device["medium_alerts"])
        print("LOW             :", device["low_alerts"])
        print("OTHER           :", device["other_alerts"])

        print("\n[NETWORK STATISTICS]")

        print(
            "Suricata Flow   :",
            device["suricata_flow_size"]
        )

        print(
            "Wireshark Frames:",
            device["wireshark_frame_size"]
        )

        print("\n[EVENTS BY SOURCE]")

        for source, count in device[
            "events_by_source"
        ].items():

            print(f"{source:<20}: {count}")

        print("\n[SOURCE HEALTH]")

        print(
            "Active Sources  :",
            f'{device["active_sources"]}/'
            f'{device["enabled_sources"]}'
        )

        for source in device["source_details"]:

            print(
                f'{source["name"]:<25} '
                f'{source["status"]}'
            )

    print("\n" + "=" * 76)


def main():

    parser = argparse.ArgumentParser(
        description="Mini SOC Device Statistics"
    )

    parser.add_argument(
        "--config",
        default="config.live.local.json"
    )

    args = parser.parse_args()

    try:

        config_path = Path(
            args.config
        ).expanduser()

        if not config_path.is_absolute():

            config_path = ROOT / config_path

        config = load_config(config_path)

        database = Path(
            config["database"]
        ).expanduser()

        if not database.is_absolute():

            database = ROOT / database

        if not database.is_file():

            parser.error("Database not found.")

        database_uri = (
            database.resolve().as_uri() + "?mode=ro"
        )

        with closing(
            sqlite3.connect(
                database_uri,
                uri=True,
                timeout=10
            )
        ) as db:

            db.execute("BEGIN")

            sources = get_source_health(
                db,
                config
            )

            devices = get_device_statistics(
                db,
                sources
            )

            print_statistics_report(devices)

    except (
        sqlite3.Error,
        ValueError,
        KeyError,
        OSError
    ) as exc:

        parser.error(str(exc))


if __name__ == "__main__":
    main()
