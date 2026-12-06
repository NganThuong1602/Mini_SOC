
"""
Mini SOC - Phase 7.4
Source Health Monitoring.

Monitor the freshness and availability
of explicitly configured data sources.
"""

import argparse
import sqlite3
import stat

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from contextlib import closing

from .live_monitor import load_config

from .device_health import (
    parse_timestamp,
    format_duration
)


ROOT = Path(__file__).resolve().parents[1]

FILE_STALE_THRESHOLD = 90
MIN_POLL_THRESHOLD = 30
CLOCK_TOLERANCE = 30

STATUSES = (
    "ACTIVE",
    "STALE",
    "ERROR",
    "WAITING",
    "DISABLED",
    "UNKNOWN"
)


def utc_now():
    return datetime.now(timezone.utc)


def calculate_age(timestamp, now):

    parsed = parse_timestamp(timestamp)

    if parsed is None:
        return None

    return round(
        (now - parsed).total_seconds(),
        2
    )


def get_file_information(path, now):
    """Inspect file metadata without reading its contents."""

    result = {
        "file_exists": None,
        "file_size": None,
        "file_updated": None,
        "file_age": None,
        "file_error": None
    }

    if not path:
        return result

    try:

        info = Path(path).stat()

        if not stat.S_ISREG(info.st_mode):
            result["file_error"] = "Not a regular file"
            return result

        modified = datetime.fromtimestamp(
            info.st_mtime,
            tz=timezone.utc
        )

        result.update({
            "file_exists": True,
            "file_size": info.st_size,
            "file_updated": modified.isoformat(),
            "file_age": round(
                (now - modified).total_seconds(),
                2
            )
        })

    except FileNotFoundError:

        result["file_exists"] = False

    except OSError as exc:

        result["file_error"] = type(exc).__name__

    return result


def classify_source(
    source,
    information,
    poll_threshold,
    file_threshold
):
    """Classify a configured data source."""

    if not source.get("enabled", True):

        return (
            "DISABLED",
            "Source disabled in configuration"
        )

    collector_status = information["collector_status"]
    poll_age = information["poll_age"]

    if collector_status is None:

        return (
            "UNKNOWN",
            "Collector has not checked this source"
        )

    if poll_age is None or poll_age < -CLOCK_TOLERANCE:

        return (
            "UNKNOWN",
            "Invalid collector timestamp"
        )

    if poll_age > poll_threshold:

        return (
            "STALE",
            "Collector polling is overdue"
        )

    if collector_status == "ERROR":

        return (
            "ERROR",
            "Collector reported a source error"
        )

    if collector_status == "WAITING":

        return (
            "WAITING",
            "Collector is waiting for source data"
        )

    if collector_status != "OK":

        return (
            "UNKNOWN",
            "Unrecognized collector status"
        )

    success_age = information["success_age"]

    if success_age is None or success_age < -CLOCK_TOLERANCE:

        return (
            "UNKNOWN",
            "Invalid last successful read timestamp"
        )

    if success_age > poll_threshold:

        return (
            "STALE",
            "Last successful read is overdue"
        )

    # Journal can be quiet without being unhealthy.
    # Successful polling is enough for this source.

    if source["kind"] == "journal":

        return (
            "ACTIVE",
            "Journal polling is healthy"
        )

    if information["file_error"]:

        return (
            "ERROR",
            information["file_error"]
        )

    if information["file_exists"] is False:

        return (
            "WAITING",
            "Source file does not exist"
        )

    file_age = information["file_age"]

    if file_age is None:

        return (
            "UNKNOWN",
            "Source file timestamp unavailable"
        )

    if file_age < -CLOCK_TOLERANCE:

        return (
            "UNKNOWN",
            "Source file timestamp is ahead of clock"
        )

    if file_age > file_threshold:

        return (
            "STALE",
            "Source file has not been updated recently"
        )

    return (
        "ACTIVE",
        "Collector and source file are fresh"
    )


def get_source_health(db, config, now=None):
    """
    Return health information for all configured sources.

    Configuration determines which sources are enabled.
    SQLite supplies collector status and polling times.
    File metadata supplies an additional freshness signal.
    """

    now = utc_now() if now is None else now

    interval = float(
        config.get("interval", 5)
    )

    poll_threshold = max(
        MIN_POLL_THRESHOLD,
        interval * 3
    )

    rows = db.execute("""
        SELECT
            name,
            status,
            last_poll,
            last_success
        FROM sources
    """).fetchall()

    stored_sources = {
        row[0]: {
            "status": row[1],
            "last_poll": row[2],
            "last_success": row[3]
        }
        for row in rows
    }

    results = []

    for source in config["sources"]:

        name = source["name"]

        stored = stored_sources.get(name, {})

        last_poll = stored.get("last_poll")
        last_success = stored.get("last_success")

        file_threshold = float(
            source.get(
                "stale_after_seconds",
                FILE_STALE_THRESHOLD
            )
        )

        if not 0 < file_threshold < float("inf"):
            raise ValueError(
                f"Invalid stale threshold: {name}"
            )

        enabled = source.get("enabled", True)

        path = (
            source.get("path")
            if enabled and source["kind"] != "journal"
            else None
        )

        information = {
            "name": name,
            "device": source["device"],
            "kind": source["kind"],
            "enabled": enabled,
            "collector_status": stored.get("status"),
            "last_poll": last_poll,
            "last_success": last_success,
            "poll_age": calculate_age(last_poll, now),
            "success_age": calculate_age(last_success, now),
            "poll_threshold": poll_threshold,
            "file_threshold": file_threshold
        }

        information.update(
            get_file_information(path, now)
        )

        status, reason = classify_source(
            source,
            information,
            poll_threshold,
            file_threshold
        )

        information["status"] = status
        information["reason"] = reason

        results.append(information)

    return results


def get_source_summary(sources):

    counts = Counter(
        source["status"]
        for source in sources
    )

    summary = {
        "total": len(sources),
        "enabled": sum(
            bool(source["enabled"])
            for source in sources
        )
    }

    for status in STATUSES:

        summary[status.lower()] = counts[status]

    return summary


def print_source_report(sources):

    summary = get_source_summary(sources)

    print("\n" + "=" * 72)
    print(" MINI SOC - SOURCE HEALTH MONITORING")
    print("=" * 72)

    print("Total sources :", summary["total"])
    print("Enabled       :", summary["enabled"])
    print("Active        :", summary["active"])
    print("Stale         :", summary["stale"])
    print("Error         :", summary["error"])
    print("Waiting       :", summary["waiting"])
    print("Disabled      :", summary["disabled"])
    print("Unknown       :", summary["unknown"])

    for source in sources:

        print("\n" + "-" * 72)

        print("Source Name     :", source["name"])
        print("Device          :", source["device"])
        print("Source Type     :", source["kind"])
        print("Enabled         :", source["enabled"])
        print("Health Status   :", source["status"])

        print(
            "Collector Status:",
            source["collector_status"] or "N/A"
        )

        print(
            "Last Poll       :",
            source["last_poll"] or "N/A"
        )

        print(
            "Poll Age        :",
            format_duration(source["poll_age"])
        )

        print(
            "Last Success    :",
            source["last_success"] or "N/A"
        )

        print(
            "File Updated    :",
            source["file_updated"] or "N/A"
        )

        print(
            "File Age        :",
            format_duration(source["file_age"])
        )

        size = source["file_size"]

        print(
            "File Size       :",
            f"{size:,} bytes"
            if size is not None
            else "N/A"
        )

        print("Reason          :", source["reason"])

    print("\n" + "=" * 72)


def main():

    parser = argparse.ArgumentParser(
        description="Mini SOC Source Health Monitor"
    )

    parser.add_argument(
        "--config",
        default="config.live.local.json"
    )

    args = parser.parse_args()

    try:

        config_path = Path(args.config).expanduser()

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

            sources = get_source_health(
                db,
                config
            )

            print_source_report(sources)

    except (sqlite3.Error, ValueError, OSError, KeyError) as exc:

        parser.error(str(exc))


if __name__ == "__main__":
    main()
