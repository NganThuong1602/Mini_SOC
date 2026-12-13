
"""Continuous defensive correlation of authorized local event records."""

import argparse
import hashlib
import json
import os
import sqlite3
import time

from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .detection_registry import (
    DEFAULT_CONFIG,
    load_rules
)

from .correlation_engine import correlate

from .correlation_store import (
    initialize_store,
    get_state,
    reconcile_findings
)


ROOT = Path(__file__).resolve().parents[1]

DEFAULT_DATABASE = (
    ROOT / "data/private/live_v2.sqlite3"
)

DEFAULT_OUTPUT = (
    ROOT / "data/private/correlation.sqlite3"
)


# ==========================================================
# DATABASE PATH VALIDATION
# ==========================================================

def validate_paths(database, output):

    database = Path(database).resolve()

    output = Path(output).resolve()

    if not database.is_file():

        raise FileNotFoundError(
            f"Input database not found: {database}"
        )

    if (
        database == output
        or (
            output.exists()
            and database.samefile(output)
        )
    ):

        raise ValueError(
            "Input and output databases must differ"
        )

    return database, output


# ==========================================================
# READ CONSISTENT EVENT SNAPSHOT
# ==========================================================

def read_snapshot(database, rules):

    database = Path(database).resolve()

    uri = database.as_uri() + "?mode=ro"

    categories = sorted({

        rule.category

        for rule in rules

        if rule.enabled

    })

    with closing(
        sqlite3.connect(
            uri,
            uri=True,
            timeout=10
        )
    ) as db:

        db.row_factory = sqlite3.Row

        db.execute("PRAGMA query_only = ON")

        db.execute("BEGIN")

        devices = {

            row["device_name"]

            for row in db.execute("""

                SELECT device_name

                FROM devices

                ORDER BY device_name

            """)

        }

        if not categories:

            return devices, []

        placeholders = ",".join(
            "?" for _ in categories
        )

        rows = db.execute(f"""

            SELECT

                e.id,

                e.timestamp,

                e.device,

                e.category

            FROM events AS e

            INNER JOIN devices AS d

                ON e.device = d.device_name

            WHERE e.category IN ({placeholders})

            ORDER BY e.id

        """, categories).fetchall()

        events = [
            dict(row)
            for row in rows
        ]

        return devices, events


# ==========================================================
# SNAPSHOT FINGERPRINT
# ==========================================================

def make_fingerprint(devices, events, rules):

    payload = {

        "engine_version": 1,

        "devices": sorted(devices),

        "rules": [

            asdict(rule)

            for rule in sorted(
                rules,
                key=lambda r: r.rule_id
            )

        ],

        "events": sorted(
            events,
            key=lambda e: e["id"]
        ),

    }

    encoded = json.dumps(

        payload,

        sort_keys=True,

        separators=(",", ":"),

        ensure_ascii=False

    ).encode("utf-8")

    return hashlib.sha256(
        encoded
    ).hexdigest()


# ==========================================================
# RUN ONE ANALYSIS CYCLE
# ==========================================================

def run_once(database, output_db, rules):

    rules = tuple(rules)

    devices, events = read_snapshot(
        database,
        rules
    )

    fingerprint = make_fingerprint(
        devices,
        events,
        rules
    )

    previous = get_state(output_db)

    # Avoid recalculation when input data is unchanged

    if (
        previous is not None
        and previous["fingerprint"] == fingerprint
    ):

        return {

            "skipped": True,

            "devices": len(devices),

            "events": len(events),

            "created": 0,

            "removed": 0,

            "retained": previous["finding_count"],

            "total": previous["finding_count"],

        }

    # Re-evaluate changed data in chronological order

    findings = correlate(
        events,
        rules,
        devices
    )

    result = reconcile_findings(

        output_db,

        findings,

        fingerprint,

        len(events)

    )

    return {

        "skipped": False,

        "devices": len(devices),

        "events": len(events),

        **result,

    }


# ==========================================================
# CONSOLE OUTPUT
# ==========================================================

def print_result(result):

    stamp = datetime.now(
        timezone.utc
    ).strftime("%H:%M:%S UTC")

    print(

        f"[{stamp}] "

        f"Devices: {result['devices']} | "

        f"Candidate events: {result['events']} | "

        f"Created: {result['created']} | "

        f"Removed: {result['removed']} | "

        f"Retained: {result['retained']} | "

        f"Total findings: {result['total']}",

        flush=True

    )

    if result["skipped"]:

        print(
            "  No relevant changes. Analysis reused.",
            flush=True
        )


# ==========================================================
# MAIN MONITOR
# ==========================================================

def main():

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_DATABASE
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT
    )

    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=15
    )

    parser.add_argument(
        "--once",
        action="store_true"
    )

    args = parser.parse_args()

    if not 5 <= args.interval <= 3600:

        parser.error(
            "Interval must be between 5 and 3600 seconds"
        )

    os.umask(0o077)

    try:

        database, output = validate_paths(
            args.database,
            args.output
        )

        # Validate configuration before creating storage

        load_rules(args.config)

        output.parent.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700
        )

        with closing(

            sqlite3.connect(
                output,
                timeout=10
            )

        ) as db:

            db.execute(
                "PRAGMA busy_timeout = 10000"
            )

            db.execute(
                "PRAGMA journal_mode = WAL"
            )

            initialize_store(db)

            print("=" * 60)

            print(
                "MINI SOC | LIVE CORRELATION MONITOR"
            )

            print("=" * 60)

            print(f"Input: {database}")

            print(f"Output: {output}")

            print(f"Interval: {args.interval}s")

            print("Input database: READ ONLY")

            print("-" * 60)

            while True:

                rules = load_rules(args.config)

                result = run_once(
                    database,
                    db,
                    rules
                )

                print_result(result)

                if args.once:
                    break

                time.sleep(args.interval)

    except KeyboardInterrupt:

        print(
            "\nCorrelation Monitor stopped."
        )

    except (OSError, ValueError, sqlite3.Error) as exc:

        parser.exit(
            1,
            f"Correlation error: {exc}\n"
        )


if __name__ == "__main__":
    main()
