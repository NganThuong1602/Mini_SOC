
"""Read-only risk prioritization for registered Mini SOC devices."""

import argparse
import sqlite3

from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

DEFAULT_DATABASE = ROOT / "data/private/live_v2.sqlite3"

DEFAULT_CORRELATION = ROOT / "data/private/correlation.sqlite3"

SECURITY_WEIGHTS = {
    "LOW": 2,
    "MEDIUM": 8,
    "HIGH": 20,
}

CORRELATION_WEIGHTS = {
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 30,
}


# ==========================================================
# TIMESTAMP NORMALIZATION
# ==========================================================

def parse_time(value):

    if not isinstance(value, str):
        return None

    try:

        stamp = datetime.fromisoformat(value)

        if stamp.utcoffset() is None:
            return None

        return stamp.astimezone(timezone.utc)

    except (ValueError, OverflowError):

        return None


# ==========================================================
# RISK CLASSIFICATION
# ==========================================================

def classify_risk(score):

    if not 0 <= score <= 100:

        raise ValueError("Score must be between 0 and 100")

    if score == 0:
        return "NO FINDINGS"

    if score < 25:
        return "LOW"

    if score < 50:
        return "MEDIUM"

    return "HIGH"


# ==========================================================
# TIME WINDOW VALIDATION
# ==========================================================

def get_window(now=None, hours=24):

    if type(hours) is not int or not 1 <= hours <= 168:

        raise ValueError("Hours must be between 1 and 168")

    if now is None:

        now = datetime.now(timezone.utc)

    if now.utcoffset() is None:

        raise ValueError("Timezone-aware datetime required")

    now = now.astimezone(timezone.utc)

    start = now - timedelta(hours=hours)

    return start, now


# ==========================================================
# DISTINCT EVIDENCE SCORING
# ==========================================================

def collect_points(
    rows,
    devices,
    weights,
    id_field,
    time_field,
    start,
    end
):

    result = defaultdict(dict)

    for row in rows:

        device = row.get("device")

        if device not in devices:
            continue

        stamp = parse_time(row.get(time_field))

        if stamp is None or not start <= stamp <= end:
            continue

        identifier = row.get(id_field)

        if not isinstance(identifier, str) or not identifier:
            continue

        weight = weights.get(row.get("severity"))

        if weight is None:
            continue

        # Keep the highest severity for each distinct ID.

        previous = result[device].get(identifier, 0)

        result[device][identifier] = max(
            previous,
            weight
        )

    return result


# ==========================================================
# DEVICE RISK SCORING
# ==========================================================

def calculate_scores(
    devices,
    security_alerts,
    correlation_alerts,
    now=None,
    hours=24
):

    start, end = get_window(now, hours)

    devices = set(devices)

    security = collect_points(

        security_alerts,
        devices,
        SECURITY_WEIGHTS,
        "event_id",
        "timestamp",
        start,
        end

    )

    correlation = collect_points(

        correlation_alerts,
        devices,
        CORRELATION_WEIGHTS,
        "finding_id",
        "last_seen",
        start,
        end

    )

    results = []

    for device in sorted(devices):

        security_raw = sum(
            security[device].values()
        )

        correlation_raw = sum(
            correlation[device].values()
        )

        security_points = min(60, security_raw)

        correlation_points = min(40, correlation_raw)

        score = security_points + correlation_points

        results.append({

            "device": device,

            "security_events": len(security[device]),

            "correlation_findings": len(
                correlation[device]
            ),

            "security_raw_points": security_raw,

            "correlation_raw_points": correlation_raw,

            "security_points": security_points,

            "correlation_points": correlation_points,

            "risk_score": score,

            "risk_level": classify_risk(score),

        })

    return sorted(

        results,

        key=lambda row: (
            -row["risk_score"],
            row["device"]
        )

    )


# ==========================================================
# READ-ONLY DATABASE CONNECTION
# ==========================================================

def open_readonly(path):

    path = Path(path).resolve()

    db = sqlite3.connect(

        path.as_uri() + "?mode=ro",

        uri=True,

        timeout=10

    )

    db.row_factory = sqlite3.Row

    db.execute("PRAGMA query_only = ON")

    return db


# ==========================================================
# READ SECURITY ALERTS
# ==========================================================

def read_security_snapshot(database):

    with closing(open_readonly(database)) as db:

        db.execute("BEGIN")

        devices = {

            row["device_name"]

            for row in db.execute("""

                SELECT device_name
                FROM devices

            """)

        }

        alerts = [

            dict(row)

            for row in db.execute("""

                SELECT

                    e.id AS event_id,

                    e.device,

                    e.timestamp,

                    a.severity

                FROM alerts AS a

                INNER JOIN events AS e

                    ON a.event_id = e.id

                INNER JOIN devices AS d

                    ON e.device = d.device_name

            """)

        ]

        return devices, alerts


# ==========================================================
# READ CORRELATION FINDINGS
# ==========================================================

def read_correlation_snapshot(database):

    with closing(open_readonly(database)) as db:

        db.execute("BEGIN")

        state = db.execute("""

            SELECT analyzed_at, finding_count

            FROM correlation_state

            WHERE id = 1

        """).fetchone()

        if state is None:

            raise ValueError(
                "Correlation analysis has not been initialized"
            )

        if parse_time(state["analyzed_at"]) is None:

            raise ValueError(
                "Invalid correlation analysis timestamp"
            )

        alerts = [

            dict(row)

            for row in db.execute("""

                SELECT

                    finding_id,

                    device,

                    severity,

                    last_seen

                FROM correlation_alerts

            """)

        ]

        if len(alerts) != state["finding_count"]:

            raise ValueError(
                "Correlation snapshot is inconsistent"
            )

        return alerts, state["analyzed_at"]


# ==========================================================
# GENERATE RISK REPORT
# ==========================================================

def get_risk_report(
    database=DEFAULT_DATABASE,
    correlation_database=DEFAULT_CORRELATION,
    now=None,
    hours=24
):

    start, end = get_window(now, hours)

    devices, security = read_security_snapshot(
        database
    )

    correlation, analyzed_at = read_correlation_snapshot(
        correlation_database
    )

    results = calculate_scores(

        devices,

        security,

        correlation,

        now=end,

        hours=hours

    )

    return {

        "generated_at": end.isoformat(),

        "window_start": start.isoformat(),

        "window_hours": hours,

        "correlation_analyzed_at": analyzed_at,

        "devices": results,

    }


# ==========================================================
# COMMAND-LINE INTERFACE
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

        "--correlation",

        type=Path,

        default=DEFAULT_CORRELATION

    )

    parser.add_argument(

        "--hours",

        type=int,

        default=24

    )

    args = parser.parse_args()

    try:

        report = get_risk_report(

            args.database,

            args.correlation,

            hours=args.hours

        )

    except (OSError, ValueError, sqlite3.Error) as exc:

        parser.exit(
            1,
            f"Risk scoring error: {exc}\n"
        )

    print("=" * 60)

    print("MINI SOC | DEVICE RISK SCORING")

    print("=" * 60)

    print(f"Window: {report['window_hours']} hours")

    print(f"Generated: {report['generated_at']}")

    print(
        f"Correlation last analysis: "
        f"{report['correlation_analyzed_at']}"
    )

    print(
        f"Registered devices: "
        f"{len(report['devices'])}"
    )

    print("Database access: READ ONLY")

    print("-" * 60)

    for row in report["devices"]:

        print(f"Device: {row['device']}")

        print(
            f"Risk score: {row['risk_score']}/100"
        )

        print(
            f"Risk level: {row['risk_level']}"
        )

        print(
            f"Security events: "
            f"{row['security_events']}"
        )

        print(
            f"Security points: "
            f"{row['security_points']}/60"
        )

        print(
            f"Correlation findings: "
            f"{row['correlation_findings']}"
        )

        print(
            f"Correlation points: "
            f"{row['correlation_points']}/40"
        )

        print("-" * 60)

    print("Scores represent investigation priority.")

    print("Zero points do not establish device safety.")

    print("Correlation results may lag behind live events.")

    print("Health alerts are excluded from scoring.")


if __name__ == "__main__":

    main()
