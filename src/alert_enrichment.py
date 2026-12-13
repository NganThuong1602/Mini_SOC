
"""Read-only alert enrichment for registered Mini SOC devices."""

import argparse
import sqlite3

from contextlib import closing
from pathlib import Path

from .risk_scoring import (
    DEFAULT_DATABASE,
    DEFAULT_CORRELATION,
    open_readonly,
    parse_time,
    get_window,
)


# ==========================================================
# ANALYST REVIEW GUIDANCE
# ==========================================================

REVIEW_GUIDANCE = {

    "authentication_failure": (
        "Review authorized authentication logs "
        "and confirm whether the activity was expected."
    ),

    "audit_log_cleared": (
        "Review approved maintenance activities "
        "and available audit records."
    ),

    "service_installed": (
        "Verify the service against approved "
        "software and configuration changes."
    ),

    "service_failure": (
        "Review service status, system logs "
        "and recent maintenance activities."
    ),

    "alert": (
        "Review the IDS observation and associated "
        "authorized telemetry before classification."
    ),

    "anomaly": (
        "Review the available network metadata "
        "and validate the observation."
    ),

}


def get_guidance(category):

    return REVIEW_GUIDANCE.get(

        category,

        "Review related system logs and approved "
        "configuration changes before classification."

    )


# ==========================================================
# DEVICE CONTEXT
# ==========================================================

def read_devices(db):

    return {

        row["device_name"]: dict(row)

        for row in db.execute("""

            SELECT

                device_id,
                device_name,
                device_type,
                os_family

            FROM devices

        """)

    }


# ==========================================================
# SECURITY ALERTS
# ==========================================================

def read_security_alerts(db):

    alerts = []

    for row in db.execute("""

        SELECT

            a.event_id,

            a.rule AS rule_id,

            a.severity,

            a.title,

            e.device,

            e.category,

            e.timestamp

        FROM alerts AS a

        INNER JOIN events AS e

            ON a.event_id = e.id

        INNER JOIN devices AS d

            ON e.device = d.device_name

    """):

        alert = dict(row)

        alert["kind"] = "SECURITY"

        alert["alert_id"] = (
            f"{alert['event_id']}:{alert['rule_id']}"
        )

        alert["expected_evidence"] = 1

        alerts.append(alert)

    return alerts


# ==========================================================
# CORRELATION ALERTS
# ==========================================================

def read_correlation_alerts(db):

    state = db.execute("""

        SELECT

            analyzed_at,

            finding_count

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

    alerts = []

    for row in db.execute("""

        SELECT

            finding_id AS alert_id,

            rule_id,

            severity,

            title,

            device,

            category,

            first_seen,

            last_seen AS timestamp,

            event_count AS expected_evidence

        FROM correlation_alerts

    """):

        alert = dict(row)

        alert["kind"] = "CORRELATION"

        alerts.append(alert)

    if len(alerts) != state["finding_count"]:

        raise ValueError(
            "Correlation snapshot is inconsistent"
        )

    return alerts, state["analyzed_at"]


# ==========================================================
# EVENT EVIDENCE REFERENCES
# ==========================================================

def read_evidence_ids(db, alert):

    if alert["kind"] == "SECURITY":

        return [alert["event_id"]]

    return [

        row[0]

        for row in db.execute("""

            SELECT event_id

            FROM correlation_evidence

            WHERE finding_id = ?

            ORDER BY event_id

        """, (alert["alert_id"],))

    ]


# ==========================================================
# EVENT EVIDENCE DETAILS
# ==========================================================

def read_evidence(db, event_ids, device, category):

    evidence = []

    ids = sorted(set(event_ids))

    # Process bounded SQL parameter batches.

    for offset in range(0, len(ids), 400):

        batch = ids[offset:offset + 400]

        placeholders = ",".join(
            "?" for _ in batch
        )

        rows = db.execute(f"""

            SELECT

                id AS event_id,

                timestamp,

                source,

                device,

                category,

                level,

                protocol,

                bytes

            FROM events

            WHERE id IN ({placeholders})

                AND device = ?

                AND category = ?

        """, (*batch, device, category))

        evidence.extend(
            dict(row) for row in rows
        )

    return sorted(

        evidence,

        key=lambda row: (
            row["timestamp"],
            row["event_id"]
        )

    )


# ==========================================================
# ENRICH A SINGLE ALERT
# ==========================================================

def enrich_alert(live, corr, alert, device_context):

    event_ids = read_evidence_ids(
        corr,
        alert
    )

    evidence = read_evidence(

        live,

        event_ids,

        alert["device"],

        alert["category"]

    )

    available_ids = {

        row["event_id"]

        for row in evidence

    }

    missing_ids = sorted(
        set(event_ids) - available_ids
    )

    expected = alert["expected_evidence"]

    complete = (

        len(event_ids) == expected

        and len(evidence) == expected

        and not missing_ids

    )

    return {

        **alert,

        "device_id": device_context["device_id"],

        "device_type": device_context["device_type"],

        "os_family": device_context["os_family"],

        "sources": sorted({

            row["source"]

            for row in evidence

        }),

        "evidence": evidence,

        "evidence_linked": len(event_ids),

        "evidence_found": len(evidence),

        "evidence_missing": max(
            0, expected - len(evidence)
        ),

        "missing_event_ids": missing_ids,

        "evidence_status": (
            "COMPLETE" if complete else "PARTIAL"
        ),

        "review_guidance": get_guidance(
            alert["category"]
        ),

    }


# ==========================================================
# GENERATE ENRICHED ALERT REPORT
# ==========================================================

def get_alert_report(

    database=DEFAULT_DATABASE,

    correlation_database=DEFAULT_CORRELATION,

    now=None,

    hours=24,

    limit=50,

    kind="ALL",

    device=None

):

    start, end = get_window(now, hours)

    if type(limit) is not int or not 1 <= limit <= 200:

        raise ValueError(
            "Limit must be between 1 and 200"
        )

    if kind not in {
        "ALL", "SECURITY", "CORRELATION"
    }:

        raise ValueError("Invalid alert kind")

    with closing(

        open_readonly(correlation_database)

    ) as corr, closing(

        open_readonly(database)

    ) as live:

        # Keep each database snapshot consistent.

        corr.execute("BEGIN")

        correlation, analyzed_at = (
            read_correlation_alerts(corr)
        )

        live.execute("BEGIN")

        devices = read_devices(live)

        if device is not None and device not in devices:

            raise ValueError(
                f"Unknown registered device: {device}"
            )

        security = read_security_alerts(live)

        candidates = []

        for alert in security + correlation:

            name = alert["device"]

            if name not in devices:
                continue

            if device is not None and name != device:
                continue

            if kind != "ALL" and alert["kind"] != kind:
                continue

            stamp = parse_time(
                alert["timestamp"]
            )

            if stamp is None or not start <= stamp <= end:
                continue

            candidates.append((stamp, alert))

        # Most recent alerts first.

        candidates.sort(

            key=lambda item: (

                item[0],

                item[1]["kind"],

                item[1]["alert_id"]

            ),

            reverse=True

        )

        enriched = [

            enrich_alert(

                live,

                corr,

                alert,

                devices[alert["device"]]

            )

            for _, alert in candidates[:limit]

        ]

        return {

            "generated_at": end.isoformat(),

            "window_start": start.isoformat(),

            "window_hours": hours,

            "correlation_analyzed_at": analyzed_at,

            "total_matches": len(candidates),

            "returned": len(enriched),

            "alerts": enriched,

        }


# ==========================================================
# COMMAND-LINE OUTPUT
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

    parser.add_argument(
        "--limit",
        type=int,
        default=20
    )

    parser.add_argument(
        "--kind",
        choices=["ALL", "SECURITY", "CORRELATION"],
        default="ALL"
    )

    parser.add_argument(
        "--device",
        default=None
    )

    args = parser.parse_args()

    try:

        report = get_alert_report(

            database=args.database,

            correlation_database=args.correlation,

            hours=args.hours,

            limit=args.limit,

            kind=args.kind,

            device=args.device

        )

    except (OSError, ValueError, sqlite3.Error) as exc:

        parser.exit(
            1,
            f"Enrichment error: {exc}\n"
        )

    print("=" * 60)

    print("MINI SOC | ALERT ENRICHMENT")

    print("=" * 60)

    print(f"Window: {report['window_hours']} hours")

    print(f"Matching alerts: {report['total_matches']}")

    print(f"Displayed alerts: {report['returned']}")

    print(
        "Correlation last analysis: "
        f"{report['correlation_analyzed_at']}"
    )

    print("Database access: READ ONLY")

    for index, alert in enumerate(
        report["alerts"],
        start=1
    ):

        print("-" * 60)

        print(
            f"[{index}] {alert['kind']} | "
            f"{alert['severity']}"
        )

        print(f"Rule: {alert['rule_id']}")

        print(f"Title: {alert['title']}")

        print(f"Time: {alert['timestamp']}")

        print(f"Device ID: {alert['device_id']}")

        print(f"Device: {alert['device']}")

        print(f"Type: {alert['device_type']}")

        print(f"OS: {alert['os_family']}")

        print(f"Category: {alert['category']}")

        print(
            "Sources: "
            + (", ".join(alert["sources"]) or "Unknown")
        )

        print(
            f"Evidence: {alert['evidence_found']}/"
            f"{alert['expected_evidence']} "
            f"({alert['evidence_status']})"
        )

        print("Evidence preview:")

        for evidence in alert["evidence"][:5]:

            print(

                f"  {evidence['event_id']} | "

                f"{evidence['source']} | "

                f"{evidence['timestamp']}"

            )

        if len(alert["evidence"]) > 5:

            print("  Additional evidence available.")

        print(
            f"Analyst review: "
            f"{alert['review_guidance']}"
        )

    print("-" * 60)

    print("Findings require analyst review.")

    print("Source databases unchanged.")


if __name__ == "__main__":

    main()
