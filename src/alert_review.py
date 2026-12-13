
"""Local analyst review and append-only alert review history."""

import argparse
import os
import sqlite3

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .attack_mapping import get_attack_report

from .risk_scoring import (
    DEFAULT_DATABASE,
    DEFAULT_CORRELATION,
    open_readonly,
)


ROOT = Path(__file__).resolve().parents[1]

DEFAULT_REVIEWS = (
    ROOT / "data/private/alert_reviews.sqlite3"
)

STATUSES = (
    "NEW",
    "UNDER REVIEW",
    "BENIGN",
    "FALSE POSITIVE",
    "NEEDS INVESTIGATION",
)

ALERT_KINDS = (
    "SECURITY",
    "CORRELATION",
)


# ==========================================================
# DATABASE PATH PROTECTION
# ==========================================================

def validate_review_path(output, live, correlation):

    output = Path(output).resolve()

    for source in (live, correlation):

        source = Path(source).resolve()

        if output == source or (
            output.exists()
            and source.exists()
            and output.samefile(source)
        ):
            raise ValueError(
                "Review database must differ "
                "from source databases"
            )

    return output


# ==========================================================
# INITIALIZE REVIEW DATABASE
# ==========================================================

def initialize_store(db):

    db.executescript("""

        CREATE TABLE IF NOT EXISTS alert_review_history (

            review_id INTEGER PRIMARY KEY AUTOINCREMENT,

            alert_kind TEXT NOT NULL CHECK(
                alert_kind IN ('SECURITY', 'CORRELATION')
            ),

            alert_id TEXT NOT NULL,

            rule_id TEXT NOT NULL,

            device TEXT NOT NULL,

            previous_status TEXT NOT NULL,

            status TEXT NOT NULL CHECK(
                status IN (
                    'NEW',
                    'UNDER REVIEW',
                    'BENIGN',
                    'FALSE POSITIVE',
                    'NEEDS INVESTIGATION'
                )
            ),

            note TEXT NOT NULL,

            reviewed_at TEXT NOT NULL

        );

        CREATE INDEX IF NOT EXISTS idx_review_alert

            ON alert_review_history(
                alert_kind,
                alert_id,
                review_id DESC
            );

    """)


# ==========================================================
# ALERT IDENTITY
# ==========================================================

def alert_key(alert):

    kind = alert.get("kind")

    identifier = alert.get("alert_id")

    if kind not in ALERT_KINDS:
        raise ValueError("Invalid alert kind")

    if (
        not isinstance(identifier, str)
        or not identifier.strip()
        or len(identifier) > 512
    ):
        raise ValueError("Invalid alert ID")

    return kind, identifier


# ==========================================================
# REVIEW VALIDATION
# ==========================================================

def validate_review(status, note):

    if status not in STATUSES:
        raise ValueError("Invalid review status")

    if not isinstance(note, str):
        raise ValueError("Note must be text")

    note = note.strip()

    if not 1 <= len(note) <= 500:

        raise ValueError(
            "Review note must contain 1 to 500 characters"
        )

    if not note.isprintable():

        raise ValueError(
            "Review note must be single-line printable text"
        )

    return note


# ==========================================================
# READ MOST RECENT REVIEW
# ==========================================================

def get_latest_review(db, kind, alert_id):

    if db is None:
        return None

    cursor = db.execute("""

        SELECT *

        FROM alert_review_history

        WHERE alert_kind = ?

            AND alert_id = ?

        ORDER BY review_id DESC

        LIMIT 1

    """, (kind, alert_id))

    row = cursor.fetchone()

    if row is None:
        return None

    return dict(zip(
        (column[0] for column in cursor.description),
        row
    ))


# ==========================================================
# SAVE MANUAL ANALYST DECISION
# ==========================================================

def record_review(db, alert, status, note):

    kind, identifier = alert_key(alert)

    note = validate_review(status, note)

    rule_id = alert.get("rule_id")

    device = alert.get("device")

    if not all(
        isinstance(value, str) and value.strip()
        for value in (rule_id, device)
    ):
        raise ValueError("Invalid alert context")

    with db:

        db.execute("BEGIN IMMEDIATE")

        previous = get_latest_review(
            db,
            kind,
            identifier
        )

        previous_status = (
            previous["status"]
            if previous is not None
            else "NEW"
        )

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        cursor = db.execute("""

            INSERT INTO alert_review_history (

                alert_kind,
                alert_id,
                rule_id,
                device,
                previous_status,
                status,
                note,
                reviewed_at

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)

        """, (

            kind,
            identifier,
            rule_id,
            device,
            previous_status,
            status,
            note,
            timestamp,

        ))

        review_id = cursor.lastrowid

    return review_id


# ==========================================================
# ANNOTATE ALERTS WITHOUT MODIFYING ORIGINALS
# ==========================================================

def annotate_reviews(report, db=None):

    alerts = []

    for alert in report["alerts"]:

        kind, identifier = alert_key(alert)

        review = get_latest_review(
            db,
            kind,
            identifier
        )

        alerts.append({

            **alert,

            "review": {

                "status": (
                    review["status"]
                    if review is not None
                    else "NEW"
                ),

                "note": (
                    review["note"]
                    if review is not None
                    else None
                ),

                "reviewed_at": (
                    review["reviewed_at"]
                    if review is not None
                    else None
                ),

            },

        })

    counts = Counter(
        alert["review"]["status"]
        for alert in alerts
    )

    return {

        **report,

        "alerts": alerts,

        "review_summary": {

            status: counts[status]

            for status in STATUSES

        },

    }


# ==========================================================
# SELECT VERIFIED ALERT FROM CURRENT REPORT
# ==========================================================

def select_alert(report, kind, alert_id):

    matches = [

        alert

        for alert in report["alerts"]

        if alert_key(alert) == (kind, alert_id)

    ]

    if len(matches) != 1:

        raise ValueError(
            "Alert not uniquely present in the current report. "
            "Check the selected time window and alert ID."
        )

    return matches[0]


# ==========================================================
# READ REVIEW HISTORY
# ==========================================================

def get_history(db, limit=20):

    if type(limit) is not int or not 1 <= limit <= 200:

        raise ValueError(
            "History limit must be between 1 and 200"
        )

    if db is None:
        return []

    cursor = db.execute("""

        SELECT *

        FROM alert_review_history

        ORDER BY review_id DESC

        LIMIT ?

    """, (limit,))

    columns = [
        column[0]
        for column in cursor.description
    ]

    return [
        dict(zip(columns, row))
        for row in cursor.fetchall()
    ]


# ==========================================================
# READ EXISTING REVIEWS
# ==========================================================

def load_review_report(report, path):

    if not Path(path).exists():
        return annotate_reviews(report)

    with closing(open_readonly(path)) as db:

        db.execute("BEGIN")

        return annotate_reviews(report, db)


# ==========================================================
# DISPLAY ALERT REVIEW REPORT
# ==========================================================

def print_report(report):

    print("=" * 60)

    print("MINI SOC | ALERT REVIEW MANAGEMENT")

    print("=" * 60)

    print(f"Matching alerts: {report['total_matches']}")

    print(f"Displayed alerts: {len(report['alerts'])}")

    print("-" * 60)

    for status, count in report["review_summary"].items():

        print(f"{status}: {count}")

    for index, alert in enumerate(
        report["alerts"],
        start=1
    ):

        review = alert["review"]

        print("-" * 60)

        print(
            f"[{index}] {alert['kind']} | "
            f"{alert['severity']}"
        )

        print(f"Alert ID: {alert['alert_id']}")

        print(f"Rule: {alert['rule_id']}")

        print(f"Device: {alert['device']}")

        print(f"Title: {alert['title']}")

        print(f"Review status: {review['status']}")

        if review["note"] is not None:

            print(f"Note: {review['note']}")

            print(
                f"Reviewed at: {review['reviewed_at']}"
            )

    print("-" * 60)

    print("Summary applies to displayed alerts only.")

    print("Source alerts and risk scoring are unchanged.")


# ==========================================================
# DISPLAY REVIEW HISTORY
# ==========================================================

def print_history(rows):

    print("=" * 60)

    print("MINI SOC | ALERT REVIEW HISTORY")

    print("=" * 60)

    print(f"Review records: {len(rows)}")

    for row in rows:

        print("-" * 60)

        print(f"Review ID: {row['review_id']}")

        print(f"Alert ID: {row['alert_id']}")

        print(f"Kind: {row['alert_kind']}")

        print(f"Device: {row['device']}")

        print(f"Rule: {row['rule_id']}")

        print(

            f"Status: {row['previous_status']} "

            f"-> {row['status']}"

        )

        print(f"Note: {row['note']}")

        print(f"Time: {row['reviewed_at']}")


# ==========================================================
# SYNTHETIC REVIEW DEMONSTRATION
# ==========================================================

def run_demo():

    alert = {

        "kind": "SECURITY",

        "alert_id": "synthetic-event:SOC-SYS-02",

        "rule_id": "SOC-SYS-02",

        "device": "Synthetic Lab",

        "severity": "MEDIUM",

        "title": "Synthetic system error",

    }

    with closing(sqlite3.connect(":memory:")) as db:

        initialize_store(db)

        record_review(

            db,

            alert,

            "UNDER REVIEW",

            "Synthetic review started."

        )

        record_review(

            db,

            alert,

            "BENIGN",

            "Synthetic fixture represents a known software error."

        )

        print("SYNTHETIC DEMO ONLY")

        print_report(annotate_reviews({

            "total_matches": 1,

            "alerts": [alert],

        }, db))

        print_history(get_history(db))

        print("No live database modified.")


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
        "--reviews",
        type=Path,
        default=DEFAULT_REVIEWS
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    listing = commands.add_parser("list")

    listing.add_argument(
        "--hours", type=int, default=24
    )

    listing.add_argument(
        "--limit", type=int, default=20
    )

    listing.add_argument(
        "--kind",
        choices=("ALL", *ALERT_KINDS),
        default="ALL"
    )

    listing.add_argument("--device")

    mark = commands.add_parser("mark")

    mark.add_argument(
        "--kind",
        choices=ALERT_KINDS,
        required=True
    )

    mark.add_argument("--id", required=True)

    mark.add_argument(
        "--status",
        choices=STATUSES,
        required=True
    )

    mark.add_argument("--note", required=True)

    mark.add_argument(
        "--hours", type=int, default=24
    )

    mark.add_argument("--device")

    history = commands.add_parser("history")

    history.add_argument(
        "--limit", type=int, default=20
    )

    commands.add_parser("demo")

    args = parser.parse_args()

    os.umask(0o077)

    try:

        if args.command == "demo":

            run_demo()

            return

        path = validate_review_path(

            args.reviews,

            args.database,

            args.correlation

        )

        if args.command == "list":

            report = get_attack_report(

                database=args.database,

                correlation_database=args.correlation,

                hours=args.hours,

                limit=args.limit,

                kind=args.kind,

                device=args.device,

            )

            print_report(
                load_review_report(report, path)
            )

        elif args.command == "mark":

            validate_review(args.status, args.note)

            report = get_attack_report(

                database=args.database,

                correlation_database=args.correlation,

                hours=args.hours,

                limit=200,

                kind=args.kind,

                device=args.device,

            )

            alert = select_alert(
                report,
                args.kind,
                args.id
            )

            path.parent.mkdir(
                parents=True,
                exist_ok=True,
                mode=0o700
            )

            with closing(
                sqlite3.connect(path, timeout=10)
            ) as db:

                initialize_store(db)

                review_id = record_review(

                    db,

                    alert,

                    args.status,

                    args.note

                )

            print(f"Review saved: {review_id}")

            print(f"Status: {args.status}")

            print("Source alerts unchanged.")

        elif args.command == "history":

            if path.exists():

                with closing(open_readonly(path)) as db:

                    print_history(
                        get_history(db, args.limit)
                    )

            else:

                print_history(
                    get_history(None, args.limit)
                )

    except (OSError, ValueError, sqlite3.Error) as exc:

        parser.exit(
            1,
            f"Alert review error: {exc}\n"
        )


if __name__ == "__main__":

    main()
