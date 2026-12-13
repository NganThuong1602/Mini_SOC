
"""Persistent storage for correlation findings and analysis state."""

from datetime import datetime, timezone


# ==========================================================
# DATABASE INITIALIZATION
# ==========================================================

def initialize_store(db):

    db.execute("PRAGMA foreign_keys = ON")

    db.executescript("""

        CREATE TABLE IF NOT EXISTS correlation_alerts (

            finding_id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL,
            device TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,

            event_count INTEGER NOT NULL
                CHECK(event_count >= 2)

        );

        CREATE TABLE IF NOT EXISTS correlation_evidence (

            finding_id TEXT NOT NULL
                REFERENCES correlation_alerts(finding_id),

            event_id TEXT NOT NULL,

            PRIMARY KEY(finding_id, event_id)

        );

        CREATE INDEX IF NOT EXISTS idx_corr_device_time

            ON correlation_alerts(device, last_seen);

        CREATE TABLE IF NOT EXISTS correlation_state (

            id INTEGER PRIMARY KEY CHECK(id = 1),

            fingerprint TEXT NOT NULL,

            analyzed_at TEXT NOT NULL,

            input_count INTEGER NOT NULL,

            finding_count INTEGER NOT NULL

        );

    """)


# ==========================================================
# INTERNAL INSERT FUNCTION
# ==========================================================

def _insert_findings(db, findings):

    created = 0

    for finding in findings:

        cursor = db.execute("""

            INSERT INTO correlation_alerts (

                finding_id,
                rule_id,
                device,
                category,
                severity,
                title,
                first_seen,
                last_seen,
                event_count

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(finding_id) DO NOTHING

        """, (

            finding.finding_id,
            finding.rule_id,
            finding.device,
            finding.category,
            finding.severity,
            finding.title,
            finding.first_seen,
            finding.last_seen,
            len(finding.event_ids),

        ))

        if cursor.rowcount != 1:
            continue

        db.executemany("""

            INSERT INTO correlation_evidence (

                finding_id,
                event_id

            )

            VALUES (?, ?)

        """, [

            (finding.finding_id, event_id)

            for event_id in finding.event_ids

        ])

        created += 1

    return created


# ==========================================================
# PHASE 8.2 COMPATIBLE STORAGE
# ==========================================================

def save_findings(db, findings):

    with db:

        return _insert_findings(db, findings)


# ==========================================================
# ANALYSIS STATE
# ==========================================================

def get_state(db):

    row = db.execute("""

        SELECT fingerprint,
               analyzed_at,
               input_count,
               finding_count

        FROM correlation_state

        WHERE id = 1

    """).fetchone()

    if row is None:
        return None

    return {

        "fingerprint": row[0],

        "analyzed_at": row[1],

        "input_count": row[2],

        "finding_count": row[3],

    }


# ==========================================================
# SNAPSHOT RECONCILIATION
# ==========================================================

def reconcile_findings(
    db,
    findings,
    fingerprint,
    input_count
):

    findings = tuple(findings)

    wanted = {
        finding.finding_id
        for finding in findings
    }

    with db:

        db.execute("BEGIN IMMEDIATE")

        existing = {

            row[0]

            for row in db.execute("""

                SELECT finding_id
                FROM correlation_alerts

            """)

        }

        obsolete = existing - wanted

        # Remove outdated evidence references first

        db.executemany("""

            DELETE FROM correlation_evidence
            WHERE finding_id = ?

        """, [(oid,) for oid in obsolete])

        # Remove outdated derived findings

        db.executemany("""

            DELETE FROM correlation_alerts
            WHERE finding_id = ?

        """, [(oid,) for oid in obsolete])

        created = _insert_findings(
            db,
            findings
        )

        retained = len(existing & wanted)

        analyzed_at = datetime.now(
            timezone.utc
        ).isoformat()

        # Commit findings and analysis state together

        db.execute("""

            INSERT INTO correlation_state (

                id,
                fingerprint,
                analyzed_at,
                input_count,
                finding_count

            )

            VALUES (1, ?, ?, ?, ?)

            ON CONFLICT(id) DO UPDATE SET

                fingerprint = excluded.fingerprint,

                analyzed_at = excluded.analyzed_at,

                input_count = excluded.input_count,

                finding_count = excluded.finding_count

        """, (

            fingerprint,
            analyzed_at,
            input_count,
            len(wanted),

        ))

    return {

        "created": created,

        "removed": len(obsolete),

        "retained": retained,

        "total": len(wanted),

    }
