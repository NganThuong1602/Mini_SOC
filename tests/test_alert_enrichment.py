
import sqlite3

from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from src.live_store import connect, insert_event

from src.correlation_engine import CorrelationFinding

from src.correlation_store import (
    initialize_store,
    reconcile_findings
)

from src.alert_enrichment import get_alert_report

from src.risk_scoring import open_readonly


# ==========================================================
# SYNTHETIC TEST DATA
# ==========================================================

NOW = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc
)


# ==========================================================
# TEMPORARY DATABASE FIXTURE
# ==========================================================

@pytest.fixture
def databases(tmp_path):

    live = tmp_path / "live.sqlite3"

    corr = tmp_path / "correlation.sqlite3"

    with closing(connect(live)) as db:

        with db:

            db.execute("""

                CREATE TABLE devices (

                    device_id TEXT PRIMARY KEY,

                    device_name TEXT UNIQUE,

                    device_type TEXT,

                    os_family TEXT

                )

            """)

            db.executemany("""

                INSERT INTO devices

                VALUES (?, ?, ?, ?)

            """, [

                (
                    "DEV-001",
                    "Lab A",
                    "Server",
                    "Linux"
                ),

                (
                    "DEV-002",
                    "Lab B",
                    "Workstation",
                    "Windows"
                ),

            ])

            for event_id in ("a", "b", "c"):

                event = {

                    "id": event_id,

                    "timestamp": NOW.isoformat(),

                    "device": "Lab A",

                    "source": "journal",

                    "category": "service_failure",

                    "level": "ERROR",

                    "message": "Synthetic test event",

                    "protocol": "",

                    "bytes": 0,

                }

                rules = [

                    (
                        "SOC-SYS-01",
                        "MEDIUM",
                        "Service failure recorded"
                    )

                ] if event_id == "a" else []

                insert_event(db, event, rules)

    with closing(sqlite3.connect(corr)) as db:

        initialize_store(db)

        finding = CorrelationFinding(

            finding_id="finding-1",

            rule_id="SOC-CORR-002",

            device="Lab A",

            category="service_failure",

            severity="MEDIUM",

            title="Synthetic repeated service failures",

            first_seen=NOW.isoformat(),

            last_seen=NOW.isoformat(),

            event_ids=("a", "b", "c"),

        )

        reconcile_findings(

            db,

            [finding],

            "synthetic-fingerprint",

            3

        )

    return live, corr


def report(databases, **changes):

    options = {
        "now": NOW
    }

    options.update(changes)

    return get_alert_report(
        *databases,
        **options
    )


# ==========================================================
# TEST 1: SECURITY ALERT ENRICHMENT
# ==========================================================

def test_security_enrichment(databases):

    result = report(
        databases,
        kind="SECURITY"
    )

    alert, = result["alerts"]

    assert alert["device_id"] == "DEV-001"

    assert alert["device_type"] == "Server"

    assert alert["os_family"] == "Linux"

    assert alert["sources"] == ["journal"]

    assert alert["rule_id"] == "SOC-SYS-01"

    assert alert["evidence_found"] == 1

    assert alert["evidence_status"] == "COMPLETE"

    assert "message" not in alert["evidence"][0]


# ==========================================================
# TEST 2: CORRELATION EVIDENCE
# ==========================================================

def test_correlation_enrichment(databases):

    result = report(

        databases,

        kind="CORRELATION"

    )

    alert, = result["alerts"]

    assert alert["expected_evidence"] == 3

    assert alert["evidence_found"] == 3

    assert alert["evidence_status"] == "COMPLETE"

    assert {

        row["event_id"]

        for row in alert["evidence"]

    } == {"a", "b", "c"}

    assert alert["review_guidance"]


# ==========================================================
# TEST 3: MISSING EVIDENCE
# ==========================================================

def test_missing_evidence(databases):

    live, _ = databases

    with closing(sqlite3.connect(live)) as db:

        with db:

            db.execute(
                "DELETE FROM events WHERE id = 'b'"
            )

    alert, = report(

        databases,

        kind="CORRELATION"

    )["alerts"]

    assert alert["evidence_status"] == "PARTIAL"

    assert alert["evidence_found"] == 2

    assert alert["evidence_missing"] == 1

    assert alert["missing_event_ids"] == ["b"]


# ==========================================================
# TEST 4: DEVICE CONTEXT MISMATCH
# ==========================================================

def test_evidence_device_mismatch(databases):

    live, _ = databases

    with closing(sqlite3.connect(live)) as db:

        with db:

            db.execute("""

                UPDATE events

                SET device = 'Lab B'

                WHERE id = 'b'

            """)

    alert, = report(

        databases,

        kind="CORRELATION"

    )["alerts"]

    assert alert["evidence_found"] == 2

    assert alert["evidence_status"] == "PARTIAL"


# ==========================================================
# TEST 5: TIME WINDOW FILTER
# ==========================================================

def test_time_window(databases):

    expired = report(

        databases,

        now=NOW + timedelta(hours=25)

    )

    assert expired["returned"] == 0

    future = report(

        databases,

        now=NOW - timedelta(hours=1)

    )

    assert future["returned"] == 0


# ==========================================================
# TEST 6: DEVICE AND ALERT TYPE FILTERS
# ==========================================================

def test_filters(databases):

    assert report(
        databases
    )["returned"] == 2

    assert report(

        databases,

        kind="SECURITY"

    )["returned"] == 1

    assert report(

        databases,

        kind="CORRELATION"

    )["returned"] == 1

    assert report(

        databases,

        device="Lab B"

    )["returned"] == 0


# ==========================================================
# TEST 7: REPORT LIMIT
# ==========================================================

def test_limit(databases):

    result = report(

        databases,

        limit=1

    )

    assert result["total_matches"] == 2

    assert result["returned"] == 1


# ==========================================================
# TEST 8: INVALID PARAMETERS
# ==========================================================

def test_invalid_parameters(databases):

    for changes in (

        {"limit": 0},

        {"limit": 201},

        {"hours": 0},

        {"kind": "INVALID"},

        {"device": "Unknown Device"},

    ):

        with pytest.raises(ValueError):

            report(databases, **changes)


# ==========================================================
# TEST 9: UNREGISTERED DEVICE EXCLUSION
# ==========================================================

def test_unregistered_device(databases):

    _, corr = databases

    with closing(sqlite3.connect(corr)) as db:

        with db:

            db.execute("""

                UPDATE correlation_alerts

                SET device = 'Unknown Device'

            """)

    result = report(

        databases,

        kind="CORRELATION"

    )

    assert result["returned"] == 0


# ==========================================================
# TEST 10: MISSING ANALYSIS STATE
# ==========================================================

def test_missing_state(databases):

    _, corr = databases

    with closing(sqlite3.connect(corr)) as db:

        with db:

            db.execute(
                "DELETE FROM correlation_state"
            )

    with pytest.raises(

        ValueError,

        match="not been initialized"

    ):

        report(databases)


# ==========================================================
# TEST 11: READ-ONLY DATABASE PRESERVATION
# ==========================================================

def test_readonly_preservation(databases):

    live, corr = databases

    before = report(databases)

    after = report(databases)

    assert before == after

    for path, table, expected in (

        (live, "events", 3),

        (corr, "correlation_alerts", 1),

    ):

        with closing(open_readonly(path)) as db:

            with pytest.raises(sqlite3.OperationalError):

                db.execute(
                    f"DELETE FROM {table}"
                )

            assert db.execute(

                f"SELECT COUNT(*) FROM {table}"

            ).fetchone()[0] == expected


# ==========================================================
# TEST 12: INCONSISTENT SNAPSHOT
# ==========================================================

def test_inconsistent_snapshot(databases):

    _, corr = databases

    with closing(sqlite3.connect(corr)) as db:

        with db:

            db.execute("""

                UPDATE correlation_state

                SET finding_count = 99

            """)

    with pytest.raises(

        ValueError,

        match="inconsistent"

    ):

        report(databases)
