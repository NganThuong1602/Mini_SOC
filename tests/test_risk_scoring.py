
import sqlite3

from contextlib import closing

from datetime import datetime, timedelta, timezone

import pytest

from src.risk_scoring import (

    calculate_scores,

    classify_risk,

    get_risk_report,

    open_readonly

)


# ==========================================================
# SYNTHETIC TEST DATA
# ==========================================================

NOW = datetime(

    2026, 1, 1, 12, 0,

    tzinfo=timezone.utc

)


def security(
    i,
    severity="MEDIUM",
    device="Lab A",
    **changes
):

    row = {

        "event_id": f"event-{i}",

        "device": device,

        "severity": severity,

        "timestamp": NOW.isoformat(),

    }

    row.update(changes)

    return row


def correlation(
    i,
    severity="MEDIUM",
    device="Lab A",
    **changes
):

    row = {

        "finding_id": f"finding-{i}",

        "device": device,

        "severity": severity,

        "last_seen": NOW.isoformat(),

    }

    row.update(changes)

    return row


def run(
    security_rows=(),
    correlation_rows=(),
    devices=("Lab A",),
    hours=24
):

    return calculate_scores(

        devices,

        security_rows,

        correlation_rows,

        now=NOW,

        hours=hours

    )


# ==========================================================
# TEST 1: EMPTY ALERTS
# ==========================================================

def test_no_findings():

    result, = run()

    assert result["risk_score"] == 0

    assert result["risk_level"] == "NO FINDINGS"


# ==========================================================
# TEST 2: SECURITY SEVERITY WEIGHTS
# ==========================================================

def test_security_weights():

    rows = [

        security(1, "LOW"),

        security(2, "MEDIUM"),

        security(3, "HIGH"),

    ]

    result, = run(rows)

    assert result["security_points"] == 30

    assert result["security_events"] == 3


# ==========================================================
# TEST 3: SECURITY EVENT DEDUPLICATION
# ==========================================================

def test_security_deduplication():

    rows = [

        security(1, "LOW"),

        security(1, "MEDIUM"),

        security(1, "HIGH"),

    ]

    result, = run(rows)

    assert result["security_events"] == 1

    assert result["risk_score"] == 20


# ==========================================================
# TEST 4: CORRELATION DEDUPLICATION
# ==========================================================

def test_correlation_points():

    rows = [

        correlation(1),

        correlation(1),

    ]

    result, = run(
        correlation_rows=rows
    )

    assert result["correlation_findings"] == 1

    assert result["correlation_points"] == 15


# ==========================================================
# TEST 5: DEVICE SEPARATION
# ==========================================================

def test_device_separation():

    rows = [

        security(1, "HIGH", "Lab A"),

        security(2, "LOW", "Lab B"),

        security(3, "HIGH", "Unknown"),

    ]

    results = run(

        rows,

        devices=("Lab A", "Lab B")

    )

    assert len(results) == 2

    assert results[0]["device"] == "Lab A"

    assert results[0]["risk_score"] == 20

    assert results[1]["risk_score"] == 2


# ==========================================================
# TEST 6: EXPIRED AND FUTURE EVENTS
# ==========================================================

def test_time_window():

    rows = [

        security(

            1,

            timestamp=(

                NOW - timedelta(hours=25)

            ).isoformat()

        ),

        security(

            2,

            timestamp=(

                NOW + timedelta(seconds=1)

            ).isoformat()

        ),

    ]

    findings = [

        correlation(

            1,

            last_seen=(

                NOW - timedelta(hours=25)

            ).isoformat()

        )

    ]

    result, = run(rows, findings)

    assert result["risk_score"] == 0


# ==========================================================
# TEST 7: TIME WINDOW BOUNDARY
# ==========================================================

def test_window_boundary():

    row = security(

        1,

        timestamp=(

            NOW - timedelta(hours=24)

        ).isoformat()

    )

    result, = run([row])

    assert result["risk_score"] == 8


# ==========================================================
# TEST 8: TIMESTAMP VALIDATION
# ==========================================================

def test_timestamp_validation():

    rows = [

        security(

            1,

            timestamp="2026-01-01T19:00:00+07:00"

        ),

        security(

            2,

            timestamp="invalid"

        ),

        security(

            3,

            timestamp="2026-01-01T12:00:00"

        ),

    ]

    result, = run(rows)

    assert result["security_events"] == 1

    assert result["risk_score"] == 8


# ==========================================================
# TEST 9: MAXIMUM SCORE
# ==========================================================

def test_score_caps():

    security_rows = [

        security(i, "HIGH")

        for i in range(10)

    ]

    correlation_rows = [

        correlation(i, "HIGH")

        for i in range(10)

    ]

    result, = run(

        security_rows,

        correlation_rows

    )

    assert result["security_points"] == 60

    assert result["correlation_points"] == 40

    assert result["risk_score"] == 100


# ==========================================================
# TEST 10: RISK CLASSIFICATION
# ==========================================================

def test_classification():

    expected = {

        0: "NO FINDINGS",

        1: "LOW",

        24: "LOW",

        25: "MEDIUM",

        49: "MEDIUM",

        50: "HIGH",

        100: "HIGH",

    }

    for score, level in expected.items():

        assert classify_risk(score) == level

    with pytest.raises(ValueError):

        classify_risk(101)


# ==========================================================
# TEST 11: INVALID TIME WINDOW
# ==========================================================

def test_invalid_window():

    for hours in (0, 169, True, 1.5):

        with pytest.raises(ValueError):

            run(hours=hours)

    with pytest.raises(ValueError):

        calculate_scores(

            ["Lab A"],

            [],

            [],

            now=datetime(2026, 1, 1)

        )


# ==========================================================
# TEMPORARY DATABASE FIXTURE
# ==========================================================

@pytest.fixture
def databases(tmp_path):

    live = tmp_path / "live.sqlite3"

    corr = tmp_path / "correlation.sqlite3"

    with closing(sqlite3.connect(live)) as db:

        db.executescript("""

            CREATE TABLE devices (
                device_name TEXT PRIMARY KEY
            );

            CREATE TABLE events (
                id TEXT PRIMARY KEY,
                device TEXT,
                timestamp TEXT
            );

            CREATE TABLE alerts (
                event_id TEXT,
                severity TEXT
            );

            INSERT INTO devices VALUES ('Lab A');

            INSERT INTO devices VALUES ('Lab B');

        """)

        with db:

            db.execute(

                "INSERT INTO events VALUES (?, ?, ?)",

                ("event-1", "Lab A", NOW.isoformat())

            )

            db.execute("""

                INSERT INTO alerts

                VALUES ('event-1', 'MEDIUM')

            """)

    with closing(sqlite3.connect(corr)) as db:

        db.executescript("""

            CREATE TABLE correlation_state (

                id INTEGER PRIMARY KEY,

                analyzed_at TEXT,

                finding_count INTEGER

            );

            CREATE TABLE correlation_alerts (

                finding_id TEXT PRIMARY KEY,

                device TEXT,

                severity TEXT,

                last_seen TEXT

            );

        """)

        with db:

            db.execute(

                "INSERT INTO correlation_state VALUES (?, ?, ?)",

                (1, NOW.isoformat(), 1)

            )

            db.execute(

                "INSERT INTO correlation_alerts VALUES (?, ?, ?, ?)",

                (

                    "finding-1",

                    "Lab A",

                    "MEDIUM",

                    NOW.isoformat()

                )

            )

    return live, corr


# ==========================================================
# TEST 12: READ-ONLY INTEGRATION
# ==========================================================

def test_readonly_report(databases):

    live, corr = databases

    report = get_risk_report(

        live,

        corr,

        now=NOW

    )

    first, second = report["devices"]

    assert first["device"] == "Lab A"

    assert first["risk_score"] == 23

    assert second["risk_score"] == 0

    with closing(open_readonly(live)) as db:

        with pytest.raises(sqlite3.OperationalError):

            db.execute("""

                DELETE FROM events

            """)

        assert db.execute(

            "SELECT COUNT(*) FROM events"

        ).fetchone()[0] == 1


# ==========================================================
# TEST 13: MISSING ANALYSIS STATE
# ==========================================================

def test_missing_analysis_state(databases):

    live, corr = databases

    with closing(sqlite3.connect(corr)) as db:

        with db:

            db.execute(

                "DELETE FROM correlation_state"

            )

    with pytest.raises(

        ValueError,

        match="not been initialized"

    ):

        get_risk_report(

            live,

            corr,

            now=NOW

        )


# ==========================================================
# TEST 14: MISSING DATABASE
# ==========================================================

def test_missing_database(tmp_path):

    missing = tmp_path / "missing.sqlite3"

    with pytest.raises(sqlite3.OperationalError):

        open_readonly(missing)

    assert not missing.exists()
