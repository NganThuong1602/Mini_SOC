
import sqlite3

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from src.live_store import connect, insert_event

from src.detection_registry import DetectionRule

from src.correlation_engine import correlate

from src.correlation_store import (
    initialize_store,
    get_state,
    reconcile_findings
)

from src.correlation_monitor import (
    read_snapshot,
    run_once,
    validate_paths
)


# ==========================================================
# SYNTHETIC CONFIGURATION
# ==========================================================

BASE = datetime(
    2026, 1, 1,
    tzinfo=timezone.utc
)

RULE = DetectionRule(

    rule_id="SOC-CORR-002",

    title="Synthetic service failures",

    description="Test only",

    category="service_failure",

    severity="MEDIUM",

    window_seconds=60,

    min_events=3,

    enabled=True,

)


# ==========================================================
# TEMPORARY DATABASES
# ==========================================================

@pytest.fixture
def lab(tmp_path):

    source = tmp_path / "input.sqlite3"

    with closing(connect(source)) as db:

        with db:

            db.execute("""

                CREATE TABLE devices (

                    device_name TEXT PRIMARY KEY

                )

            """)

            db.execute("""

                INSERT INTO devices
                VALUES ('Lab A')

            """)

    output = sqlite3.connect(":memory:")

    initialize_store(output)

    try:

        yield source, output

    finally:

        output.close()


def add_event(
    source,
    event_id,
    seconds=0,
    device="Lab A",
    category="service_failure"
):

    event = {

        "id": event_id,

        "timestamp": (
            BASE + timedelta(seconds=seconds)
        ).isoformat(),

        "source": "synthetic",

        "device": device,

        "category": category,

        "level": "ERROR",

        "message": "Synthetic event",

        "protocol": "",

        "bytes": 0,

    }

    with closing(connect(source)) as db:

        with db:

            insert_event(db, event, [])


def seed(source):

    add_event(source, "a", 10)

    add_event(source, "b", 20)

    add_event(source, "c", 30)


def analyze(lab, rules=(RULE,)):

    source, output = lab

    return run_once(
        source,
        output,
        rules
    )


# ==========================================================
# TEST 1: FIRST ANALYSIS
# ==========================================================

def test_first_analysis(lab):

    source, output = lab

    seed(source)

    result = analyze(lab)

    assert result["events"] == 3

    assert result["created"] == 1

    assert result["total"] == 1

    assert get_state(output)["input_count"] == 3


# ==========================================================
# TEST 2: UNCHANGED INPUT
# ==========================================================

def test_unchanged_snapshot(lab):

    source, output = lab

    seed(source)

    analyze(lab)

    previous = get_state(output)

    result = analyze(lab)

    assert result["skipped"] is True

    assert result["created"] == 0

    assert result["total"] == 1

    assert get_state(output) == previous


# ==========================================================
# TEST 3: ADDITIONAL EVENTS
# ==========================================================

def test_new_events(lab):

    source, _ = lab

    seed(source)

    analyze(lab)

    add_event(source, "d", 100)

    add_event(source, "e", 110)

    add_event(source, "f", 120)

    result = analyze(lab)

    assert result["skipped"] is False

    assert result["created"] == 1

    assert result["retained"] == 1

    assert result["total"] == 2


# ==========================================================
# TEST 4: LATE EVENT RECONCILIATION
# ==========================================================

def test_late_event(lab):

    source, output = lab

    seed(source)

    analyze(lab)

    add_event(source, "late", 0)

    result = analyze(lab)

    assert result["created"] == 1

    assert result["removed"] == 1

    assert result["total"] == 1

    evidence = {

        row[0]

        for row in output.execute("""

            SELECT event_id

            FROM correlation_evidence

        """)

    }

    assert evidence == {
        "late", "a", "b"
    }


# ==========================================================
# TEST 5: DEVICE REGISTRY CHANGE
# ==========================================================

def test_registration_change(lab):

    source, _ = lab

    for i in range(3):

        add_event(
            source,
            str(i),
            i,
            device="Lab B"
        )

    assert analyze(lab)["total"] == 0

    with closing(connect(source)) as db:

        with db:

            db.execute("""

                INSERT INTO devices
                VALUES ('Lab B')

            """)

    result = analyze(lab)

    assert result["created"] == 1

    assert result["devices"] == 2


# ==========================================================
# TEST 6: UNREGISTERED DEVICE EXCLUSION
# ==========================================================

def test_unregistered_device(lab):

    source, _ = lab

    for i in range(3):

        add_event(
            source,
            str(i),
            device="Unknown Lab"
        )

    result = analyze(lab)

    assert result["events"] == 0

    assert result["total"] == 0


# ==========================================================
# TEST 7: RULE DISABLED
# ==========================================================

def test_disabled_rule(lab):

    source, _ = lab

    seed(source)

    analyze(lab)

    result = analyze(

        lab,

        (replace(RULE, enabled=False),)

    )

    assert result["events"] == 0

    assert result["removed"] == 1

    assert result["total"] == 0


# ==========================================================
# TEST 8: IRRELEVANT EVENTS
# ==========================================================

def test_irrelevant_event(lab):

    source, _ = lab

    seed(source)

    analyze(lab)

    add_event(
        source,
        "heartbeat",
        category="heartbeat"
    )

    result = analyze(lab)

    assert result["skipped"] is True

    assert result["total"] == 1


# ==========================================================
# TEST 9: DETECTION POLICY CHANGE
# ==========================================================

def test_policy_change(lab):

    source, output = lab

    seed(source)

    analyze(lab)

    result = analyze(

        lab,

        (replace(RULE, severity="HIGH"),)

    )

    assert result["created"] == 1

    assert result["removed"] == 1

    severity = output.execute("""

        SELECT severity

        FROM correlation_alerts

    """).fetchone()[0]

    assert severity == "HIGH"


# ==========================================================
# TEST 10: INPUT DATABASE PRESERVATION
# ==========================================================

def test_input_preserved(lab):

    source, _ = lab

    seed(source)

    before = read_snapshot(
        source,
        [RULE]
    )

    analyze(lab)

    after = read_snapshot(
        source,
        [RULE]
    )

    assert before == after

    with closing(

        sqlite3.connect(source)

    ) as db:

        assert db.execute("""

            SELECT COUNT(*)

            FROM events

        """).fetchone()[0] == 3

        assert db.execute("""

            SELECT COUNT(*)

            FROM sqlite_master

            WHERE name = 'correlation_alerts'

        """).fetchone()[0] == 0


# ==========================================================
# TEST 11: TRANSACTION ROLLBACK
# ==========================================================

def test_transaction_rollback(lab):

    source, output = lab

    seed(source)

    analyze(lab)

    previous = get_state(output)

    devices, events = read_snapshot(
        source,
        [RULE]
    )

    original, = correlate(
        events,
        [RULE],
        devices
    )

    invalid = replace(

        original,

        finding_id="invalid-finding",

        event_ids=("duplicate", "duplicate")

    )

    with pytest.raises(sqlite3.IntegrityError):

        reconcile_findings(

            output,

            [invalid],

            "invalid-state",

            3

        )

    assert get_state(output) == previous

    assert output.execute("""

        SELECT finding_id

        FROM correlation_alerts

    """).fetchone()[0] == original.finding_id

    assert output.execute("""

        SELECT COUNT(*)

        FROM correlation_evidence

    """).fetchone()[0] == 3


# ==========================================================
# TEST 12: INPUT OUTPUT PATH GUARD
# ==========================================================

def test_same_database_rejected(lab):

    source, _ = lab

    with pytest.raises(
        ValueError,
        match="must differ"
    ):

        validate_paths(
            source,
            source
        )
