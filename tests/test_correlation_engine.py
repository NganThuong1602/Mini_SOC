
import sqlite3

from dataclasses import replace

from datetime import (
    datetime,
    timedelta,
    timezone
)

import pytest

from src.detection_registry import DetectionRule

from src.correlation_engine import correlate

from src.correlation_store import (
    initialize_store,
    save_findings
)


# ==========================================================
# SYNTHETIC TEST CONFIGURATION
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


def event(i, seconds=0, **changes):

    row = {

        "id": f"event-{i}",

        "device": "Lab A",

        "category": "service_failure",

        "timestamp": (
            BASE + timedelta(seconds=seconds)
        ).isoformat(),

    }

    row.update(changes)

    return row


def run(rows, rule=RULE):

    return correlate(

        rows,

        [rule],

        {"Lab A", "Lab B"}

    )


def sample():

    return [

        event(1, 0),

        event(2, 10),

        event(3, 20),

    ]


# ==========================================================
# TEST 1: CORRELATION MATCH
# ==========================================================

def test_match():

    finding, = run(sample())

    assert finding.rule_id == RULE.rule_id

    assert finding.event_ids == (
        "event-1",
        "event-2",
        "event-3"
    )

    assert finding.device == "Lab A"


# ==========================================================
# TEST 2: BELOW THRESHOLD
# ==========================================================

def test_below_threshold():

    assert run(sample()[:2]) == ()


# ==========================================================
# TEST 3: SEPARATE DEVICES
# ==========================================================

def test_separate_devices():

    rows = [

        event(1),

        event(2),

        event(3, device="Lab B"),

    ]

    assert run(rows) == ()


# ==========================================================
# TEST 4: UNREGISTERED DEVICE
# ==========================================================

def test_unregistered_device():

    rows = [

        event(i, device="Unknown")

        for i in range(3)

    ]

    assert run(rows) == ()


# ==========================================================
# TEST 5: SEPARATE CATEGORIES
# ==========================================================

def test_separate_categories():

    rows = [

        event(1),

        event(2),

        event(3, category="heartbeat"),

    ]

    assert run(rows) == ()


# ==========================================================
# TEST 6: DISABLED RULE
# ==========================================================

def test_disabled_rule():

    disabled = replace(
        RULE,
        enabled=False
    )

    assert run(sample(), disabled) == ()


# ==========================================================
# TEST 7: OUTSIDE TIME WINDOW
# ==========================================================

def test_outside_window():

    rows = [

        event(1, 0),

        event(2, 30),

        event(3, 61),

    ]

    assert run(rows) == ()


# ==========================================================
# TEST 8: TIME WINDOW BOUNDARY
# ==========================================================

def test_window_boundary():

    rows = [

        event(1, 0),

        event(2, 30),

        event(3, 60),

    ]

    assert len(run(rows)) == 1


# ==========================================================
# TEST 9: DUPLICATE EVENTS
# ==========================================================

def test_duplicate_event():

    rows = sample()

    assert run([rows[0]] * 3) == ()

    assert run(rows + rows) == run(rows)


# ==========================================================
# TEST 10: CONFLICTING EVENT ID
# ==========================================================

def test_conflicting_event_id():

    with pytest.raises(
        ValueError,
        match="Conflicting event ID"
    ):

        run([

            event(1, 0),

            event(1, 10),

        ])


# ==========================================================
# TEST 11: OUT-OF-ORDER EVENTS AND TIMEZONES
# ==========================================================

def test_out_of_order_and_timezone():

    rows = sample()

    rows[1]["timestamp"] = (
        "2026-01-01T07:00:10+07:00"
    )

    assert run(rows[::-1]) == run(sample())


# ==========================================================
# TEST 12: INVALID TIMESTAMPS
# ==========================================================

def test_invalid_timestamps():

    rows = [

        event(1),

        event(2),

        event(3, timestamp="invalid"),

        event(
            4,
            timestamp="2026-01-01T00:00:00"
        ),

    ]

    assert run(rows) == ()


# ==========================================================
# TEST 13: NON-OVERLAPPING EVIDENCE GROUPS
# ==========================================================

def test_non_overlapping_groups():

    rows = [

        event(i, i)

        for i in range(6)

    ]

    findings = run(rows)

    assert len(findings) == 2

    assert set(
        findings[0].event_ids
    ).isdisjoint(
        findings[1].event_ids
    )


# ==========================================================
# TEST 14: DATABASE DEDUPLICATION
# ==========================================================

def test_store_deduplication():

    db = sqlite3.connect(":memory:")

    try:

        initialize_store(db)

        findings = run(sample())

        assert save_findings(
            db,
            findings
        ) == 1

        assert save_findings(
            db,
            findings
        ) == 0

        assert db.execute("""

            SELECT COUNT(*)

            FROM correlation_alerts

        """).fetchone()[0] == 1

        assert db.execute("""

            SELECT COUNT(*)

            FROM correlation_evidence

        """).fetchone()[0] == 3

    finally:

        db.close()


# ==========================================================
# TEST 15: POLICY CHANGE IDENTITY
# ==========================================================

def test_policy_change_identity():

    original, = run(sample())

    changed, = run(

        sample(),

        replace(
            RULE,
            severity="HIGH"
        )

    )

    assert original.finding_id != changed.finding_id
