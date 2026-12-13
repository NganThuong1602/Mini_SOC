
import sqlite3

from contextlib import closing

import pytest

from src.alert_review import (
    initialize_store,
    record_review,
    get_latest_review,
    annotate_reviews,
    get_history,
    select_alert,
    validate_review,
    validate_review_path,
    load_review_report,
)

from src.risk_scoring import open_readonly


# ==========================================================
# SYNTHETIC FIXTURES
# ==========================================================

@pytest.fixture
def db():

    connection = sqlite3.connect(":memory:")

    initialize_store(connection)

    try:
        yield connection
    finally:
        connection.close()


def sample_alert(**changes):

    alert = {

        "kind": "SECURITY",

        "alert_id": "synthetic-event-1:SOC-SYS-02",

        "rule_id": "SOC-SYS-02",

        "device": "Lab A",

        "severity": "MEDIUM",

        "title": "Synthetic system error",

    }

    alert.update(changes)

    return alert


def sample_report(*alerts):

    return {

        "total_matches": len(alerts),

        "alerts": list(alerts),

    }


# ==========================================================
# TEST 1: DEFAULT NEW STATUS
# ==========================================================

def test_default_new(db):

    report = sample_report(sample_alert())

    result = annotate_reviews(report, db)

    assert result["alerts"][0]["review"]["status"] == "NEW"

    assert result["review_summary"]["NEW"] == 1


# ==========================================================
# TEST 2: CREATE REVIEW
# ==========================================================

def test_create_review(db):

    alert = sample_alert()

    review_id = record_review(

        db,
        alert,
        "UNDER REVIEW",
        "Synthetic review started."

    )

    assert review_id == 1

    result = get_latest_review(
        db,
        alert["kind"],
        alert["alert_id"]
    )

    assert result["previous_status"] == "NEW"

    assert result["status"] == "UNDER REVIEW"

    assert result["reviewed_at"]


# ==========================================================
# TEST 3: STATUS CHANGE HISTORY
# ==========================================================

def test_status_history(db):

    alert = sample_alert()

    record_review(
        db,
        alert,
        "UNDER REVIEW",
        "Synthetic assessment."
    )

    record_review(
        db,
        alert,
        "BENIGN",
        "Known synthetic software error."
    )

    history = get_history(db)

    assert len(history) == 2

    assert history[0]["status"] == "BENIGN"

    assert history[0]["previous_status"] == "UNDER REVIEW"

    assert history[1]["status"] == "UNDER REVIEW"


# ==========================================================
# TEST 4: ALERT KIND SEPARATION
# ==========================================================

def test_alert_kind_separation(db):

    security = sample_alert()

    correlation = sample_alert(
        kind="CORRELATION"
    )

    record_review(
        db,
        security,
        "UNDER REVIEW",
        "Review synthetic security alert."
    )

    report = annotate_reviews(

        sample_report(security, correlation),

        db

    )

    assert report["alerts"][0]["review"]["status"] == (
        "UNDER REVIEW"
    )

    assert report["alerts"][1]["review"]["status"] == "NEW"


# ==========================================================
# TEST 5: REOPEN REVIEW
# ==========================================================

def test_reopen_review(db):

    alert = sample_alert()

    record_review(
        db,
        alert,
        "BENIGN",
        "Initial synthetic assessment."
    )

    record_review(
        db,
        alert,
        "NEEDS INVESTIGATION",
        "Additional synthetic context requires review."
    )

    history = get_history(db)

    assert history[0]["previous_status"] == "BENIGN"

    assert history[0]["status"] == "NEEDS INVESTIGATION"

    assert len(history) == 2


# ==========================================================
# TEST 6: INVALID STATUS
# ==========================================================

def test_invalid_status(db):

    with pytest.raises(ValueError):

        record_review(

            db,
            sample_alert(),
            "INVALID",
            "Test note."

        )

    assert get_history(db) == []


# ==========================================================
# TEST 7: NOTE VALIDATION
# ==========================================================

def test_note_validation():

    for note in (
        "",
        " ",
        "x" * 501,
        None,
        "line one\nline two",
    ):

        with pytest.raises(ValueError):

            validate_review(
                "UNDER REVIEW",
                note
            )


# ==========================================================
# TEST 8: HISTORY LIMIT AND ORDER
# ==========================================================

def test_history_limit(db):

    alert = sample_alert()

    for i in range(3):

        record_review(

            db,
            alert,
            "UNDER REVIEW",
            f"Synthetic note {i}"

        )

    history = get_history(db, limit=2)

    assert len(history) == 2

    assert history[0]["review_id"] == 3

    assert history[1]["review_id"] == 2

    with pytest.raises(ValueError):
        get_history(db, limit=0)


# ==========================================================
# TEST 9: ALERT SELECTION
# ==========================================================

def test_alert_selection():

    alert = sample_alert()

    report = sample_report(alert)

    assert select_alert(

        report,
        alert["kind"],
        alert["alert_id"]

    ) == alert

    with pytest.raises(ValueError):

        select_alert(
            report,
            "SECURITY",
            "unknown-alert"
        )

    with pytest.raises(ValueError):

        select_alert(

            sample_report(alert, alert),

            alert["kind"],

            alert["alert_id"]

        )


# ==========================================================
# TEST 10: ORIGINAL REPORT PRESERVATION
# ==========================================================

def test_original_report_preserved(db):

    alert = sample_alert()

    original = sample_report(alert)

    record_review(

        db,
        alert,
        "FALSE POSITIVE",
        "Synthetic fixture has a known classification."

    )

    result = annotate_reviews(original, db)

    assert result["review_summary"]["FALSE POSITIVE"] == 1

    assert "review" not in original["alerts"][0]

    assert "review_summary" not in original

    assert result["alerts"][0]["severity"] == "MEDIUM"

    assert result["total_matches"] == 1


# ==========================================================
# TEST 11: PERSISTENCE AND READ-ONLY REPORT
# ==========================================================

def test_persistence(tmp_path):

    path = tmp_path / "reviews.sqlite3"

    alert = sample_alert()

    report = sample_report(alert)

    initial = load_review_report(report, path)

    assert initial["review_summary"]["NEW"] == 1

    assert not path.exists()

    with closing(sqlite3.connect(path)) as db:

        initialize_store(db)

        record_review(

            db,
            alert,
            "UNDER REVIEW",
            "Synthetic persistence test."

        )

    result = load_review_report(report, path)

    assert result["review_summary"]["UNDER REVIEW"] == 1

    with closing(open_readonly(path)) as db:

        with pytest.raises(sqlite3.OperationalError):

            db.execute(
                "DELETE FROM alert_review_history"
            )

        assert len(get_history(db)) == 1


# ==========================================================
# TEST 12: DATABASE PATH PROTECTION
# ==========================================================

def test_database_path_protection(tmp_path):

    live = tmp_path / "live.sqlite3"

    corr = tmp_path / "correlation.sqlite3"

    reviews = tmp_path / "reviews.sqlite3"

    assert validate_review_path(
        reviews, live, corr
    ) == reviews.resolve()

    for source in (live, corr):

        with pytest.raises(
            ValueError,
            match="must differ"
        ):

            validate_review_path(
                source, live, corr
            )
