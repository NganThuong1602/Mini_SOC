
import pytest

from src import attack_mapping

from src.attack_mapping import (
    map_alert,
    annotate_report,
    get_attack_report,
)


# ==========================================================
# SYNTHETIC ALERT FIXTURE
# ==========================================================

def sample_alert(**changes):

    alert = {

        "alert_id": "synthetic-alert-1",

        "rule_id": "SOC-WIN-02",

        "kind": "SECURITY",

        "device": "Synthetic Lab",

        "category": "service_installed",

        "severity": "MEDIUM",

        "title": "Synthetic observation",

        "expected_evidence": 1,

        "evidence_found": 1,

        "evidence_status": "COMPLETE",

    }

    alert.update(changes)

    return alert


# ==========================================================
# TEST 1-3: REVIEWED CANDIDATE MAPPINGS
# ==========================================================

@pytest.mark.parametrize(

    "rule_id,kind,category,technique_id",

    [

        (
            "SOC-CORR-001",
            "CORRELATION",
            "authentication_failure",
            "T1110",
        ),

        (
            "SOC-WIN-01",
            "SECURITY",
            "audit_log_cleared",
            "T1685.005",
        ),

        (
            "SOC-WIN-02",
            "SECURITY",
            "service_installed",
            "T1543.003",
        ),

    ]

)
def test_candidate_mapping(
    rule_id,
    kind,
    category,
    technique_id
):

    alert = sample_alert(

        rule_id=rule_id,

        kind=kind,

        category=category,

    )

    result = map_alert(alert)

    assert result["status"] == "CANDIDATE"

    assert result["technique_id"] == technique_id

    assert result["confirmed"] is False

    assert result["reference"].startswith(
        "https://attack.mitre.org/techniques/"
    )

    assert result["tactics"]


# ==========================================================
# TEST 4-7: CONSERVATIVE UNMAPPED RULES
# ==========================================================

@pytest.mark.parametrize(

    "rule_id",

    [

        "SOC-AUTH-01",

        "SOC-SYS-02",

        "SOC-CORR-002",

        "UNKNOWN-RULE",

    ]

)
def test_unmapped_rules(rule_id):

    result = map_alert(

        sample_alert(rule_id=rule_id)

    )

    assert result["status"] == "UNMAPPED"

    assert result["technique_id"] is None

    assert result["confirmed"] is False

    assert result["tactics"] == ()


# ==========================================================
# TEST 8-10: EVIDENCE AND CONTEXT VALIDATION
# ==========================================================

@pytest.mark.parametrize(

    "changes",

    [

        {"kind": "CORRELATION"},

        {"category": "system_event"},

        {
            "evidence_status": "PARTIAL",
            "evidence_found": 0,
        },

    ]

)
def test_insufficient_evidence(changes):

    result = map_alert(

        sample_alert(**changes)

    )

    assert result["status"] == (
        "INSUFFICIENT EVIDENCE"
    )

    assert result["technique_id"] is None

    assert result["confirmed"] is False


# ==========================================================
# TEST 11: REPORT ANNOTATION AND SUMMARY
# ==========================================================

def test_report_summary():

    original = {

        "total_matches": 10,

        "returned": 4,

        "alerts": [

            sample_alert(),

            sample_alert(
                alert_id="second-alert"
            ),

            sample_alert(

                rule_id="SOC-SYS-02",

                category="system_event"

            ),

            sample_alert(

                evidence_status="PARTIAL",

                evidence_found=0

            ),

        ],

    }

    result = annotate_report(original)

    summary = result["attack_summary"]

    assert summary["reviewed_alerts"] == 4

    assert summary["candidate_alerts"] == 2

    assert summary["unmapped_alerts"] == 1

    assert summary["insufficient_evidence"] == 1

    assert summary["unique_candidate_techniques"] == [

        "T1543.003"

    ]

    # Preserve the original report.

    assert result["total_matches"] == 10

    assert "attack" not in original["alerts"][0]

    assert "attack_summary" not in original


# ==========================================================
# TEST 12: REPORT INTEGRATION
# ==========================================================

def test_report_integration(monkeypatch):

    captured = {}

    def fake_report(**options):

        captured.update(options)

        return {

            "total_matches": 1,

            "returned": 1,

            "alerts": [

                sample_alert(

                    rule_id="SOC-SYS-02",

                    category="system_event"

                )

            ],

        }

    monkeypatch.setattr(

        attack_mapping,

        "get_alert_report",

        fake_report

    )

    result = get_attack_report(

        database="synthetic-live.sqlite3",

        correlation_database="synthetic-corr.sqlite3",

        hours=24,

        limit=5,

        device="Synthetic Lab"

    )

    assert captured["hours"] == 24

    assert captured["limit"] == 5

    assert captured["device"] == "Synthetic Lab"

    assert result["attack_summary"]["unmapped_alerts"] == 1

    assert result["attack_summary"]["candidate_alerts"] == 0
