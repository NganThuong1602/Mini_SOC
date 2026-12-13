
"""Conservative MITRE ATT&CK annotations for defensive alert review."""

import argparse
import sqlite3

from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path

from .alert_enrichment import get_alert_report

from .risk_scoring import (
    DEFAULT_DATABASE,
    DEFAULT_CORRELATION,
)


# ==========================================================
# MAPPING METADATA
# ==========================================================

MAPPING_REVIEW_DATE = "2026-12-13"


@dataclass(frozen=True)
class TechniqueMapping:

    technique_id: str

    technique_name: str

    tactics: tuple[str, ...]

    kind: str

    category: str

    rationale: str

    reference: str


# ==========================================================
# LOCAL ATT&CK MAPPING REGISTRY
# ==========================================================

ATTACK_MAPPING = {

    "SOC-CORR-001": TechniqueMapping(

        technique_id="T1110",

        technique_name="Brute Force",

        tactics=("Credential Access",),

        kind="CORRELATION",

        category="authentication_failure",

        rationale=(
            "Repeated authentication failures warrant "
            "analyst review. Account context and intent "
            "have not been established."
        ),

        reference=(
            "https://attack.mitre.org/techniques/T1110/"
        ),

    ),

    "SOC-WIN-01": TechniqueMapping(

        technique_id="T1685.005",

        technique_name="Clear Windows Event Logs",

        tactics=("Defense Impairment",),

        kind="SECURITY",

        category="audit_log_cleared",

        rationale=(
            "An audit log clearing observation may be "
            "relevant to this technique. Verify approved "
            "maintenance and available audit evidence."
        ),

        reference=(
            "https://attack.mitre.org/techniques/"
            "T1685/005/"
        ),

    ),

    "SOC-WIN-02": TechniqueMapping(

        technique_id="T1543.003",

        technique_name="Windows Service",

        tactics=(
            "Persistence",
            "Privilege Escalation",
        ),

        kind="SECURITY",

        category="service_installed",

        rationale=(
            "A service installation requires review "
            "against approved software changes. "
            "Malicious intent has not been established."
        ),

        reference=(
            "https://attack.mitre.org/techniques/"
            "T1543/003/"
        ),

    ),

}


UNMAPPED_REASONS = {

    "SOC-AUTH-01": (
        "A single authentication failure does not "
        "establish an ATT&CK technique."
    ),

    "SOC-SYS-01": (
        "A service failure alone does not establish "
        "adversarial behavior."
    ),

    "SOC-SYS-02": (
        "A generic system error lacks sufficient "
        "behavioral context for ATT&CK mapping."
    ),

    "SOC-CORR-002": (
        "Repeated service failures may be operational "
        "and require additional context."
    ),

}


# ==========================================================
# EMPTY MAPPING RESULT
# ==========================================================

def empty_mapping(status, reason):

    return {

        "status": status,

        "technique_id": None,

        "technique_name": None,

        "tactics": (),

        "reference": None,

        "rationale": reason,

        "confirmed": False,

        "review_date": MAPPING_REVIEW_DATE,

    }


# ==========================================================
# MAP ONE ENRICHED ALERT
# ==========================================================

def map_alert(alert):

    rule_id = alert.get("rule_id")

    mapping = ATTACK_MAPPING.get(rule_id)

    # Unknown or overly broad rules remain unmapped.

    if mapping is None:

        return empty_mapping(

            "UNMAPPED",

            UNMAPPED_REASONS.get(

                rule_id,

                "No reviewed technique mapping "
                "is available for this rule."

            )

        )

    # Validate the context before assigning a candidate.

    if (

        alert.get("kind") != mapping.kind

        or alert.get("category") != mapping.category

    ):

        return empty_mapping(

            "INSUFFICIENT EVIDENCE",

            "Alert kind or category does not match "
            "the reviewed mapping."

        )

    expected = alert.get("expected_evidence")

    found = alert.get("evidence_found")

    if (

        alert.get("evidence_status") != "COMPLETE"

        or type(expected) is not int

        or expected < 1

        or type(found) is not int

        or found != expected

    ):

        return empty_mapping(

            "INSUFFICIENT EVIDENCE",

            "Required evidence references are "
            "missing or inconsistent."

        )

    # A candidate is a review annotation, not a
    # confirmed attack or measured detection result.

    result = asdict(mapping)

    result.pop("kind")

    result.pop("category")

    return {

        **result,

        "status": "CANDIDATE",

        "confirmed": False,

        "review_date": MAPPING_REVIEW_DATE,

    }


# ==========================================================
# ENRICH ALERT REPORT WITH ATT&CK METADATA
# ==========================================================

def annotate_report(report):

    alerts = [

        {

            **alert,

            "attack": map_alert(alert),

        }

        for alert in report["alerts"]

    ]

    statuses = Counter(

        alert["attack"]["status"]

        for alert in alerts

    )

    techniques = sorted({

        alert["attack"]["technique_id"]

        for alert in alerts

        if alert["attack"]["status"] == "CANDIDATE"

    })

    return {

        **report,

        "alerts": alerts,

        "attack_summary": {

            "reviewed_alerts": len(alerts),

            "candidate_alerts": statuses["CANDIDATE"],

            "unmapped_alerts": statuses["UNMAPPED"],

            "insufficient_evidence": statuses[
                "INSUFFICIENT EVIDENCE"
            ],

            "unique_candidate_techniques": techniques,

        },

    }


# ==========================================================
# READ-ONLY ATT&CK REPORT
# ==========================================================

def get_attack_report(

    database=DEFAULT_DATABASE,

    correlation_database=DEFAULT_CORRELATION,

    **options

):

    report = get_alert_report(

        database=database,

        correlation_database=correlation_database,

        **options

    )

    return annotate_report(report)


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

    parser.add_argument(

        "--limit",

        type=int,

        default=50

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

        report = get_attack_report(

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
            f"ATT&CK mapping error: {exc}\n"
        )

    summary = report["attack_summary"]

    print("=" * 60)

    print("MINI SOC | MITRE ATT&CK MAPPING")

    print("=" * 60)

    print(f"Mapping reviewed: {MAPPING_REVIEW_DATE}")

    print(f"Window: {report['window_hours']} hours")

    print(f"Matching alerts: {report['total_matches']}")

    print(f"Reviewed alerts: {summary['reviewed_alerts']}")

    print(f"Candidate alerts: {summary['candidate_alerts']}")

    print(f"Unmapped alerts: {summary['unmapped_alerts']}")

    print(

        "Insufficient evidence: "

        f"{summary['insufficient_evidence']}"

    )

    print(

        "Unique candidate techniques: "

        f"{len(summary['unique_candidate_techniques'])}"

    )

    print("Database access: READ ONLY")

    for index, alert in enumerate(
        report["alerts"],
        start=1
    ):

        mapping = alert["attack"]

        print("-" * 60)

        print(

            f"[{index}] {alert['rule_id']} | "

            f"{alert['device']} | "

            f"{alert['severity']}"

        )

        print(f"Title: {alert['title']}")

        print(f"Mapping status: {mapping['status']}")

        if mapping["technique_id"] is not None:

            print(

                f"Technique: {mapping['technique_id']} "

                f"- {mapping['technique_name']}"

            )

            print(

                "Tactics: "

                + ", ".join(mapping["tactics"])

            )

            print(f"Reference: {mapping['reference']}")

        print(f"Reason: {mapping['rationale']}")

    print("-" * 60)

    print("Summary applies to displayed alerts only.")

    print("Candidate mappings require analyst review.")

    print("Technique coverage has not been measured.")

    print("Source databases unchanged.")


if __name__ == "__main__":

    main()
