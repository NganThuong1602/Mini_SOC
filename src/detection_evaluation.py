
"""Reproducible evaluation using labeled synthetic service events."""

import argparse
import json

from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone

from .detection_registry import load_rules
from .correlation_engine import correlate


# ==========================================================
# SYNTHETIC BENCHMARK METADATA
# ==========================================================

BENCHMARK_VERSION = "1.0"

BENCHMARK_RULE = "SOC-CORR-002"

BASE_TIME = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc
)


@dataclass(frozen=True)
class EvaluationCase:

    case_id: str
    description: str
    expected_positive: bool
    event_offsets: tuple[int, ...]


# ==========================================================
# LABELED SYNTHETIC DATASET
# ==========================================================

CASES = (

    EvaluationCase(
        "CASE-001",
        "Simulated service incident A",
        True,
        (0, 10, 20)
    ),

    EvaluationCase(
        "CASE-002",
        "Simulated service incident B",
        True,
        (0, 15, 30, 45)
    ),

    EvaluationCase(
        "CASE-003",
        "Simulated service incident C",
        True,
        (20, 0, 10)
    ),

    EvaluationCase(
        "CASE-004",
        "Approved synthetic maintenance",
        False,
        (0, 10, 20)
    ),

    EvaluationCase(
        "CASE-005",
        "Simulated incident with incomplete telemetry",
        True,
        (0,)
    ),

    EvaluationCase(
        "CASE-006",
        "Normal synthetic operation",
        False,
        ()
    ),

    EvaluationCase(
        "CASE-007",
        "Isolated recoverable service error",
        False,
        (0,)
    ),

    EvaluationCase(
        "CASE-008",
        "Expected temporary maintenance errors",
        False,
        (0, 15)
    ),

)


# ==========================================================
# BUILD SYNTHETIC EVENTS
# ==========================================================

def build_events(case):

    return [

        {

            "id": f"{case.case_id}-event-{index}",

            "device": "Synthetic Lab",

            "category": "service_failure",

            "timestamp": (

                BASE_TIME
                + timedelta(seconds=offset)

            ).isoformat(),

        }

        for index, offset in enumerate(
            case.event_offsets
        )

    ]


# ==========================================================
# SAFE DIVISION
# ==========================================================

def safe_divide(numerator, denominator):

    if denominator == 0:
        return None

    return numerator / denominator


# ==========================================================
# CONFUSION MATRIX AND METRICS
# ==========================================================

def calculate_metrics(expected, predicted):

    expected = tuple(expected)

    predicted = tuple(predicted)

    if len(expected) != len(predicted):

        raise ValueError(
            "Expected and predicted labels must have equal length"
        )

    if any(

        type(value) is not bool

        for value in expected + predicted

    ):

        raise ValueError(
            "Evaluation labels must be boolean"
        )

    tp = tn = fp = fn = 0

    for actual, prediction in zip(
        expected,
        predicted
    ):

        if actual and prediction:

            tp += 1

        elif not actual and not prediction:

            tn += 1

        elif not actual and prediction:

            fp += 1

        else:

            fn += 1

    total = len(expected)

    return {

        "total_samples": total,

        "true_positive": tp,

        "true_negative": tn,

        "false_positive": fp,

        "false_negative": fn,

        "accuracy": safe_divide(
            tp + tn,
            total
        ),

        "precision": safe_divide(
            tp,
            tp + fp
        ),

        "recall": safe_divide(
            tp,
            tp + fn
        ),

        "f1_score": safe_divide(
            2 * tp,
            2 * tp + fp + fn
        ),

        "false_positive_rate": safe_divide(
            fp,
            fp + tn
        ),

    }


# ==========================================================
# CLASSIFY EVALUATION OUTCOME
# ==========================================================

def classify_outcome(expected, predicted):

    if expected and predicted:
        return "TP"

    if not expected and not predicted:
        return "TN"

    if not expected and predicted:
        return "FP"

    return "FN"


# ==========================================================
# RUN SYNTHETIC BENCHMARK
# ==========================================================

def evaluate_cases(rule, cases=CASES):

    if rule.rule_id != BENCHMARK_RULE:

        raise ValueError(
            "Unsupported benchmark rule"
        )

    if not rule.enabled:

        raise ValueError(
            "Benchmark rule must be enabled"
        )

    if rule.category != "service_failure":

        raise ValueError(
            "Benchmark requires service failure events"
        )

    results = []

    # Every case is evaluated independently.

    for case in cases:

        events = build_events(case)

        findings = correlate(

            events,

            [rule],

            {"Synthetic Lab"}

        )

        predicted = bool(findings)

        results.append({

            "case_id": case.case_id,

            "description": case.description,

            "event_count": len(events),

            "expected_positive": case.expected_positive,

            "predicted_positive": predicted,

            "finding_count": len(findings),

            "outcome": classify_outcome(

                case.expected_positive,

                predicted

            ),

        })

    metrics = calculate_metrics(

        [
            row["expected_positive"]
            for row in results
        ],

        [
            row["predicted_positive"]
            for row in results
        ]

    )

    return {

        "benchmark_version": BENCHMARK_VERSION,

        "dataset_type": "SYNTHETIC",

        "evaluation_unit": "scenario",

        "positive_label": (
            "Synthetic service incident requiring review"
        ),

        "rule": asdict(rule),

        "metrics": metrics,

        "cases": results,

    }


# ==========================================================
# LOAD ACTIVE PROJECT RULE
# ==========================================================

def get_evaluation_report():

    rules = load_rules()

    matches = [

        rule

        for rule in rules

        if rule.rule_id == BENCHMARK_RULE

    ]

    if len(matches) != 1:

        raise ValueError(
            "Benchmark rule not uniquely configured"
        )

    return evaluate_cases(matches[0])


# ==========================================================
# FORMAT METRICS
# ==========================================================

def format_metric(value):

    if value is None:
        return "N/A"

    return f"{value * 100:.2f}%"


# ==========================================================
# CONSOLE REPORT
# ==========================================================

def print_report(report):

    metrics = report["metrics"]

    print("=" * 60)

    print("MINI SOC | DETECTION EVALUATION")

    print("=" * 60)

    print(f"Benchmark: {report['benchmark_version']}")

    print(f"Dataset: {report['dataset_type']}")

    print(f"Rule: {report['rule']['rule_id']}")

    print(f"Evaluation unit: {report['evaluation_unit']}")

    print(f"Total scenarios: {metrics['total_samples']}")

    print("-" * 60)

    print("CONFUSION MATRIX")

    print(f"True Positive:  {metrics['true_positive']}")

    print(f"True Negative:  {metrics['true_negative']}")

    print(f"False Positive: {metrics['false_positive']}")

    print(f"False Negative: {metrics['false_negative']}")

    print("-" * 60)

    print("DETECTION METRICS")

    for key, title in (

        ("accuracy", "Accuracy"),

        ("precision", "Precision"),

        ("recall", "Recall"),

        ("f1_score", "F1-Score"),

        ("false_positive_rate", "False Positive Rate"),

    ):

        print(
            f"{title}: {format_metric(metrics[key])}"
        )

    print("-" * 60)

    print("SCENARIO RESULTS")

    for row in report["cases"]:

        print(

            f"{row['case_id']} | "

            f"{row['outcome']} | "

            f"{row['description']}"

        )

    print("-" * 60)

    print("Synthetic benchmark only.")

    print("Results do not establish real-world detection accuracy.")

    print("No live database accessed or modified.")


# ==========================================================
# COMMAND-LINE INTERFACE
# ==========================================================

def main():

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the evaluation report as JSON"
    )

    args = parser.parse_args()

    try:

        report = get_evaluation_report()

    except (OSError, ValueError) as exc:

        parser.exit(
            1,
            f"Evaluation error: {exc}\n"
        )

    if args.json:

        print(
            json.dumps(report, indent=2)
        )

    else:

        print_report(report)


if __name__ == "__main__":

    main()
