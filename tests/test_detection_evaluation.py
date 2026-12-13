
from dataclasses import replace

import pytest

from src.detection_registry import DetectionRule

from src.detection_evaluation import (

    CASES,

    EvaluationCase,

    calculate_metrics,

    evaluate_cases,

    get_evaluation_report,

)


# ==========================================================
# SYNTHETIC TEST RULE
# ==========================================================

RULE = DetectionRule(

    rule_id="SOC-CORR-002",

    title="Synthetic service evaluation",

    description="Synthetic benchmark only",

    category="service_failure",

    severity="MEDIUM",

    window_seconds=300,

    min_events=3,

    enabled=True,

)


# ==========================================================
# TEST 1: MIXED CONFUSION MATRIX
# ==========================================================

def test_mixed_metrics():

    metrics = calculate_metrics(

        [True, True, False, False],

        [True, False, True, False]

    )

    assert metrics["true_positive"] == 1

    assert metrics["true_negative"] == 1

    assert metrics["false_positive"] == 1

    assert metrics["false_negative"] == 1

    assert metrics["accuracy"] == 0.5

    assert metrics["precision"] == 0.5

    assert metrics["recall"] == 0.5

    assert metrics["f1_score"] == 0.5

    assert metrics["false_positive_rate"] == 0.5


# ==========================================================
# TEST 2: PERFECT CLASSIFICATION
# ==========================================================

def test_perfect_metrics():

    metrics = calculate_metrics(

        [True, False],

        [True, False]

    )

    assert metrics["accuracy"] == 1

    assert metrics["precision"] == 1

    assert metrics["recall"] == 1

    assert metrics["f1_score"] == 1

    assert metrics["false_positive_rate"] == 0


# ==========================================================
# TEST 3: NO POSITIVE SAMPLES
# ==========================================================

def test_no_positive_samples():

    metrics = calculate_metrics(

        [False, False],

        [False, False]

    )

    assert metrics["accuracy"] == 1

    assert metrics["precision"] is None

    assert metrics["recall"] is None

    assert metrics["f1_score"] is None


# ==========================================================
# TEST 4: EMPTY DATASET
# ==========================================================

def test_empty_dataset():

    metrics = calculate_metrics([], [])

    assert metrics["total_samples"] == 0

    assert metrics["accuracy"] is None

    assert metrics["precision"] is None

    assert metrics["false_positive_rate"] is None


# ==========================================================
# TEST 5: INVALID LABEL LENGTH
# ==========================================================

def test_invalid_length():

    with pytest.raises(ValueError):

        calculate_metrics(

            [True, False],

            [True]

        )


# ==========================================================
# TEST 6: INVALID LABEL TYPE
# ==========================================================

def test_invalid_label_type():

    with pytest.raises(ValueError):

        calculate_metrics(

            [1, 0],

            [True, False]

        )


# ==========================================================
# TEST 7: BENCHMARK METRICS
# ==========================================================

def test_benchmark():

    report = evaluate_cases(RULE)

    metrics = report["metrics"]

    assert metrics["total_samples"] == 8

    assert metrics["true_positive"] == 3

    assert metrics["true_negative"] == 3

    assert metrics["false_positive"] == 1

    assert metrics["false_negative"] == 1

    assert metrics["accuracy"] == 0.75

    assert metrics["precision"] == 0.75

    assert metrics["recall"] == 0.75

    assert metrics["f1_score"] == 0.75

    assert metrics["false_positive_rate"] == 0.25


# ==========================================================
# TEST 8: SCENARIO ISOLATION
# ==========================================================

def test_scenario_isolation():

    cases = (

        EvaluationCase(
            "A",
            "Synthetic case A",
            False,
            (0, 10)
        ),

        EvaluationCase(
            "B",
            "Synthetic case B",
            False,
            (0, 10)
        ),

    )

    report = evaluate_cases(RULE, cases)

    assert report["metrics"]["true_negative"] == 2

    assert report["metrics"]["false_positive"] == 0


# ==========================================================
# TEST 9: DISABLED RULE VALIDATION
# ==========================================================

def test_disabled_rule():

    disabled = replace(
        RULE,
        enabled=False
    )

    with pytest.raises(ValueError):

        evaluate_cases(disabled)


# ==========================================================
# TEST 10: WRONG RULE VALIDATION
# ==========================================================

def test_wrong_rule():

    wrong = replace(
        RULE,
        rule_id="SOC-CORR-999"
    )

    with pytest.raises(ValueError):

        evaluate_cases(wrong)


# ==========================================================
# TEST 11: REPRODUCIBLE RESULTS
# ==========================================================

def test_reproducibility():

    first = evaluate_cases(RULE, CASES)

    second = evaluate_cases(RULE, CASES)

    assert first == second


# ==========================================================
# TEST 12: PROJECT CONFIGURATION INTEGRATION
# ==========================================================

def test_project_integration():

    report = get_evaluation_report()

    assert report["dataset_type"] == "SYNTHETIC"

    assert report["rule"]["rule_id"] == "SOC-CORR-002"

    assert report["metrics"]["total_samples"] == 8
