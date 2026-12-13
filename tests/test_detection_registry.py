
import json

import pytest

from src.detection_registry import (
    enabled_rules,
    load_rules
)


# ==========================================================
# SYNTHETIC TEST DATA
# ==========================================================

def sample_rule(**changes):

    rule = {
        "rule_id": "SOC-CORR-001",
        "title": "Synthetic rule",
        "description": "Test configuration only",
        "category": "authentication_failure",
        "severity": "MEDIUM",
        "window_seconds": 60,
        "min_events": 3,
        "enabled": True,
    }

    rule.update(changes)

    return rule


def write_config(tmp_path, rules):

    path = tmp_path / "detection.json"

    path.write_text(
        json.dumps({
            "schema_version": 1,
            "rules": rules
        }),
        encoding="utf-8"
    )

    return path


# ==========================================================
# TEST 1: LOAD VALID CONFIGURATION
# ==========================================================

def test_load_registry(tmp_path):

    rules = load_rules(
        write_config(
            tmp_path,
            [sample_rule()]
        )
    )

    assert len(rules) == 1

    assert rules[0].rule_id == "SOC-CORR-001"

    assert rules[0].window_seconds == 60


# ==========================================================
# TEST 2: ENABLED RULE FILTER
# ==========================================================

def test_enabled_rules(tmp_path):

    raw = [
        sample_rule(),
        sample_rule(
            rule_id="SOC-CORR-002",
            enabled=False
        )
    ]

    rules = load_rules(
        write_config(tmp_path, raw)
    )

    assert len(rules) == 2

    assert len(enabled_rules(rules)) == 1


# ==========================================================
# TEST 3: DUPLICATE RULE ID
# ==========================================================

def test_duplicate_id(tmp_path):

    with pytest.raises(
        ValueError,
        match="Duplicate"
    ):

        load_rules(
            write_config(
                tmp_path,
                [
                    sample_rule(),
                    sample_rule()
                ]
            )
        )


# ==========================================================
# TEST 4: INVALID JSON
# ==========================================================

def test_bad_json(tmp_path):

    path = tmp_path / "bad.json"

    path.write_text(
        "{invalid",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):

        load_rules(path)


# ==========================================================
# TEST 5: EMPTY RULE LIST
# ==========================================================

def test_empty_rules(tmp_path):

    with pytest.raises(ValueError):

        load_rules(
            write_config(tmp_path, [])
        )


# ==========================================================
# TEST 6: UNKNOWN FIELD
# ==========================================================

def test_unknown_field(tmp_path):

    with pytest.raises(ValueError):

        load_rules(
            write_config(
                tmp_path,
                [
                    sample_rule(extra=True)
                ]
            )
        )


# ==========================================================
# TEST 7-14: INVALID RULE PROPERTIES
# ==========================================================

@pytest.mark.parametrize(
    "field,value",
    [
        ("rule_id", "invalid"),
        ("severity", "CRITICAL"),
        ("category", ""),
        ("window_seconds", 0),
        ("min_events", 1),
        ("enabled", "true"),
        ("title", " "),
        ("description", None),
    ]
)
def test_invalid_rule(tmp_path, field, value):

    with pytest.raises(ValueError):

        load_rules(
            write_config(
                tmp_path,
                [
                    sample_rule(
                        **{field: value}
                    )
                ]
            )
        )


# ==========================================================
# TEST 15: PROJECT CONFIGURATION
# ==========================================================

def test_project_configuration():

    rules = load_rules()

    assert rules

    assert len({
        rule.rule_id
        for rule in rules
    }) == len(rules)
