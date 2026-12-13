
"""Validated configuration for defensive event correlation rules."""

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

DEFAULT_CONFIG = ROOT / "config.detection.json"

SEVERITIES = {"LOW", "MEDIUM", "HIGH"}


# ==========================================================
# DETECTION RULE MODEL
# ==========================================================

@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    description: str
    category: str
    severity: str
    window_seconds: int
    min_events: int
    enabled: bool


RULE_FIELDS = set(DetectionRule.__dataclass_fields__)


# ==========================================================
# RULE VALIDATION
# ==========================================================

def _validate_rule(raw):

    if not isinstance(raw, dict) or set(raw) != RULE_FIELDS:
        raise ValueError(
            "Rule fields do not match schema"
        )

    for key in (
        "rule_id",
        "title",
        "description",
        "category",
        "severity"
    ):
        if (
            not isinstance(raw[key], str)
            or not raw[key].strip()
        ):
            raise ValueError(f"Invalid {key}")

    # Validate unique rule ID format
    if not re.fullmatch(
        r"SOC-CORR-[0-9]{3,}",
        raw["rule_id"]
    ):
        raise ValueError("Invalid rule_id")

    # Validate event category format
    if not re.fullmatch(
        r"[a-z][a-z0-9_]*",
        raw["category"]
    ):
        raise ValueError("Invalid category")

    # Validate severity
    if raw["severity"] not in SEVERITIES:
        raise ValueError("Invalid severity")

    # Validate time window
    if (
        type(raw["window_seconds"]) is not int
        or not 1 <= raw["window_seconds"] <= 86400
    ):
        raise ValueError("Invalid window_seconds")

    # Validate minimum event count
    if (
        type(raw["min_events"]) is not int
        or not 2 <= raw["min_events"] <= 10000
    ):
        raise ValueError("Invalid min_events")

    # Validate enabled flag
    if type(raw["enabled"]) is not bool:
        raise ValueError("Invalid enabled flag")

    return DetectionRule(**raw)


# ==========================================================
# LOAD DETECTION RULES
# ==========================================================

def load_rules(path=DEFAULT_CONFIG):

    with Path(path).open(
        encoding="utf-8-sig"
    ) as file:
        config = json.load(file)

    # Validate configuration structure
    if (
        not isinstance(config, dict)
        or set(config) != {"schema_version", "rules"}
    ):
        raise ValueError(
            "Invalid detection configuration fields"
        )

    # Validate schema version
    if (
        type(config["schema_version"]) is not int
        or config["schema_version"] != 1
    ):
        raise ValueError("Unsupported schema version")

    # Validate rules list
    if (
        not isinstance(config["rules"], list)
        or not config["rules"]
    ):
        raise ValueError(
            "Rules must be a non-empty list"
        )

    rules = []
    seen = set()

    for raw in config["rules"]:

        rule = _validate_rule(raw)

        # Prevent duplicate rule IDs
        if rule.rule_id in seen:
            raise ValueError(
                f"Duplicate rule ID: {rule.rule_id}"
            )

        seen.add(rule.rule_id)
        rules.append(rule)

    return tuple(rules)


# ==========================================================
# ENABLED RULE FILTER
# ==========================================================

def enabled_rules(rules):

    return tuple(
        rule
        for rule in rules
        if rule.enabled
    )


# ==========================================================
# COMMAND-LINE INTERFACE
# ==========================================================

def main():

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG
    )

    args = parser.parse_args()

    try:
        rules = load_rules(args.config)

    except (OSError, ValueError) as exc:

        parser.exit(
            1,
            f"Configuration error: {exc}\n"
        )

    print("=" * 60)
    print("MINI SOC | ADVANCED DETECTION RULE REGISTRY")
    print("=" * 60)

    print(f"Total rules: {len(rules)}")
    print(f"Enabled rules: {len(enabled_rules(rules))}")

    print("-" * 60)

    for rule in rules:

        state = (
            "ENABLED"
            if rule.enabled
            else "DISABLED"
        )

        print(
            f"{rule.rule_id} | "
            f"{rule.severity} | "
            f"{state}"
        )

        print(f"  {rule.title}")
        print(f"  Category: {rule.category}")

        print(
            f"  Policy: {rule.min_events} events / "
            f"{rule.window_seconds}s"
        )

        print("-" * 60)

    print("Configuration valid. No events evaluated.")


if __name__ == "__main__":
    main()
