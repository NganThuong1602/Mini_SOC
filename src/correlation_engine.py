
"""Deterministic batch correlation for authorized, normalized events."""

import argparse
import hashlib
import json

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from .detection_registry import load_rules


# ==========================================================
# CORRELATION FINDING MODEL
# ==========================================================

@dataclass(frozen=True)
class CorrelationFinding:

    finding_id: str
    rule_id: str
    device: str
    category: str
    severity: str
    title: str
    first_seen: str
    last_seen: str
    event_ids: tuple[str, ...]


# ==========================================================
# TIMESTAMP NORMALIZATION
# ==========================================================

def parse_time(value):

    if not isinstance(value, str):
        return None

    try:

        stamp = datetime.fromisoformat(value)

        if stamp.utcoffset() is None:
            return None

        return stamp.astimezone(timezone.utc)

    except (ValueError, OverflowError):

        return None


# ==========================================================
# CREATE CORRELATION FINDING
# ==========================================================

def make_finding(rule, device, batch):

    event_ids = tuple(
        event_id
        for stamp, event_id in batch
    )

    identity = json.dumps(
        {
            "rule": asdict(rule),
            "device": device,
            "events": event_ids,
        },
        sort_keys=True,
        separators=(",", ":")
    )

    finding_id = hashlib.sha256(
        identity.encode()
    ).hexdigest()

    return CorrelationFinding(

        finding_id=finding_id,

        rule_id=rule.rule_id,

        device=device,

        category=rule.category,

        severity=rule.severity,

        title=rule.title,

        first_seen=batch[0][0].isoformat(),

        last_seen=batch[-1][0].isoformat(),

        event_ids=event_ids,

    )


# ==========================================================
# EVENT CORRELATION ENGINE
# ==========================================================

def correlate(events, rules, registered_devices):

    allowed = set(registered_devices)

    groups = defaultdict(list)

    seen = {}

    # ------------------------------------------------------
    # STEP 1: VALIDATE AND GROUP EVENTS
    # ------------------------------------------------------

    for event in events:

        device = event.get("device")

        category = event.get("category")

        event_id = event.get("id")

        stamp = parse_time(
            event.get("timestamp")
        )

        if not all(
            isinstance(v, str) and v.strip()
            for v in (device, category, event_id)
        ):
            continue

        if device not in allowed or stamp is None:
            continue

        record = (device, category, stamp)

        # Prevent duplicate evidence records

        if event_id in seen:

            if seen[event_id] != record:

                raise ValueError(
                    f"Conflicting event ID: {event_id}"
                )

            continue

        seen[event_id] = record

        groups[(device, category)].append(
            (stamp, event_id)
        )

    findings = []

    # ------------------------------------------------------
    # STEP 2: EVALUATE ENABLED RULES
    # ------------------------------------------------------

    for rule in sorted(
        rules,
        key=lambda r: r.rule_id
    ):

        if not rule.enabled:
            continue

        window = timedelta(
            seconds=rule.window_seconds
        )

        # --------------------------------------------------
        # STEP 3: CORRELATE EVENTS PER DEVICE
        # --------------------------------------------------

        for device, category in sorted(groups):

            if category != rule.category:
                continue

            queue = deque()

            ordered_events = sorted(
                groups[(device, category)]
            )

            for stamp, event_id in ordered_events:

                # Remove expired events

                while (
                    queue
                    and stamp - queue[0][0] > window
                ):

                    queue.popleft()

                queue.append(
                    (stamp, event_id)
                )

                # Create a finding when the configured
                # synthetic evaluation policy is satisfied

                if len(queue) >= rule.min_events:

                    finding = make_finding(
                        rule,
                        device,
                        list(queue)
                    )

                    findings.append(finding)

                    # Prevent overlapping evidence groups
                    # within this batch and rule

                    queue.clear()

    return tuple(findings)


# ==========================================================
# SYNTHETIC DEMONSTRATION
# ==========================================================

def main():

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--demo",
        action="store_true",
        required=True
    )

    parser.parse_args()

    import sqlite3

    from .correlation_store import (
        initialize_store,
        save_findings
    )

    base = datetime(
        2026, 1, 1,
        tzinfo=timezone.utc
    )

    events = [

        {
            "id": f"demo-{i}",

            "device": "Synthetic Lab",

            "category": "service_failure",

            "timestamp": (
                base + timedelta(seconds=i * 10)
            ).isoformat(),

        }

        for i in range(3)

    ]

    findings = correlate(
        events,
        load_rules(),
        {"Synthetic Lab"}
    )

    db = sqlite3.connect(":memory:")

    try:

        initialize_store(db)

        print("=" * 60)

        print(
            "MINI SOC | CORRELATION DEMO "
            "(SYNTHETIC ONLY)"
        )

        print("=" * 60)

        print(f"Input events: {len(events)}")

        print(f"Findings: {len(findings)}")

        print(
            f"New findings: "
            f"{save_findings(db, findings)}"
        )

        print(
            f"Replay new findings: "
            f"{save_findings(db, findings)}"
        )

        print("-" * 60)

        for finding in findings:

            print(
                f"{finding.rule_id} | "
                f"{finding.device} | "
                f"{finding.severity}"
            )

            print(
                f"  {finding.title} | "
                f"Evidence: {len(finding.event_ids)}"
            )

        print("Live database unchanged.")

    finally:

        db.close()


if __name__ == "__main__":
    main()
