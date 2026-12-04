
import argparse
import csv
import re

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path


# Demo detection configuration
FAILURE_THRESHOLD = 2
TIME_WINDOW = timedelta(minutes=5)


def extract_ip(message):
    """Extract an IPv4 address from a log message."""
    match = re.search(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        message
    )
    return match.group(0) if match else "Unknown"


def create_alert(event, rule_id, event_type, severity):
    """Create a normalized security event."""
    return {
        "timestamp": event["timestamp"],
        "rule_id": rule_id,
        "source": event["source"],
        "source_ip": extract_ip(event["message"]),
        "event_type": event_type,
        "severity": severity,
        "message": event["message"]
    }


def detect_events(events):
    """Analyze normalized logs using detection rules."""
    alerts = []
    statistics = Counter()
    failed_attempts = defaultdict(deque)

    events = sorted(
        events,
        key=lambda event: event["timestamp"]
    )

    for event in events:
        message = event["message"].lower()
        source = event["source"].lower()

        # SOC-001: Successful login
        if source == "sshd" and "accepted password" in message:
            statistics["Successful Login"] += 1

        # SOC-002: Failed login
        elif source == "sshd" and "failed password" in message:
            statistics["Failed Login"] += 1

            alert = create_alert(
                event,
                "SOC-002",
                "Failed Login",
                "LOW"
            )
            alerts.append(alert)

            ip = alert["source_ip"]

            # SOC-005: Repeated login failures
            if ip != "Unknown":
                timestamp = datetime.fromisoformat(
                    event["timestamp"]
                )

                attempts = failed_attempts[ip]

                while attempts and (
                    timestamp - attempts[0] > TIME_WINDOW
                ):
                    attempts.popleft()

                attempts.append(timestamp)

                if len(attempts) == FAILURE_THRESHOLD:
                    alerts.append(
                        create_alert(
                            event,
                            "SOC-005",
                            "Repeated Login Failures",
                            "HIGH"
                        )
                    )

        # SOC-003: Authentication failure
        elif "authentication failure" in message:
            statistics["Authentication Failure"] += 1

            alerts.append(
                create_alert(
                    event,
                    "SOC-003",
                    "Authentication Failure",
                    "MEDIUM"
                )
            )

        # SOC-004: System service failure
        elif source == "systemd" and "failed" in message:
            statistics["System Service Failure"] += 1

            alerts.append(
                create_alert(
                    event,
                    "SOC-004",
                    "System Service Failure",
                    "MEDIUM"
                )
            )

        else:
            statistics["Other"] += 1

    return alerts, statistics


def export_alerts(alerts, output_path):
    """Export security alerts to CSV."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "timestamp",
        "rule_id",
        "source",
        "source_ip",
        "event_type",
        "severity",
        "message"
    ]

    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )
        writer.writeheader()
        writer.writerows(alerts)


def main():
    parser = argparse.ArgumentParser(
        description="Mini SOC - Detection Engine"
    )

    parser.add_argument("input")
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as file:
        events = list(csv.DictReader(file))

    alerts, statistics = detect_events(events)

    export_alerts(alerts, args.output)

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    print("\n===== MINI SOC DETECTION REPORT =====")
    print(f"Total events: {len(events)}")
    print(f"Total alerts: {len(alerts)}")

    print("\nEvent classification:")
    for event_type, count in statistics.items():
        print(f"  {event_type}: {count}")

    print("\nAlert severity:")
    for severity in ["LOW", "MEDIUM", "HIGH"]:
        print(f"  {severity}: {severity_counts[severity]}")

    print(f"\n[+] Exported alerts to: {args.output}")


if __name__ == "__main__":
    main()
