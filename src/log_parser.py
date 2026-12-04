
import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path


PRIORITY_LEVELS = {
    "0": "EMERGENCY",
    "1": "ALERT",
    "2": "CRITICAL",
    "3": "ERROR",
    "4": "WARNING",
    "5": "NOTICE",
    "6": "INFO",
    "7": "DEBUG"
}


def convert_timestamp(timestamp):
    """Convert journal timestamp to UTC datetime."""
    if not timestamp:
        return ""

    return datetime.fromtimestamp(
        int(timestamp) / 1_000_000,
        tz=timezone.utc
    ).isoformat(timespec="seconds")


def parse_log(entry):
    """Normalize a journal entry."""
    priority = str(entry.get("PRIORITY", ""))

    return {
        "timestamp": convert_timestamp(
            entry.get("__REALTIME_TIMESTAMP")
        ),
        "source": entry.get("SYSLOG_IDENTIFIER", "unknown"),
        "priority": priority,
        "level": PRIORITY_LEVELS.get(priority, "UNKNOWN"),
        "message": entry.get("MESSAGE", "")
    }


def parse_file(input_path):
    """Read and parse JSON Lines."""
    events = []

    with open(input_path, encoding="utf-8") as file:
        for line in file:
            if line.strip():
                entry = json.loads(line)
                events.append(parse_log(entry))

    return events


def export_csv(events, output_path):
    """Export normalized events to CSV."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "timestamp",
        "source",
        "priority",
        "level",
        "message"
    ]

    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(events)

    print(f"[+] Parsed {len(events)} events")
    print(f"[+] Exported to: {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Mini SOC - Log Parser"
    )

    parser.add_argument("input")
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    events = parse_file(args.input)
    export_csv(events, args.output)


if __name__ == "__main__":
    main()
