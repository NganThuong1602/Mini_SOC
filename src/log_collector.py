
import argparse
import subprocess
from pathlib import Path


def collect_logs(limit=100):
    """Collect recent journal entries accessible to the current user."""
    command = [
        "journalctl",
        "-q",
        "-n", str(limit),
        "-o", "json",
        "--no-pager"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout


def save_logs(logs, output_path):
    """Save collected logs to a private local file."""
    path = Path(output_path)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(logs, encoding="utf-8")

    total = len(logs.splitlines())

    print(f"[+] Collected {total} log entries")
    print(f"[+] Saved to: {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Mini SOC - Log Collector"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=100
    )

    args = parser.parse_args()

    logs = collect_logs(args.limit)
    save_logs(logs, "data/private/journal.jsonl")


if __name__ == "__main__":
    main()
