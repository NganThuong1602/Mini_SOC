# Mini SOC v2 — Multi-source Security Monitoring

An educational, local-only SOC prototype for authorized systems. A Python worker polls Linux journal and configured log exports, normalizes them into SQLite, applies explainable rules and displays results in a Streamlit dashboard. Demo data is entirely synthetic. This is not a production SIEM or a packet capture tool.

## Architecture

```mermaid
flowchart LR
    A[Local Linux journal] --> E[Polling worker]
    B[Windows event export] --> E
    C[Router syslog export] --> E
    D[Suricata EVE / Wireshark CSV] --> E
    H[Opt-in heartbeat files] --> E
    E --> F[(Private SQLite)]
    E --> G[Rule evaluation]
    G --> F
    F --> I[Local Streamlit dashboard]
```

## Install / run

Run from the project root. If merging with v1, preserve existing code and append the provided ignore rules before using real data.

```bash
source .venv/bin/activate
python -m pip install -r requirements-v2.txt
printf '\n' >> .gitignore
cat gitignore-v2.txt >> .gitignore
mkdir -p data/private
chmod 700 data/private
cp -n config.live.example.json config.live.local.json
python -m pytest -q tests/test_live_v2.py
python -m src.live_monitor --config config.demo-v2.json --once
python -m src.live_monitor --config config.live.local.json
```

In a second terminal:

```bash
source .venv/bin/activate
python -m streamlit run dashboard/live_app.py --server.address 127.0.0.1 --server.port 8501
```

Open http://127.0.0.1:8501 inside the guest. Select **Synthetic demo**, with All history, to see the reproducible fixture. Select **Live / private** for real local sources. The worker runs independently of the browser; Ctrl+C stops it. The demo has 12 normalized events, 6 rule matches and 4 device labels. Re-running the same fixture adds no duplicate events.

## Sources

| Source | Method | Initial availability |
|---|---|---|
| Kali journal | Last 100 readable records, then journal cursor | Local user permissions |
| Windows | Explicit PowerShell export, read-only VirtualBox folder | Requires agent and folder setup |
| Router | Exported syslog text, optional isolated lab UDP receiver | Requires router support / permission |
| Suricata | EVE JSON file, incremental offsets | Requires sensor output or offline PCAP analysis |
| Wireshark | Packet list CSV, optional | Requires user-provided export |
| Other enrolled devices | Opt-in timestamp heartbeat file | Requires exporter and shared path |

See [setup guide](docs/live-v2-setup.md) for the source connections. The default config expects SQLite files at `data/private/live_v2.sqlite3` and `data/private/demo_v2.sqlite3`; the dashboard uses those fixed paths. Keep those database paths or update the dashboard. Restart the worker after editing its config.

## Security and privacy

- Only use your own systems or an explicitly authorized, isolated lab. No network scanning, promiscuous capture, interception or remote credential collection.
- The dashboard binds to localhost; the worker reads local or explicitly shared files, not arbitrary network devices.
- Do not publish raw logs, packet captures, real databases, private configuration, tokens, or screenshots with personal data. Use demo screenshots.
- Windows exporter includes event metadata, not event message contents or usernames. The optional UDP receiver does not authenticate senders; use only on an isolated lab network, never expose it to the internet or a shared LAN.

## Limitations / status

- Near-real-time polling: worker sleeps 5 seconds after each cycle; source availability and processing duration affect latency. Windows exporter uses a rolling 10-minute window, 2,000 records per channel per poll and nominal 15-second refresh, so high volume or long downtime can cause gaps. Journal initial load is limited to 100 accessible records. Journal cursor errors require manual investigation rather than silently resetting the cursor.
- Router exports vary by model; parser supports common syslog text and ISO timestamps. Missing/invalid timestamps use ingest time. Identical undated router lines in a snapshot may deduplicate; append mode expects newline-terminated records. Log rotation and bursts can cause gaps; no guaranteed delivery or full replay.
- Source OK means the file was readable, not the sender was online; heartbeat is a separate signal and can be stale. Device labels come from config, not discovered hardware. No automatic enrollment or network-wide visibility.
- Rule matches require analyst review. No cross-source incident correlation, no verified detection accuracy, no automatic response. The v1 scripts remain separately usable.
- No retention policy, backup manager, authentication for dashboard, or high availability. Local educational prototype only. Stop/restart before changing database or source configuration; use a single worker per database.
- Tests in this package cover parser/storage/rules and append behavior. Windows, physical router, Suricata sensor and the Streamlit UI must be verified on the target lab before claiming real integrations.

## References

- systemd journalctl: https://www.freedesktop.org/software/systemd/man/latest/journalctl.html
- PowerShell Get-WinEvent: https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent
- Oracle VirtualBox Guest Additions: https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/guestadditions.html
- Suricata EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-format.html
- Wireshark export: https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html
- Streamlit fragments: https://docs.streamlit.io/develop/api-reference/execution-flow/st.fragment
