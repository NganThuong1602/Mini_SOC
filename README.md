<div align="center">

# 🛡️ Mini SOC
### Multi-source Security Monitoring & Log Analysis

![Status](https://img.shields.io/badge/Status-Work%20in%20Progress-F59E0B?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)

**Personal cybersecurity lab project | SOC & SIEM fundamentals**

[Overview](#overview) · [Architecture](#architecture) · [Features](#features) · [Results](#validation-results) · [Setup](#getting-started) · [Roadmap](#roadmap)

</div>

---

## Overview

Mini SOC is an educational Security Operations Center (SOC) prototype developed to explore log collection, event normalization, rule-based detection, alert triage and security monitoring in a local lab.

The project began as a Python-based pipeline for Linux system logs and is evolving into a multi-source, near-real-time monitoring platform with persistent SQLite storage and a Streamlit dashboard. Its purpose is to develop practical SOC skills through explainable, reproducible workflows rather than to replace an enterprise SIEM.

- **Version 1:** Manual log collection, CSV normalization and rule-based detection.
- **Version 2:** Automated polling, multiple log adapters, event deduplication, persistent storage and a refreshing dashboard (integration in progress).

## Architecture

```mermaid
flowchart TD
    A[Linux systemd journal] --> F[Python polling collector]
    B[Windows event metadata] --> S[Read-only VirtualBox shared folder]
    S --> F
    C[Router syslog export] --> F
    D[Suricata EVE JSON / Wireshark CSV] --> F
    E[Enrolled device heartbeat] --> F
    F --> G[Event parsing and normalization]
    G --> H[Rule-based detection]
    G --> I[(Private SQLite storage)]
    H --> I
    I --> J[Local Streamlit dashboard]
```

*Target v2 architecture. Windows file exchange has been verified; end-to-end live monitoring and the remaining device integrations are still being validated.*

## Features

| Capability | Implementation / status |
| --- | --- |
| Linux log collection | Reads accessible systemd journal records using `journalctl`; v1 verified on Kali Linux |
| Log normalization | Converts JSON records into structured CSV in v1 and standardized SQLite events in v2 |
| Rule-based detection | Authentication failures, service failures and other explainable alert rules |
| Event correlation | v1 correlates repeated authentication failures within a configured time window |
| Automated collection | v2 polling worker; nominal 5-second delay between cycles |
| Persistent storage | SQLite with event identifiers, deduplication and source checkpoints |
| Windows integration | PowerShell event metadata export; Windows-to-Kali shared folder verified |
| Router integration | Syslog export adapter implemented; physical router integration pending |
| Network telemetry | Suricata EVE JSON and optional Wireshark packet-summary CSV adapters; live sensor integration pending |
| Device monitoring | Opt-in heartbeat files and configured device labels, not automatic network discovery |
| Dashboard | Timeline, severity breakdown, source statistics, device/source status and time-range filters; UI validation pending |
| Privacy | Separate private storage, localhost dashboard and Git ignore rules for sensitive artifacts |

### Detection logic

The v1 detection engine categorizes successful and failed logins, authentication failures and system service failures. It can correlate multiple failed logins in a synthetic test dataset.

The v2 engine uses separate rules for authentication failures, Windows audit-log clearing and service installation, system errors, router warnings and Suricata alerts/anomalies. Rules classify severity as LOW, MEDIUM or HIGH. A rule match is an observation requiring analyst review, not a confirmed incident. Cross-source incident correlation is not implemented in v2.

## Technology stack

| Area | Technologies |
| --- | --- |
| Development | Python, PowerShell, VS Code, Git |
| Lab environment | Kali Linux, Windows, Oracle VirtualBox |
| Log formats | systemd journal, Windows Event Log metadata, JSONL, Syslog, CSV, EVE JSON |
| Storage and processing | SQLite, Python standard library, Pandas |
| Visualization | Streamlit, Plotly |
| Network telemetry formats | Suricata IDS, Wireshark |
| Testing | pytest, synthetic fixtures |

## Validation results

The following results distinguish actual local observations from synthetic demonstrations.

| Test | Result | Dataset |
| --- | ---: | --- |
| Linux log collection | 100 records (133K file) | Real Kali journal |
| Linux log parsing | 100/100 records processed | Real Kali journal |
| v1 detection engine | 0 rule matches across 100 events | Real Kali journal |
| v1 detection engine | 5 alerts: 2 LOW, 2 MEDIUM, 1 HIGH | 6 synthetic events |
| Windows exporter | System and Application channels readable | Real Windows host |
| Windows-to-Kali file sharing | JSONL and heartbeat files visible from Kali | Real local lab |
| v2 fixture (expected/tested by packaged tests) | 12 events, 6 alerts, 4 device labels | Synthetic demo |
| v2 deduplication test | No extra events when replaying identical fixture | Synthetic demo |

The v2 package includes six automated Python tests covering fixture ingestion, deduplication, channel-aware Windows rules, flow metadata, incremental reads, missing sources, router and heartbeat parsing. These checks are not a measurement of detection accuracy or production reliability.

The Windows event file was empty at the last observed poll; the heartbeat file was present. End-to-end ingestion of real Windows events into SQLite has not yet been verified. Zero alerts on real Linux logs only means the current rules did not match the collected records.

## Project structure

The intended layout combines the original scripts and the v2 extension. Files marked as v2 must be copied from the v2 package if not yet present in the repository.

```text
Mini_SOC/
├── agents/
│   ├── export_windows.ps1
│   ├── device_heartbeat.py
│   └── lab_syslog_receiver.py
├── dashboard/
│   ├── app.py                    # v1 dashboard, if retained
│   └── live_app.py               # v2 dashboard
├── src/
│   ├── __init__.py
│   ├── log_collector.py           # v1
│   ├── log_parser.py              # v1
│   ├── detector.py                # v1
│   ├── live_monitor.py
│   ├── live_sources.py
│   ├── live_rules.py
│   └── live_store.py
├── data/
│   ├── sample_auth.log            # Synthetic v1 fixture
│   ├── demo_v2/                   # Synthetic v2 fixtures
│   └── private/                   # Local only; never commit
├── tests/
│   └── test_live_v2.py
├── docs/
│   └── live-v2-setup.md
├── config.demo-v2.json
├── config.live.example.json
├── requirements.txt
├── requirements-v2.txt
├── .gitignore
└── README.md
```

## Getting started

Use your own local VM or an explicitly authorized lab. Run commands from the repository root. Make sure the v2 configuration files, demo fixtures and dependencies are present before starting v2.

### 1. Environment

```bash
git clone https://github.com/NganThuong1602/Mini_SOC.git
cd Mini_SOC
python3 -m venv .venv
source .venv/bin/activate
```

Access to the repository is required while it is private.

### 2. Run the v1 pipeline

```bash
python src/log_collector.py --limit 100
python src/log_parser.py data/sample_auth.log --output data/events.csv
python src/detector.py data/events.csv --output data/alerts.csv
```

To analyze the collected local journal, keep both the parsed data and alerts in `data/private/`.

### 3. Run the v2 synthetic demo

```bash
python -m pip install -r requirements-v2.txt
python -m pytest -q tests/test_live_v2.py
python -m src.live_monitor --config config.demo-v2.json --once
```

Launch the dashboard in another terminal with the virtual environment activated:

```bash
python -m streamlit run dashboard/live_app.py --server.address 127.0.0.1 --server.port 8502
```

Open <http://127.0.0.1:8502> in the Kali browser and select **Synthetic demo** and **All history**. Port 8502 avoids a possible conflict with the original dashboard on port 8501.

### 4. Run v2 with local sources

```bash
mkdir -p data/private
chmod 700 data/private
cp -n config.live.example.json config.live.local.json
python -m src.live_monitor --config config.live.local.json
```

Select **Live / private** in the dashboard. The collector and dashboard run independently. Stop either process with Ctrl+C in its terminal. Missing optional input files are marked `WAITING`.

For authorized external log exports, see the [v2 source setup guide](docs/live-v2-setup.md) when available in the repository. The Windows adapter expects a read-only shared folder at `/media/sf_MiniSOCShare/`. The Windows PowerShell 5.1 exporter may require the previously validated `[NullString]::Value` compatibility fix in `File.Replace()` if using the original package script.

### Dashboard preview

Dashboard screenshots will be added after UI verification. Only synthetic demo screenshots will be published.

## Security and privacy

- Monitor only owned systems or explicitly authorized lab sources.
- Keep the dashboard bound to `127.0.0.1`; do not expose private logs to the LAN or internet.
- Never commit real logs, packet captures, SQLite databases, tokens, local configuration or screenshots containing private information. Inspect staged files before pushing.
- Windows exports event metadata rather than full message contents or usernames. The default channels are System and Application; Security is optional and requires appropriate access.
- Suricata and Wireshark adapters consume authorized exports; Mini SOC does not start packet capture, scan networks or discover arbitrary devices.

## Limitations

This is a local educational prototype. The v2 worker polls sources with a nominal five-second delay after processing, while the Windows exporter refreshes a rolling ten-minute snapshot approximately every 15 seconds, capped at 2,000 records per channel. High volume, downtime and log rotation can cause gaps. Dashboard refresh is configurable; collection latency is not guaranteed. Heartbeat and source readability do not prove that a device or its services are healthy.

No production-grade retention, access control, automated response, high availability or verified detection-accuracy metric is provided.

## Roadmap

- [x] Prepare Kali Linux development environment
- [x] Collect and normalize real Linux logs
- [x] Implement and validate v1 detection on synthetic and local records
- [x] Run Windows metadata exporter and verify shared-folder access
- [x] Implement v2 polling, SQLite and multi-source adapters
- [ ] Complete end-to-end v2 collector and dashboard validation on Kali
- [ ] Verify real Windows event ingestion into SQLite
- [ ] Integrate an authorized router log source
- [ ] Integrate authorized Suricata telemetry and optional Wireshark summaries
- [ ] Validate enrolled-device heartbeat monitoring
- [ ] Add sanitized screenshots, more tests and operational documentation

## References

- [systemd journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [PowerShell Get-WinEvent](https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [Suricata EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)
- [Wireshark export documentation](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html)
- [Streamlit fragments](https://docs.streamlit.io/develop/api-reference/execution-flow/st.fragment)

---

<div align="center">

**Developed by [NganThuong1602](https://github.com/NganThuong1602)**

*Learning cybersecurity through hands-on defensive engineering.*

</div>
