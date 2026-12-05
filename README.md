<div align="center">

# 🛡️ Mini SOC

### Multi-source Security Monitoring & Log Analysis

![Status](https://img.shields.io/badge/Status-Work%20in%20Progress-EAB308?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)

![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Plotly](https://img.shields.io/badge/Plotly-3F4F75?style=flat-square&logo=plotly&logoColor=white)
![VirtualBox](https://img.shields.io/badge/VirtualBox-183A61?style=flat-square&logo=virtualbox&logoColor=white)

**Personal cybersecurity lab project · SOC & SIEM fundamentals**

[Overview](#overview) · [Architecture](#architecture) · [Features](#features) · [Project Structure](#project-structure) · [Results](#validation-results) · [Setup](#getting-started) · [Roadmap](#roadmap)

</div>

---

## Overview

Mini SOC is a Python-based defensive security monitoring prototype built to explore the workflow of a Security Operations Center (SOC): collecting logs, normalizing events, applying detection rules, managing alerts and visualizing security telemetry.

The project contains both a manual Linux log analysis pipeline and an automated multi-source monitoring pipeline in **one repository**. The newer modules extend the original project rather than forming a separate application or requiring a separate package installation.

The goal is to develop practical skills in log analysis, security event triage, data engineering and SOC monitoring within a controlled local lab. This is an educational prototype, not an enterprise SIEM.

## Architecture

```mermaid
flowchart TD
    subgraph Batch[Manual analysis pipeline]
        J1[Linux systemd journal] --> C1[log_collector.py]
        C1 --> P1[log_parser.py]
        S1[Synthetic authentication logs] --> P1
        P1 --> CSV[Normalized CSV]
        CSV --> D1[detector.py]
        D1 --> A1[CSV alerts and report]
    end
    subgraph Live[Automated monitoring pipeline]
        J2[Linux journal] --> C2[live_monitor.py]
        W[Windows Event Logs] --> PS[PowerShell exporter]
        PS --> SF[Read-only shared folder]
        SF --> C2
        R[Router log export] --> C2
        N[Suricata EVE JSON / Wireshark CSV] --> C2
        H[Enrolled device heartbeat] --> C2
        C2 --> P2[live_sources.py]
        P2 --> D2[live_rules.py]
        P2 --> DB[(SQLite)]
        D2 --> DB
        DB --> UI[Streamlit live dashboard]
    end
```

The diagram describes the implemented pipeline design and supported inputs, not a claim that every external source is already connected. The collector and dashboard operate as separate processes.

## Features

| Capability | Description | Current status |
| --- | --- | --- |
| Linux log collection | Read accessible journal entries with `journalctl` | Verified locally |
| Batch normalization | Convert JSON Lines into structured CSV with UTC timestamps | Verified locally |
| Rule-based detection | Classify login failures, authentication events and service errors | Verified locally |
| Event correlation | Correlate repeated failed logins in the batch detector | Verified with synthetic data |
| Automated monitoring | Poll configured sources with a default five-second delay | Implemented; local configuration required |
| Persistent storage | SQLite with unique event IDs, checkpoints and source status | Implemented |
| Windows integration | Export event metadata and exchange files through VirtualBox | Exporter and file sharing verified; ingestion pending |
| Router integration | Parse authorized syslog exports; optional isolated-lab receiver | Adapter implemented; physical router validation pending |
| Network telemetry | Import Suricata events and Wireshark packet summaries | Adapters implemented; sensor integration pending |
| Device monitoring | Track opt-in heartbeat files and configured device labels | Implemented; validation pending |
| Security dashboard | Event timeline, severity charts, filters and source status | Implemented; end-to-end UI validation pending |

### Detection & alert triage

The original batch detector ([`src/detector.py`](src/detector.py)) classifies authentication and service events, extracts IPv4 addresses and correlates repeated failed logins in a demonstration time window. Successful logins are counted rather than raised as alerts.

The automated pipeline uses a separate rule module ([`src/live_rules.py`](src/live_rules.py)) for authentication failures, Windows audit events, service installation/failure, system errors, router warnings and IDS observations. Alerts are grouped into LOW, MEDIUM and HIGH severity.

A rule match is an observation for analyst review, not a confirmed incident. Stateful correlation across live sources is not implemented.

### Dashboard

The [live dashboard](dashboard/live_app.py) is a read-only SQLite viewer providing:

- Event, alert, high-severity and device counters.
- Event and alert timelines; severity and source charts.
- Suricata flow and imported Wireshark frame statistics (separate measurements).
- Source poll status and heartbeat freshness.
- Time-range and severity filters; event and alert tables.
- Configurable refresh intervals of 5, 10 or 30 seconds.

The dashboard supports private live data and a separate synthetic database. Refreshing the page does not start or stop the collector.

## Technology Stack

| Area | Technologies |
| --- | --- |
| Programming | Python, PowerShell |
| Operating systems | Kali Linux, Windows |
| Virtualization | Oracle VirtualBox |
| Log formats | systemd journal, Windows Event Log metadata, Syslog, JSONL, CSV, EVE JSON |
| Data processing and storage | Python standard library, Pandas, SQLite |
| Visualization | Streamlit, Plotly |
| Network telemetry | Suricata IDS, Wireshark export formats |
| Development and testing | VS Code, Git, GitHub, pytest |

## Project Structure

The following tree lists the repository root and source paths verified on GitHub. Local runtime files and optional configurations are described separately below.

```text
Mini_SOC/
├── agents/
│   ├── device_heartbeat.py        # Opt-in device status signal
│   ├── export_windows.ps1         # Windows event metadata exporter
│   └── lab_syslog_receiver.py     # Optional isolated-lab syslog receiver
├── dashboard/
│   └── live_app.py                # Streamlit monitoring dashboard
├── data/
│   └── sample_auth.log            # Synthetic authentication fixture
├── docs/
│   ├── architecture.md            # Documentation placeholder
│   └── detection_rules.md         # Documentation placeholder
├── src/
│   ├── __init__.py
│   ├── detector.py                # Batch detection and correlation
│   ├── log_collector.py           # Linux journal collection
│   ├── log_parser.py              # JSONL to CSV normalization
│   ├── live_monitor.py            # Automated polling coordinator
│   ├── live_sources.py            # Source adapters and normalization
│   ├── live_rules.py              # Live detection rules
│   └── live_store.py              # SQLite storage and checkpoints
├── tests/
│   ├── test_detector.py           # Test placeholder
│   └── test_live_v2.py             # Automated pipeline tests
├── .gitignore
├── README.md
└── requirements.txt              # Shared dependencies
```

There is one dependency file, `requirements.txt`. The live modules are part of the same project as the original collector, parser and detector.

The following are local or optional files, **not part of the verified tracked root layout**:

| Path | Purpose |
| --- | --- |
| `.venv/` | Local Python environment |
| `data/private/` | Private logs, SQLite databases and related runtime artifacts |
| `data/events.csv`, `data/alerts.csv` | Generated synthetic batch reports |
| `config.live.local.json` | Local live collector configuration (create before running) |
| `config.demo-v2.json` and `data/demo_v2/` | Additional demo configuration and fixtures needed for the bundled demo test |
| `.streamlit/config.toml` | Optional local UI/server configuration |

## Validation Results

These are recorded development observations, not production performance benchmarks.

| Check | Observed result | Dataset |
| --- | --- | --- |
| Linux journal collection | 100 records; file size reported as 133K | Real Kali logs |
| Batch normalization | 100 of 100 collected records processed | Real Kali logs |
| Batch detection | 0 matching alerts | 100 real Kali events |
| Batch detection | 5 alerts: 2 LOW, 2 MEDIUM, 1 HIGH | 6 synthetic events |
| Windows exporter | System and Application channels read successfully after a local compatibility fix | Real Windows host |
| Windows–Kali integration | Shared folder, event file and heartbeat file visible in Kali | Local VirtualBox lab |

The last observed Windows event snapshot was empty; a heartbeat file was present. Real Windows event ingestion into SQLite is not yet confirmed. Zero rule matches in Linux logs does not establish the absence of security threats.

The repository also contains six test functions for the live pipeline. One requires the missing demo configuration and fixtures; the remaining five target channel-aware detection, flow normalization, incremental file reads, missing sources and router/heartbeat parsing. The earlier development package passed its synthetic tests, but that result does not establish that the current GitHub checkout passes the entire suite.

## Getting Started

Run the following from the repository root in Kali Linux or a compatible Linux lab. Use only your own systems and authorized log data.

### 1. Install dependencies

```bash
git clone https://github.com/NganThuong1602/Mini_SOC.git
cd Mini_SOC
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The original development environment used Python 3.14.8. The dependency list reflects that environment; compatibility with other Python versions has not been established.

### 2. Run the original batch pipeline

Start with the included synthetic data:

```bash
python src/log_parser.py data/sample_auth.log --output data/events.csv
python src/detector.py data/events.csv --output data/alerts.csv
```

Expected demonstration output: 6 events and 5 alerts.

For private Linux journal analysis:

```bash
mkdir -p data/private
chmod 700 data/private
umask 077
python src/log_collector.py --limit 100
python src/log_parser.py data/private/journal.jsonl --output data/private/events.csv
python src/detector.py data/private/events.csv --output data/private/alerts.csv
```

The batch collector retrieves a snapshot rather than monitoring continuously. Keep real logs in the private directory.

### 3. Configure the automated collector

The checked-in code requires a JSON configuration, but the default configuration file is not included in the verified repository root. Create a local file named `config.live.local.json` with the following minimal configuration for the Linux journal:

```json
{
  "interval": 5,
  "database": "data/private/live_v2.sqlite3",
  "sources": [
    {
      "name": "kali-journal",
      "kind": "journal",
      "device": "Kali Linux",
      "initial_limit": 100,
      "enabled": true
    }
  ]
}
```

This is a new minimal example based on the current collector's configuration schema, not a file already committed to the repository. Additional source definitions can be supplied for authorized exports. Keep local paths and configuration out of Git.

Start the collector:

```bash
python -m src.live_monitor --config config.live.local.json
```

The worker polls configured sources, records new events and rule matches, then sleeps before the next cycle. It retains journal cursors and file checkpoints where applicable. Run one collector per database.

### 4. Open the live dashboard

In a second terminal, with the virtual environment activated:

```bash
python -m streamlit run dashboard/live_app.py --server.address 127.0.0.1 --server.port 8502
```

Open <http://127.0.0.1:8502> inside the Kali browser, select **Live / private**, and choose a time range. The dashboard expects `data/private/live_v2.sqlite3` for live data and `data/private/demo_v2.sqlite3` for synthetic data.

The collector and dashboard must be run separately. Stop either process with `Ctrl+C` in its terminal.

### 5. Optional integrations

| Source | Input expected by `live_sources.py` |
| --- | --- |
| Windows | JSONL event metadata from the included PowerShell exporter (`windows`) |
| Windows / enrolled device | JSONL heartbeat timestamp (`heartbeat`) |
| Router | Authorized syslog text export (`router`) |
| Suricata | EVE JSON Lines export (`suricata`) |
| Wireshark | Packet-list CSV export (`wireshark`) |

Each file-based source requires a unique name, kind, device label and a readable path in the collector configuration. Append-only inputs can use checkpoints; snapshots are re-read and deduplicated. Missing inputs are reported as `WAITING`.

The local Windows integration uses a read-only VirtualBox shared folder. The committed `export_windows.ps1` still uses `$null` in `File.Replace()`; on Windows PowerShell 5.1 this produced a path error during local testing. The locally successful change was to pass `[NullString]::Value` instead. That correction should be synchronized to the repository before reproducing the Windows setup.

Suricata/Wireshark integration consumes authorized exports; the application does not start packet capture or discover other network devices.

### 6. Run available automated tests

```bash
python -m pytest -q tests/test_live_v2.py -k 'not test_demo_and_dedup'
```

The excluded test requires `config.demo-v2.json` and its synthetic fixtures. Restore those fixtures before running the complete test suite. No current-checkout test pass is claimed here.

## Security & Privacy

- Keep the dashboard bound to localhost and collect only authorized data.
- Windows exports event metadata without message bodies, usernames or credentials; access to Security logs is optional and permission-dependent.
- Never publish real journal data, Windows exports, private database files, packet captures, tokens or private configuration.
- Review staged files before every commit. Git ignore rules are not a substitute for reviewing tracked files or previously committed history.
- Publish only sanitized, synthetic dashboard screenshots.

## Limitations

This is a near-real-time design, not a guaranteed real-time system. The default polling delay is five seconds after processing; the Windows exporter reads a rolling ten-minute snapshot every 15 seconds by default, with a per-channel record limit. Downtime, high event volume, rotation and permissions may create gaps. There is no production retention policy, cross-source live correlation, automated response or measured detection accuracy. A fresh heartbeat or readable source does not prove device health.

## Roadmap

- [x] Prepare Kali development environment and original batch pipeline.
- [x] Validate Linux collection, normalization and synthetic detection.
- [x] Integrate live collector, source adapters, SQLite and dashboard modules into the same repository.
- [x] Verify Windows exporter and read-only shared-folder access locally.
- [ ] Add reproducible configuration templates and demo fixtures.
- [ ] Synchronize the Windows PowerShell compatibility fix.
- [ ] Complete live collector/dashboard validation with real Linux and Windows events.
- [ ] Validate authorized router and Suricata inputs.
- [ ] Validate enrolled-device heartbeat monitoring and expand tests.
- [ ] Complete technical documentation and add sanitized dashboard screenshots.

## References

- [systemd journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [PowerShell Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [Suricata EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [Streamlit fragments](https://docs.streamlit.io/develop/api-reference/execution-flow/st.fragment)

---

<div align="center">

Developed by **[NganThuong1602](https://github.com/NganThuong1602)**

*Learning cybersecurity through hands-on defensive engineering.*

</div>
