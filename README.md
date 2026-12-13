
<div align="center">

# 🛡️ MINI SOC

### Multi-source Security Monitoring, Log Analysis & Device Health Management

<p>
  <img src="https://img.shields.io/badge/Status-Active_Development-EAB308?style=for-the-badge" alt="Project Status"/>
  <img src="https://img.shields.io/badge/Phase_7-Implemented-22C55E?style=for-the-badge" alt="Phase 7"/>
  <img src="https://img.shields.io/badge/Tests-49%2F49_Passed-22C55E?style=for-the-badge" alt="Tests"/>
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/Kali_Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white" alt="Kali Linux"/>
  <img src="https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white" alt="PowerShell"/>
  <img src="https://img.shields.io/badge/Windows-0078D4?style=for-the-badge&logo=windows&logoColor=white" alt="Windows"/>
</p>

<p>
  <img src="https://img.shields.io/badge/Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white" alt="Streamlit"/>
  <img src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite"/>
  <img src="https://img.shields.io/badge/Plotly-3F4F75?style=flat-square&logo=plotly&logoColor=white" alt="Plotly"/>
  <img src="https://img.shields.io/badge/Suricata-EF3B2D?style=flat-square" alt="Suricata"/>
  <img src="https://img.shields.io/badge/Wireshark-1679A7?style=flat-square&logo=wireshark&logoColor=white" alt="Wireshark"/>
  <img src="https://img.shields.io/badge/VirtualBox-183A61?style=flat-square&logo=virtualbox&logoColor=white" alt="VirtualBox"/>
</p>

**Personal Cybersecurity Lab · SOC & SIEM Fundamentals · Defensive Security Engineering**

[Overview](#overview) ·
[Features](#features) ·
[Architecture](#architecture) ·
[Dashboard](#dashboard) ·
[Results](#validation-results) ·
[Installation](#getting-started) ·
[Roadmap](#roadmap)

</div>

---

## Overview

**Mini SOC** is a Python-based defensive security monitoring platform designed to simulate the core workflows of a Security Operations Center (SOC) in a controlled local laboratory.

The project collects, normalizes, analyzes, stores and visualizes security telemetry from multiple explicitly configured data sources. It also provides centralized device registration, heartbeat monitoring, source health assessment and automated operational alert management.

Mini SOC combines the original Linux batch log analysis pipeline with an automated multi-source monitoring architecture in a single repository.

The project focuses on developing practical experience in:

- Security Operations Center workflows.
- Security Information and Event Management fundamentals.
- Windows and Linux log analysis.
- Security event monitoring and alert triage.
- Network security telemetry analysis.
- Rule-based threat detection.
- Device availability and source health monitoring.
- Operational alert lifecycle management.
- Python automation and data engineering.
- Security dashboard development.

This project is an educational prototype for hands-on defensive cybersecurity engineering, not a production-grade SIEM or enterprise SOC platform.

---

## Project Highlights

<div align="center">

| Metric | Validated Result |
| :--- | :---: |
| Registered Devices | **2** |
| Enabled Data Sources | **6** |
| Recorded Events | **4,242** |
| Recorded Heartbeats | **387** |
| Recorded Security Alerts | **9** |
| Automated Tests | **49 / 49 Passed** |
| Dashboard Pages | **3** |
| Default Collector Polling Delay | **5 seconds** |
| Health Alert Check Interval | **10 seconds** |
| Automatic Alert Recovery | **Verified** |

</div>

The event, heartbeat and alert counts represent a recorded laboratory snapshot. They are not continuously updated repository metrics or production performance benchmarks.

---

## Features

### 1. Multi-source Log Collection

Mini SOC supports multiple endpoint and network telemetry formats.

| Data Source | Format | Integration Status |
| :--- | :--- | :--- |
| Kali Linux Journal | systemd journal | Live validated |
| Windows Event Logs | JSONL metadata | Live validated |
| Windows Heartbeat | JSONL | Live validated |
| Kali Heartbeat | JSONL | Live validated |
| Suricata IDS | EVE JSON | Live validated |
| Wireshark | CSV packet metadata | Live validated |
| Router Syslog | Text / Syslog | Adapter tested; physical integration deferred |

The collector processes explicitly configured sources and maintains source-specific collection checkpoints where applicable.

### 2. Log Normalization

Different log formats are converted into a consistent event schema containing fields such as:

- Event ID.
- Timestamp.
- Source type.
- Device name.
- Event category.
- Severity level.
- Event message.
- Network protocol.
- Byte count.
- Ingestion timestamp.

Normalized events are stored in SQLite for centralized monitoring and analysis.

### 3. Security Detection Engine

The project contains two complementary detection pipelines.

#### Batch Detection

The original batch detector provides:

- Authentication event analysis.
- Failed login identification.
- Successful login counting.
- Service error detection.
- Basic repeated authentication failure correlation.
- CSV-based event and alert reports.

#### Live Detection

The automated detection engine evaluates normalized events using explainable security rules.

| Rule ID | Severity | Detection Category |
| :--- | :--- | :--- |
| SOC-AUTH-01 | LOW | Authentication failure |
| SOC-WIN-01 | HIGH | Windows audit log cleared |
| SOC-WIN-02 | MEDIUM | Windows service installation |
| SOC-SYS-01 | MEDIUM | Service failure |
| SOC-IDS-01 | Dynamic | Suricata signature alert |
| SOC-IDS-02 | LOW | Suricata anomaly |
| SOC-ROUTER-01 | MEDIUM | Router warning |
| SOC-SYS-02 | MEDIUM | System error |

A rule match represents an observation requiring analyst review. It is not proof of a confirmed security incident.

Advanced stateful correlation across live sources remains a future development objective.

### 4. Persistent Event Storage

SQLite provides centralized storage for:

- Normalized security events.
- Rule-based security alerts.
- Source collection checkpoints.
- Collector status.
- Registered devices.
- Operational health alerts.

The storage layer supports stable event identifiers, event deduplication and concurrent dashboard access through SQLite WAL mode.

### 5. Device Registry

Mini SOC maintains a registry of explicitly enrolled devices.

| Device ID | Device Name | Device Type | OS |
| :--- | :--- | :--- | :--- |
| DEV-001 | Windows Host | Workstation | Windows |
| DEV-002 | Kali Linux | SOC Server | Kali Linux |

Device registry capabilities include:

- Unique and persistent device identifiers.
- Device name validation.
- Device type and operating system management.
- Idempotent device registration.
- Protection against duplicate device identities.
- Preservation of previously collected events.

### 6. Heartbeat & Device Health Monitoring

Registered devices periodically generate heartbeat records.

The device health module calculates device responsiveness using the latest valid heartbeat timestamp.

| Status | Description |
| :--- | :--- |
| ONLINE | A valid heartbeat is within the configured freshness threshold |
| OFFLINE | The last heartbeat exceeds the 90-second threshold |
| UNKNOWN | No valid heartbeat is available |
| CLOCK ERROR | A heartbeat timestamp exceeds the SOC clock by over 30 seconds |

Device health information includes:

- Last seen timestamp.
- Heartbeat age.
- Total heartbeat count.
- Valid heartbeat count.
- Overdue heartbeat duration.
- Current device status.

Heartbeat status represents agent responsiveness rather than definitive physical device availability.

### 7. Data Source Health Monitoring

Source health is evaluated independently from device health.

A device can remain online while one of its log exporters or telemetry sources is unavailable.

| Status | Description |
| :--- | :--- |
| ACTIVE | Collector and source freshness checks are healthy |
| STALE | Polling or file freshness threshold exceeded |
| ERROR | Source collection error detected |
| WAITING | Collector is waiting for source input |
| DISABLED | Source disabled in configuration |
| UNKNOWN | Insufficient or invalid health information |

The default file freshness threshold is 90 seconds.

Linux Journal sources are evaluated through collector polling health rather than file modification timestamps.

### 8. Per-device Statistics

The device statistics module aggregates historical data for each registered device.

Available statistics include:

- Total events.
- Total security alerts.
- HIGH, MEDIUM and LOW severity counts.
- Total heartbeat records.
- Events grouped by source.
- Configured, enabled and active source counts.
- Suricata flow byte measurements.
- Wireshark imported frame byte measurements.

Suricata flow bytes and Wireshark frame bytes are intentionally displayed separately because they may represent overlapping traffic measurements.

### 9. Automated Health Alert Engine

The Health Alert Engine continuously evaluates device and source health.

| Rule ID | Target | Condition | Priority |
| :--- | :--- | :--- | :--- |
| SOC-HEALTH-01 | Device | OFFLINE | HIGH |
| SOC-HEALTH-02 | Device | CLOCK ERROR | MEDIUM |
| SOC-HEALTH-03 | Source | STALE | MEDIUM |
| SOC-HEALTH-04 | Source | ERROR | HIGH |
| SOC-HEALTH-05 | Source | WAITING | LOW |

Health alert capabilities include:

- Automatic alert creation.
- Persistent operational alert history.
- Alert deduplication.
- Condition and severity updates.
- Automatic recovery detection.
- Automatic alert resolution.
- Closure of disabled or removed targets.

Health alerts are stored separately from security alerts to avoid confusing operational failures with potential security incidents.

### Health Alert Lifecycle

```mermaid
stateDiagram-v2
    [*] --> OPEN: Unhealthy condition detected
    OPEN --> OPEN: Repeated observation
    OPEN --> RESOLVED: Confirmed recovery
    OPEN --> CLOSED: Target disabled or removed
    RESOLVED --> [*]
    CLOSED --> [*]
```

A new unhealthy episode creates a new alert record after the previous episode has ended.

---

## Architecture

Mini SOC uses a modular architecture that separates collection, normalization, detection, storage, health monitoring and visualization.

### System Architecture

```mermaid
flowchart TD

    subgraph WINDOWS["WINDOWS HOST"]
        WE["Windows Event Logs"]
        PS["PowerShell Exporter"]
        WH["Windows Heartbeat"]
        SI["Suricata IDS"]
        WI["Wireshark Metadata"]

        WE --> PS
        PS --> WH
    end

    SF["VirtualBox Shared Folder"]

    PS --> SF
    WH --> SF
    SI --> SF
    WI --> SF

    subgraph KALI["KALI LINUX - SOC SERVER"]

        LJ["Linux Journal"]
        KH["Kali Heartbeat Agent"]

        LC["Live Collector"]
        NR["Source Adapters / Normalization"]
        DE["Security Detection Engine"]

        DB[("SQLite Database")]

        DR["Device Registry"]
        DH["Device Health"]
        SH["Source Health"]
        DS["Device Statistics"]
        HA["Health Alert Engine"]

        LJ --> LC
        KH --> LC

        LC --> NR
        NR --> DE

        NR --> DB
        DE --> DB

        DR --> DB

        DB --> DH
        DB --> SH
        DB --> DS

        DH --> DS
        SH --> DS

        DH --> HA
        SH --> HA

        HA --> DB

        subgraph DASH["STREAMLIT DASHBOARD"]
            UI1["Live Monitor"]
            UI2["Device Management"]
            UI3["Health Alert Center"]
        end

        DB --> UI1
        DS --> UI2
        DB --> UI3
    end

    SF --> LC

    ROUTER["Router Syslog - Deferred"] -.-> LC

    classDef windows fill:#1D4ED8,stroke:#60A5FA,color:#FFFFFF
    classDef linux fill:#166534,stroke:#22C55E,color:#FFFFFF
    classDef database fill:#7C3AED,stroke:#A78BFA,color:#FFFFFF
    classDef dashboard fill:#0F766E,stroke:#2DD4BF,color:#FFFFFF

    class WE,PS,WH,SI,WI windows
    class LJ,KH,LC,NR,DE,DR,DH,SH,DS,HA linux
    class DB database
    class UI1,UI2,UI3 dashboard
```

### Original Batch Pipeline

The original Linux log analysis pipeline remains available for manual analysis and synthetic demonstrations.

```mermaid
flowchart LR

    A["Linux Journal"] --> B["Log Collector"]
    B --> C["Log Parser"]

    S["Synthetic Auth Logs"] --> C

    C --> D["Normalized CSV"]
    D --> E["Batch Detector"]
    E --> F["Alert CSV / Report"]
```

Both pipelines are maintained in the same repository.

---

## Database Design

The live database contains six principal application tables.

| Table | Purpose |
| :--- | :--- |
| `events` | Normalized endpoint and network events |
| `alerts` | Rule-based security alerts |
| `checkpoints` | Source collection progress |
| `sources` | Collector status and source metadata |
| `devices` | Registered device identities |
| `health_alerts` | Operational health alert history |

### Logical Relationships

```mermaid
erDiagram

    DEVICES ||--o{ EVENTS : "logical device association"
    DEVICES ||--o{ SOURCES : "logical source association"
    EVENTS ||--o{ ALERTS : "event reference"
    DEVICES ||--o{ HEALTH_ALERTS : "device target"
    SOURCES ||--o{ HEALTH_ALERTS : "source target"

    DEVICES {
        string device_id PK
        string device_name UK
        string device_type
        string os_family
        string registered_at
    }

    EVENTS {
        string id PK
        string timestamp
        string source
        string device
        string category
        string level
        string message
        string protocol
        int bytes
        string ingested_at
    }

    ALERTS {
        string event_id
        string rule
        string severity
        string title
    }

    SOURCES {
        string name PK
        string device
        string kind
        string status
        string last_poll
        string last_success
        string detail
    }

    HEALTH_ALERTS {
        int id PK
        string target_type
        string target_id
        string rule
        string severity
        string condition
        string state
        string first_seen
        string last_seen
        string closed_at
        string resolution_reason
    }
```

The diagram illustrates logical data relationships. Not all displayed relationships are implemented as database foreign-key constraints.

Security alerts are associated with normalized events, while operational alerts refer to affected devices or configured sources.

---

## Dashboard

Mini SOC provides a multi-page Streamlit interface for local security and operational monitoring.

### 1. Live Monitor

**Main application:** `dashboard/live_app.py`

The Live Monitor provides:

- Event and security alert counters.
- Event and alert timelines.
- Alert severity distribution.
- Events grouped by source.
- Network metadata statistics.
- Collector source status.
- Device heartbeat freshness.
- Event explorer.
- Security alert center.
- Time-range and severity filters.
- Configurable automatic refresh.

The main page supports private live data and a separate synthetic database when that database is available.

### 2. Device Management

**Page:** `dashboard/pages/01_Device_Management.py`

The Device Management dashboard provides:

- Registered device inventory.
- Online and offline device overview.
- Unknown and clock error indicators.
- Device selection and detailed information.
- Last seen and heartbeat age.
- Per-device event and alert statistics.
- Event source distribution.
- Alert severity charts.
- Network metadata statistics.
- Individual source health information.
- Automatic dashboard refresh.

### 3. Health Alert Center

**Page:** `dashboard/pages/02_Health_Alerts.py`

The Health Alert Center provides:

- Total operational alerts.
- Open, resolved and closed alert counters.
- Open alert priority distribution.
- Alert lifecycle visualization.
- Historical health alert records.
- Alert state and severity filters.
- Device and source filters.
- Individual alert details.
- Automatic recovery information.

### Dashboard Navigation

| Page | Local URL |
| :--- | :--- |
| Live Monitor | `http://127.0.0.1:8502` |
| Device Management | `http://127.0.0.1:8502/Device_Management` |
| Health Alert Center | `http://127.0.0.1:8502/Health_Alerts` |

Dashboard pages use read-only database connections.

The collector and Health Alert Engine run independently of the Streamlit session.

---

## Technology Stack

| Category | Technologies |
| :--- | :--- |
| Programming Languages | Python, PowerShell |
| Operating Systems | Kali Linux, Windows |
| Virtualization | Oracle VirtualBox |
| Security Monitoring | Suricata IDS, Wireshark, TShark |
| Endpoint Logs | Linux Journal, Windows Event Logs |
| Data Formats | JSON, JSONL, CSV, Syslog, EVE JSON |
| Data Processing | Python Standard Library, Pandas |
| Database | SQLite, SQL |
| Visualization | Streamlit, Plotly |
| Automated Testing | pytest |
| Development Tools | VS Code |
| Version Control | Git, GitHub |

### Development Environment

- Python 3.14.8.
- Linux-based SOC monitoring environment.
- Windows monitored workstation.
- VirtualBox file sharing.
- Python virtual environment.
- Local SQLite database.

Dependencies are maintained in one shared `requirements.txt` file.

Compatibility with other Python versions and operating system configurations has not been fully established.

---

## Project Structure

The following layout represents the Phase 7 implementation, including the locally validated modules and documentation intended for the Phase 7 repository update.

```text
Mini_SOC/
│
├── agents/
│   ├── device_heartbeat.py
│   ├── export_windows.ps1
│   ├── export_wireshark.ps1
│   └── lab_syslog_receiver.py
│
├── dashboard/
│   ├── live_app.py
│   └── pages/
│       ├── 01_Device_Management.py
│       └── 02_Health_Alerts.py
│
├── data/
│   └── sample_auth.log
│
├── docs/
│   ├── architecture.md
│   ├── detection_rules.md
│   └── device_monitoring.md
│
├── src/
│   ├── __init__.py
│   │
│   ├── log_collector.py
│   ├── log_parser.py
│   ├── detector.py
│   │
│   ├── live_monitor.py
│   ├── live_sources.py
│   ├── live_rules.py
│   ├── live_store.py
│   │
│   ├── device_manager.py
│   ├── device_health.py
│   ├── source_health.py
│   ├── device_statistics.py
│   └── health_alerts.py
│
├── tests/
│   ├── test_detector.py
│   ├── test_live_v2.py
│   ├── test_device_manager.py
│   ├── test_device_health.py
│   ├── test_source_health.py
│   ├── test_device_statistics.py
│   └── test_health_alerts.py
│
├── config.devices.json
├── config.live.example.json
├── requirements.txt
├── .gitignore
└── README.md
```

### Local Runtime Files

The following files are generated or configured locally and must not be committed if they contain private data.

| Path | Purpose |
| :--- | :--- |
| `.venv/` | Python virtual environment |
| `data/private/` | Private logs and runtime artifacts |
| `data/private/live_v2.sqlite3` | Live monitoring database |
| `data/private/demo_v2.sqlite3` | Optional synthetic database |
| `data/private/kali-heartbeat.jsonl` | Local heartbeat output |
| `config.live.local.json` | Local collector configuration |
| `.streamlit/` | Local Streamlit configuration |
| `data/events.csv` | Generated batch event report |
| `data/alerts.csv` | Generated batch alert report |

---

## Validation Results

### 1. Core Pipeline Validation

The original batch pipeline was validated using both real Linux journal entries and synthetic authentication records.

| Validation | Observed Result |
| :--- | :--- |
| Linux journal collection | 100 records |
| Batch normalization | 100 / 100 records processed |
| Real Linux log detection | 0 rule matches in the tested snapshot |
| Synthetic authentication dataset | 6 events |
| Synthetic detection output | 5 alerts |
| Synthetic alert severity | 2 LOW, 2 MEDIUM, 1 HIGH |

Zero rule matches do not establish the absence of security threats.

### 2. Multi-source Monitoring Validation

The automated monitoring pipeline was validated with Linux, Windows and network metadata.

A Phase 6 database integrity check recorded:

| Metric | Result |
| :--- | :---: |
| Total Events | 2,170 |
| Enabled Sources | 5 |
| Duplicate Event IDs | 0 |
| SQLite Integrity Check | PASS |
| Core Pipeline Tests | 6 / 6 |

Windows Event Log ingestion, Suricata EVE JSON ingestion and Wireshark CSV ingestion were verified in the local laboratory.

### 3. Device Monitoring Validation

A subsequent Phase 7 device statistics snapshot recorded:

| Metric | Windows Host | Kali Linux | Total |
| :--- | ---: | ---: | ---: |
| Events | 3,640 | 602 | 4,242 |
| Heartbeats | 358 | 29 | 387 |
| Security Alerts | 0 | 9 | 9 |
| Configured Active Integration Sources | 4 | 2 | 6 |

The source counts describe the enrolled integration layout rather than source freshness at the time of the statistics snapshot.

### Events by Source

| Source | Recorded Events |
| :--- | ---: |
| Wireshark | 2,044 |
| Suricata | 1,187 |
| Linux Journal | 573 |
| Heartbeat | 387 |
| Windows Event Logs | 51 |
| **Total** | **4,242** |

### Network Metadata Measurements

| Metric | Recorded Value |
| :--- | ---: |
| Suricata Flow Bytes | 167.95 MiB |
| Wireshark Frame Bytes | 103.91 KiB |

These measurements are separate and should not be added together.

They represent imported metadata rather than a complete measurement of host network activity.

### 4. Device & Source Health Validation

The laboratory demonstrated:

- Two successfully registered devices.
- Both Windows and Kali receiving valid heartbeat records.
- Six enabled sources reaching ACTIVE status.
- Four unused sources classified as DISABLED.
- Detection of stale source data.
- Detection of overdue device heartbeat records.
- Correct recovery after heartbeat restoration.

### 5. Health Alert Lifecycle Validation

The Health Alert Engine was validated through a controlled heartbeat interruption and recovery test.

| Metric | Recorded Result |
| :--- | ---: |
| Total Health Alerts | 3 |
| Open Alerts | 1 |
| Automatically Resolved Alerts | 2 |
| Closed Alerts | 0 |

Repeated health checks updated existing open alerts without creating duplicate records.

The two heartbeat-related alerts were automatically resolved after the heartbeat agent resumed operation.

One operational alert remained open for a stale Suricata source.

This test demonstrates operational monitoring and recovery behavior, not attack detection accuracy.

### 6. Automated Test Results

<div align="center">

![Tests](https://img.shields.io/badge/Automated_Tests-49%2F49_Passed-22C55E?style=for-the-badge)
![Failed](https://img.shields.io/badge/Failed-0-22C55E?style=for-the-badge)

</div>

| Test Module | Tests Passed |
| :--- | ---: |
| Core Live Pipeline | 6 |
| Device Registry | 8 |
| Device Health | 8 |
| Source Health | 9 |
| Device Statistics | 8 |
| Health Alert Engine | 10 |
| **Total** | **49** |

The recorded Phase 7 test run completed successfully:

```text
============================ test session starts ============================

collected 49 items

tests/test_device_health.py         8 passed
tests/test_device_manager.py        8 passed
tests/test_device_statistics.py     8 passed
tests/test_health_alerts.py        10 passed
tests/test_live_v2.py                6 passed
tests/test_source_health.py          9 passed

=========================== 49 passed in 0.10s =============================
```

This is a summarized representation of the recorded local test run on December 13, 2026.

The tests cover registration, validation, deduplication, source parsing, heartbeat classification, source freshness, statistics, operational alert creation and automatic recovery.

These results do not represent code coverage, detection accuracy or production throughput.

---

## Getting Started

### Prerequisites

- Python 3 with a compatible virtual environment.
- Linux or Kali Linux for the SOC monitoring server.
- Git.
- Access to explicitly authorized log data.
- Windows and VirtualBox shared-folder access for optional Windows integration.

The Windows telemetry exporters require the corresponding Windows tools and permissions.

### 1. Clone the Repository

```bash
git clone https://github.com/NganThuong1602/Mini_SOC.git

cd Mini_SOC
```

### 2. Create a Python Virtual Environment

```bash
python3 -m venv .venv

source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

### 3. Prepare Local Configuration

Create a private data directory:

```bash
mkdir -p data/private

chmod 700 data/private

umask 077
```

Create the local collector configuration without overwriting an existing configuration:

```bash
cp -n config.live.example.json config.live.local.json
```

Review the local configuration before running the collector.

Enable only sources that are available in your authorized laboratory.

The Phase 7 example configuration defines the supported integrations, with optional external sources disabled until their paths and exporters are configured.

The configured database path should remain consistent across the collector, device registry, monitoring modules and dashboard.

```text
data/private/live_v2.sqlite3
```

Each data source must have a unique source name.

### 4. Run the Original Batch Pipeline

The included synthetic authentication log can be used without connecting external devices.

```bash
python src/log_parser.py data/sample_auth.log \
    --output data/events.csv
```

```bash
python src/detector.py data/events.csv \
    --output data/alerts.csv
```

Expected demonstration result:

```text
Events: 6
Alerts: 5
```

For authorized Linux journal analysis:

```bash
python src/log_collector.py --limit 100
```

```bash
python src/log_parser.py data/private/journal.jsonl \
    --output data/private/events.csv
```

```bash
python src/detector.py data/private/events.csv \
    --output data/private/alerts.csv
```

The batch collector processes a snapshot rather than continuously monitoring sources.

### 5. Initialize the Live Database

Run the collector once:

```bash
python -m src.live_monitor \
    --config config.live.local.json \
    --once
```

This initializes the live database and processes the currently available enabled sources.

Missing source files are reported as WAITING.

### 6. Initialize the Device Registry

```bash
python -m src.device_manager
```

Expected result on a fresh live database:

```text
New devices      : 2
Existing devices : 0
```

Running the command again should report:

```text
New devices      : 0
Existing devices : 2
```

Device names in `config.devices.json` must match the corresponding device labels in the local collector configuration.

### 7. Optional Windows Integration

The Windows integration uses a locally configured shared folder.

Example laboratory layout:

```text
Windows:
D:\ANM\MiniSOC-Share\

Kali Linux:
/media/sf_MiniSOCShare/
```

These paths are configurable examples and may differ between installations.

The shared folder is preferably mounted read-only from the monitoring VM.

Available Windows integration files include:

- `agents/export_windows.ps1`
- `agents/export_wireshark.ps1`

The Windows Event Log Exporter generates:

```text
windows.jsonl
windows-heartbeat.jsonl
```

The Wireshark metadata exporter generates:

```text
wireshark-live/packets.csv
```

The Wireshark exporter is restricted to local Windows loopback metadata.

Suricata integration consumes EVE JSON output from an independently configured and authorized laboratory sensor.

The collector imports metadata without performing automatic network discovery.

**Windows PowerShell compatibility note:** Some Windows PowerShell 5.1 environments require `[NullString]::Value` instead of `$null` as the third argument to `File.Replace()` in the Windows Event Log Exporter. Verify that the locally tested compatibility correction is present before reproducing the Windows setup.

Router Syslog integration remains optional and is not required to run the core monitoring system.

---

## Running the Monitoring System

Start each continuous process in a separate terminal from the project root.

Activate the virtual environment in each Kali terminal:

```bash
source .venv/bin/activate
```

### Terminal 1 - Kali Heartbeat Agent

```bash
python agents/device_heartbeat.py \
    --output data/private/kali-heartbeat.jsonl \
    --interval 15
```

The agent updates the local heartbeat timestamp periodically.

### Terminal 2 - Live Collector

```bash
python -m src.live_monitor \
    --config config.live.local.json
```

The collector continuously processes configured sources.

Example console output:

```text
kali-journal: 2 new, 2 read, 0 invalid
windows-host: 0 new, 4 read, 0 invalid
windows-heartbeat: 1 new, 1 read, 0 invalid
windows-suricata: 2 new, 2 read, 0 invalid
windows-wireshark: 8 new, 8 read, 0 invalid
kali-heartbeat: 1 new, 1 read, 0 invalid
```

The counts above are illustrative.

### Terminal 3 - Health Alert Engine

```bash
python -m src.health_alerts --interval 10
```

The engine periodically evaluates device and source health.

For a single health check:

```bash
python -m src.health_alerts --once
```

Example console output:

```text
Created: 0 | Updated: 1 | Resolved: 0 | Closed: 0 | Open alerts: 1
```

Repeated updates to the same open alert demonstrate alert deduplication.

### Terminal 4 - Streamlit Dashboard

```bash
python -m streamlit run dashboard/live_app.py \
    --server.address 127.0.0.1 \
    --server.port 8502
```

Open the local application:

**http://127.0.0.1:8502**

Use the sidebar to navigate between the Live Monitor, Device Management and Health Alert Center.

### Process Overview

| Environment | Process | Default Interval |
| :--- | :--- | :--- |
| Windows | Event Log Exporter | 15 seconds |
| Windows | Heartbeat Export | 15 seconds |
| Windows | Wireshark Metadata Exporter | 15-second capture windows |
| Windows | Suricata IDS | Independent sensor |
| Kali Linux | Heartbeat Agent | 15 seconds |
| Kali Linux | Live Collector | 5-second delay after polling |
| Kali Linux | Health Alert Engine | 10-second delay after checking |
| Kali Linux | Streamlit Dashboard | Configurable refresh |

The system uses independent processes rather than a single automatic startup service.

Avoid running multiple instances of the same collector or health monitoring worker against the same live database.

---

## Command-line Monitoring

Mini SOC also provides terminal-based reports.

### Device Registry

```bash
python -m src.device_manager
```

### Device Health

```bash
python -m src.device_health
```

Example:

```text
Total devices : 2
Online        : 2
Offline       : 0
Unknown       : 0
Clock errors  : 0
```

### Source Health

```bash
python -m src.source_health
```

Example:

```text
Total sources : 10
Enabled       : 6
Active        : 6
Stale         : 0
Error         : 0
Waiting       : 0
Disabled      : 4
Unknown       : 0
```

### Device Statistics

```bash
python -m src.device_statistics
```

### Continuous Health Report

```bash
watch -n 5 .venv/bin/python -m src.device_health
```

All displayed status examples assume the relevant agents and sources are functioning.

Actual results depend on the local monitoring environment.

---

## Automated Testing

Run the complete test suite:

```bash
python -m pytest -v tests/
```

Run individual test modules:

```bash
python -m pytest -v tests/test_live_v2.py

python -m pytest -v tests/test_device_manager.py

python -m pytest -v tests/test_device_health.py

python -m pytest -v tests/test_source_health.py

python -m pytest -v tests/test_device_statistics.py

python -m pytest -v tests/test_health_alerts.py
```

Expected result for the completed Phase 7 implementation:

```text
49 passed
```

The Phase 7 test suite uses synthetic records, temporary databases and in-memory SQLite databases.

Private live logs are not required to execute the automated tests.

The current validation results were obtained locally. A fresh repository checkout should be tested independently.

---

## Security & Privacy

Mini SOC is designed for defensive monitoring in a controlled local laboratory.

The project follows these privacy principles:

- Monitor only explicitly enrolled devices and authorized data sources.
- Do not perform automatic network discovery.
- Keep the dashboard bound to localhost.
- Use read-only dashboard database connections.
- Avoid publishing real endpoint logs or network captures.
- Store private runtime artifacts in ignored directories.
- Separate synthetic demonstrations from real monitoring data.
- Review staged files before committing changes.
- Use sanitized or synthetic data in public screenshots.
- Never commit credentials, access tokens or private configuration.

Windows Event Log exports contain event metadata rather than full message bodies, usernames or credentials.

Wireshark exports contain limited packet metadata rather than packet payloads.

Git ignore rules reduce the risk of accidentally publishing private artifacts but do not replace reviewing tracked files or repository history.

---

## Known Limitations

Mini SOC is currently a small-scale educational security monitoring prototype.

Its current limitations include:

- Near-real-time polling rather than guaranteed real-time ingestion.
- Limited scalability due to SQLite-based local storage.
- Potential collection gaps during exporter or collector downtime.
- Snapshot-based collection for some Windows telemetry sources.
- No production-grade log rotation and data retention policy.
- File freshness is not definitive proof of process availability.
- Heartbeat freshness does not prove physical device connectivity.
- Live detection primarily evaluates individual normalized events.
- No advanced cross-source live event correlation yet.
- No measured precision, recall or F1-score for live detection.
- No enterprise authentication or role-based access control.
- Independent monitoring processes require manual startup.
- No production-grade incident management workflow.
- Physical Router Syslog integration remains deferred.
- ET Open rule integration and validation remain incomplete.

Security alerts require further investigation before being classified as confirmed incidents.

---

## Roadmap

### Phase 1 - Environment Setup

- [x] Configure Kali Linux development environment.
- [x] Configure Python virtual environment.
- [x] Initialize Git and project structure.
- [x] Configure development tools.

### Phase 2 - Log Collection & Normalization

- [x] Linux journal collection.
- [x] Structured log parsing.
- [x] CSV normalization.
- [x] Synthetic authentication dataset.

### Phase 3 - Basic Detection Engine

- [x] Authentication event analysis.
- [x] Failed login detection.
- [x] Service error detection.
- [x] Basic batch event correlation.
- [x] Severity-based security alerts.

### Phase 4 - Automated Monitoring

- [x] Continuous source collection.
- [x] SQLite event storage.
- [x] Event deduplication.
- [x] Source checkpoints.
- [x] Streamlit Live Monitor.

### Phase 5 - Windows Integration

- [x] Windows Event Log Exporter.
- [x] Windows heartbeat metadata.
- [x] VirtualBox shared-folder integration.
- [x] Windows event ingestion.
- [x] Multi-source dashboard validation.

### Phase 6 - Network Security Monitoring

- [x] Suricata EVE JSON integration.
- [x] Suricata offline validation.
- [x] Suricata live metadata ingestion.
- [x] Wireshark CSV integration.
- [x] Automated Wireshark metadata exporter.
- [x] Network metadata visualization.
- [x] Database integrity validation.
- [ ] Complete ET Open rule validation.
- [ ] Validate physical Router Syslog integration.

### Phase 7 - Device Monitoring & Health Management

- [x] Device Registry.
- [x] Unique device identities.
- [x] Windows and Kali heartbeat monitoring.
- [x] Device Health Monitoring.
- [x] Source Health Monitoring.
- [x] Per-device Statistics.
- [x] Device Management Dashboard.
- [x] Automated Health Alert Engine.
- [x] Health Alert Center.
- [x] Operational alert deduplication.
- [x] Automatic recovery validation.
- [x] 49 automated tests passed.
- [ ] Final documentation and repository synchronization.

### Phase 8 - Advanced Detection Engine

- [ ] Advanced detection rule architecture.
- [ ] Stateful event correlation.
- [ ] Time-window event analysis.
- [ ] Device risk scoring.
- [ ] Alert enrichment.
- [ ] MITRE ATT&CK mapping.
- [ ] False-positive management.
- [ ] Detection evaluation with labeled synthetic datasets.
- [ ] Advanced detection dashboard.

### Phase 9 - Incident Management & Optimization

- [ ] Incident lifecycle management.
- [ ] Analyst investigation workflow.
- [ ] Incident timelines and reporting.
- [ ] Log rotation.
- [ ] Database retention policies.
- [ ] Performance evaluation.
- [ ] Integration testing.
- [ ] GitHub Actions continuous integration.

### Phase 10 - Documentation & Release

- [ ] Reproducible demonstration environment.
- [ ] Complete deployment documentation.
- [ ] Sanitized dashboard screenshots.
- [ ] Project demonstration video.
- [ ] Versioned GitHub release.
- [ ] Final technical evaluation.

---

## Documentation

Additional technical documentation for the project is maintained in the `docs/` directory.

| Document | Description |
| :--- | :--- |
| [System Architecture](docs/architecture.md) | Architecture, components and data flow |
| [Detection Rules](docs/detection_rules.md) | Security rules and operational health rules |
| [Device Monitoring](docs/device_monitoring.md) | Device registry, heartbeat, source health and operational alert management |

---

## References

- [Python Documentation](https://docs.python.org/3/)
- [systemd journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [PowerShell Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [Suricata EVE JSON Documentation](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [Streamlit Documentation](https://docs.streamlit.io/)
- [Streamlit Fragments](https://docs.streamlit.io/develop/api-reference/execution-flow/st.fragment)
- [SQLite Documentation](https://www.sqlite.org/docs.html)
- [pytest Documentation](https://docs.pytest.org/)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

## Author

<div align="center">

### NganThuong1602

**Cybersecurity · Security Operations · Defensive Security Engineering**

<a href="https://github.com/NganThuong1602">
  <img src="https://img.shields.io/badge/GitHub-NganThuong1602-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub Profile"/>
</a>

<p>
  <img src="https://img.shields.io/badge/Focus-Security_Operations-0F766E?style=flat-square"/>
  <img src="https://img.shields.io/badge/Focus-Blue_Team-2563EB?style=flat-square"/>
  <img src="https://img.shields.io/badge/Focus-Detection_Engineering-7C3AED?style=flat-square"/>
</p>

---

**Learning cybersecurity through hands-on defensive engineering.**

*Collect · Normalize · Detect · Monitor · Investigate · Improve*

⭐ If you find this project useful, consider starring the repository.

</div>
