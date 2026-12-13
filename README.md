
<div align="center">

# 🛡️ MINI SOC

### Multi-source Security Monitoring, Advanced Detection & Alert Management

<p>
  <img src="https://img.shields.io/badge/Status-Active_Development-EAB308?style=for-the-badge" alt="Project Status"/>
  <img src="https://img.shields.io/badge/Phase_8-Implemented-22C55E?style=for-the-badge" alt="Phase 8"/>
  <img src="https://img.shields.io/badge/Tests-153%2F153_Passed-22C55E?style=for-the-badge" alt="Automated Tests"/>
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/Kali_Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white" alt="Kali Linux"/>
  <img src="https://img.shields.io/badge/Windows-0078D4?style=for-the-badge&logo=windows&logoColor=white" alt="Windows"/>
  <img src="https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white" alt="PowerShell"/>
</p>

<p>
  <img src="https://img.shields.io/badge/Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white" alt="Streamlit"/>
  <img src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite"/>
  <img src="https://img.shields.io/badge/Plotly-3F4F75?style=flat-square&logo=plotly&logoColor=white" alt="Plotly"/>
  <img src="https://img.shields.io/badge/Suricata-EF3B2D?style=flat-square" alt="Suricata"/>
  <img src="https://img.shields.io/badge/Wireshark-1679A7?style=flat-square" alt="Wireshark"/>
  <img src="https://img.shields.io/badge/VirtualBox-183A61?style=flat-square&logo=virtualbox&logoColor=white" alt="VirtualBox"/>
</p>

<p>
  <img src="https://img.shields.io/badge/Dashboard_Pages-4-2563EB?style=flat-square"/>
  <img src="https://img.shields.io/badge/Registered_Devices-2-2563EB?style=flat-square"/>
  <img src="https://img.shields.io/badge/Detection-Rule_Based-7C3AED?style=flat-square"/>
  <img src="https://img.shields.io/badge/Monitoring-Local_Lab-0D9488?style=flat-square"/>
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

**Mini SOC** is a Python-based defensive security monitoring
platform designed to reproduce selected workflows of a
Security Operations Center (SOC) in a controlled local
laboratory.

The project collects, normalizes, analyzes, stores and
visualizes security telemetry from explicitly configured
devices and authorized data sources.

It combines multi-source event collection, explainable
rule-based detection, centralized device monitoring,
operational health alerts, advanced event correlation,
risk prioritization and manual analyst review.

The project focuses on developing practical experience in:

- Security Operations Center workflows.
- Security Information and Event Management fundamentals.
- Windows and Linux log analysis.
- Multi-source event collection and normalization.
- Rule-based security monitoring.
- Network security telemetry analysis.
- Device availability and source health monitoring.
- Event correlation and time-window analysis.
- Device risk prioritization.
- MITRE ATT&CK candidate annotations.
- Alert triage and evidence review.
- Automated software testing.
- Python automation and security dashboard development.

Mini SOC is an educational defensive security prototype,
not a production-grade SIEM or enterprise SOC platform.

---

## Project Highlights

| Metric | Recorded Result |
|---|---:|
| Implementation milestone | Phase 8 |
| Registered devices | 2 |
| Configured source entries | 10 |
| Advanced correlation rules | 2 |
| Dashboard pages | 4 |
| Runtime database types | 3 |
| Automated tests passed | 153 |
| Additional Phase 8 tests | 104 |
| Collector polling delay | 5 seconds |
| Health alert check interval | 10 seconds |
| Correlation check interval | 15 seconds |
| Automatic health alert recovery | Verified |

The test count represents a successful local test run.

Configured source entries do not imply that every
source is currently enabled or available.

---

## Features

### 1. Multi-source Log Collection

Mini SOC supports multiple local telemetry formats:

| Source | Collection Method |
|---|---|
| Linux Journal | Journal metadata and local messages |
| Windows Event Logs | PowerShell metadata exporter |
| Windows Heartbeat | Periodic timestamp snapshots |
| Kali Heartbeat | Python heartbeat agent |
| Suricata | Authorized EVE JSON export |
| Wireshark | Windows loopback packet metadata |
| Router Syslog | Optional supplied log files |

External sources are explicitly configured.

The example configuration enables the Kali sources
and leaves optional external integrations disabled.

Physical router integration remains deferred.

### 2. Log Normalization

Source adapters transform incoming records into
a common event representation:

| Field | Description |
|---|---|
| id | Stable event identifier |
| timestamp | Normalized event timestamp |
| source | Source adapter type |
| device | Registered device label |
| category | Normalized event category |
| level | Normalized event level |
| message | Local event description |
| protocol | Available protocol metadata |
| bytes | Available byte measurement |
| ingested_at | Database ingestion timestamp |

Normalized records support consistent filtering,
storage, analysis and visualization.

Some source adapters substitute ingestion time
when an original timestamp is unavailable or invalid.

### 3. Basic Security Detection

The live collector evaluates explainable security
rules against individual normalized events.

Supported observations include:

- Authentication failures.
- Windows audit log clearing.
- Windows service installations.
- Service failures.
- IDS signature observations.
- IDS anomaly metadata.
- Router warnings.
- Generic system errors.

A rule match is an observation requiring review.
It is not proof of a confirmed security incident.

### 4. Persistent Event Storage

SQLite provides local persistent storage.

Core features include:

- Stable event identities.
- Duplicate event prevention.
- Security alert deduplication.
- Collection checkpoints.
- Source status tracking.
- Transactional writes.
- Concurrent monitoring reads using WAL mode.

Private runtime databases are excluded from Git.

### 5. Device Registry

The device registry maintains stable identities
for explicitly enrolled devices.

| Device ID | Device Name | Role |
|---|---|---|
| DEV-001 | Windows Host | Workstation |
| DEV-002 | Kali Linux | SOC Server |

Device information includes the device identifier,
display name, device type and operating system.

Device registration is repeatable without
creating duplicate device records.

### 6. Device Health Monitoring

Heartbeat-based monitoring evaluates the
responsiveness of registered device agents.

Supported states:

- ONLINE
- OFFLINE
- UNKNOWN
- CLOCK ERROR

The default heartbeat timeout is 90 seconds.

Heartbeat availability measures agent responsiveness,
not definitive physical device connectivity.

### 7. Source Health Monitoring

Source health monitoring evaluates collector activity,
successful polling and file freshness.

Supported states include:

- ACTIVE
- STALE
- WAITING
- ERROR
- UNKNOWN
- DISABLED

A successful collector poll does not necessarily
mean that a source file contains fresh data.

### 8. Device Statistics

Device statistics provide per-device summaries of:

- Normalized events.
- Security alerts.
- Severity distribution.
- Heartbeat records.
- Configured data sources.
- Active data sources.
- Suricata flow byte measurements.
- Wireshark frame byte measurements.

Suricata flow bytes and Wireshark frame bytes
are reported separately to avoid misleading totals.

### 9. Operational Health Alerts

The Health Alert Engine identifies operational
monitoring problems independently of security alerts.

Supported lifecycle states:

- OPEN
- RESOLVED
- CLOSED

Repeated observations update an existing open alert
instead of generating unlimited duplicate records.

Automatic recovery has been validated by stopping
and restarting the local laboratory heartbeat agent.

```mermaid
stateDiagram-v2
    [*] --> OPEN: Unhealthy condition
    OPEN --> OPEN: Repeated observation
    OPEN --> RESOLVED: Recovery
    OPEN --> CLOSED: Target disabled or removed
    RESOLVED --> [*]
    CLOSED --> [*]
```

### 10. Advanced Detection Rule Registry

Phase 8 introduces a validated JSON configuration
for advanced correlation rules.

Configuration file:

`config.detection.json`

The registry validates:

- Rule identity.
- Event category.
- Severity.
- Analysis policy.
- Configuration schema.
- Enabled or disabled state.

### 11. Event Correlation

The correlation engine groups related event records
associated with the same registered device.

It supports chronological processing, time-window
analysis, evidence deduplication and deterministic
finding identities.

Correlation results preserve references to
their underlying event records.

### 12. Continuous Correlation Analysis

The Correlation Monitor periodically reads the
relevant live event records.

It computes an input fingerprint to determine
whether recalculation is required.

Unchanged inputs reuse the existing analysis.

Changed inputs are recalculated, including
late-arriving event records.

Derived findings are reconciled in a separate
correlation database.

### 13. Device Risk Scoring

Each registered device receives an investigation
priority score between 0 and 100.

The default analysis window is 24 hours.

The scoring model combines:

- Severity-weighted security observations.
- Severity-weighted correlation findings.

Health alerts are excluded from security risk scoring.

Risk scores are prioritization indicators,
not probabilities of compromise.

### 14. Alert Enrichment

Alert enrichment provides additional context:

- Registered device identity.
- Device type and operating system.
- Detection rule information.
- Source adapter and event timestamp.
- Evidence references.
- Evidence availability.
- Analyst review guidance.

Missing or inconsistent evidence is reported
explicitly rather than silently replaced.

### 15. MITRE ATT&CK Mapping

Selected detection rules receive conservative
ATT&CK candidate annotations.

Mapping states:

- CANDIDATE
- UNMAPPED
- INSUFFICIENT EVIDENCE

Generic system errors remain unmapped when
behavioral context is insufficient.

Candidate annotations require analyst verification.

### 16. Analyst Review Management

The analyst review module supports manual
classification and investigation notes.

Available statuses:

- NEW
- UNDER REVIEW
- BENIGN
- FALSE POSITIVE
- NEEDS INVESTIGATION

Each review creates a new history record.

Review decisions do not delete original alerts,
disable rules or automatically change risk scores.

### 17. Detection Evaluation

A reproducible synthetic benchmark evaluates
the behavior of a service-event correlation rule.

Supported metrics:

- Confusion Matrix.
- Accuracy.
- Precision.
- Recall.
- F1-Score.
- False Positive Rate.

The benchmark operates without accessing
private live monitoring databases.

---

## Architecture

### System Architecture

```mermaid
flowchart TD
    subgraph WIN["Windows Host"]
        WE["Windows Event Exporter"]
        WH["Windows Heartbeat"]
        IDS["Authorized Suricata Export"]
        WS["Loopback Metadata Exporter"]
    end

    SF["VirtualBox Shared Folder"]

    WE --> SF
    WH --> SF
    IDS --> SF
    WS --> SF

    subgraph KALI["Kali Linux SOC Server"]
        LJ["Linux Journal"]
        KH["Kali Heartbeat Agent"]

        LC["Live Collector"]
        NORM["Event Normalization"]
        BASIC["Basic Detection Rules"]

        LIVE[("Live Database")]

        REG["Device Registry"]
        DH["Device Health"]
        SH["Source Health"]
        STATS["Device Statistics"]
        HEALTH["Health Alert Engine"]

        RULES["Advanced Rule Registry"]
        CORR["Correlation Monitor"]
        ENGINE["Correlation Engine"]
        CDB[("Correlation Database")]

        RISK["Device Risk Scoring"]
        ENRICH["Alert Enrichment"]
        ATTACK["MITRE ATT&CK Mapping"]
        REVIEW["Analyst Review"]
        RDB[("Review Database")]

        DASH["Streamlit Dashboard - 4 Pages"]

        LJ --> LC
        KH --> LC
        LC --> NORM
        NORM --> BASIC
        BASIC --> LIVE

        REG --> LIVE

        LIVE --> DH
        LIVE --> SH
        LIVE --> STATS

        DH --> HEALTH
        SH --> HEALTH
        HEALTH --> LIVE

        LIVE --> CORR
        RULES --> CORR
        CORR --> ENGINE
        ENGINE --> CDB

        LIVE --> RISK
        CDB --> RISK

        LIVE --> ENRICH
        CDB --> ENRICH
        ENRICH --> ATTACK

        ATTACK --> REVIEW
        REVIEW --> RDB

        LIVE --> DASH
        STATS --> DASH
        RISK --> DASH
        ATTACK --> DASH
        RDB --> DASH
        DASH --> REVIEW
    end

    SF --> LC
```

### Original Batch Pipeline

The original Linux log analysis pipeline remains
available for isolated demonstrations.

```mermaid
flowchart LR
    A["Sample or Authorized Logs"]
    B["Log Parser"]
    C["Normalized Events CSV"]
    D["Basic Detector"]
    E["Alert Report CSV"]

    A --> B --> C --> D --> E
```

### Advanced Detection Pipeline

```mermaid
flowchart LR
    A[("Live Events")]
    B["Read-only Snapshot"]
    C["Correlation"]
    D[("Derived Findings")]
    E["Risk and Evidence Analysis"]
    F["Analyst Review"]

    A --> B --> C --> D --> E --> F
```

The advanced analysis modules do not modify
the original event and security alert records.

---

## Database Design

Mini SOC uses three separate local database types.

### Live Monitoring Database

`data/private/live_v2.sqlite3`

| Table | Responsibility |
|---|---|
| events | Normalized event records |
| alerts | Basic security alerts |
| checkpoints | Collection progress |
| sources | Collector and source status |
| devices | Registered device identities |
| health_alerts | Operational alert history |

### Correlation Database

`data/private/correlation.sqlite3`

| Table | Responsibility |
|---|---|
| correlation_alerts | Derived correlation findings |
| correlation_evidence | Linked event references |
| correlation_state | Analysis fingerprint and state |

### Analyst Review Database

`data/private/alert_reviews.sqlite3`

| Table | Responsibility |
|---|---|
| alert_review_history | Manual review decisions and notes |

The review database is created when the first
manual review is recorded.

### Logical Relationships

```mermaid
erDiagram
    EVENTS ||--o{ ALERTS : produces
    DEVICES ||..o{ EVENTS : associated_with
    CORRELATION_ALERTS ||--o{ CORRELATION_EVIDENCE : contains
    EVENTS ||..o{ CORRELATION_EVIDENCE : referenced_by
    ALERTS ||..o{ ALERT_REVIEW_HISTORY : reviewed_as
    CORRELATION_ALERTS ||..o{ ALERT_REVIEW_HISTORY : reviewed_as

    EVENTS {
        text id PK
        text timestamp
        text device
        text category
        text level
    }

    ALERTS {
        text event_id PK, FK
        text rule PK
        text severity
        text title
    }

    DEVICES {
        text device_id PK
        text device_name UK
        text device_type
        text os_family
    }

    CORRELATION_ALERTS {
        text finding_id PK
        text rule_id
        text device
        text severity
        int event_count
    }

    CORRELATION_EVIDENCE {
        text finding_id PK, FK
        text event_id PK
    }

    ALERT_REVIEW_HISTORY {
        int review_id PK
        text alert_kind
        text alert_id
        text previous_status
        text status
        text note
        text reviewed_at
    }
```

Dashed relationships represent logical associations.

Cross-database references are not enforced by
SQLite foreign-key constraints.

---

## Dashboard

Mini SOC provides four Streamlit pages.

### 1. Live Monitor

Features:

- Live event and security alert statistics.
- Event timelines.
- Severity distribution.
- Source status information.
- Network metadata measurements.
- Event and alert exploration.

File:

`dashboard/live_app.py`

### 2. Device Management

Features:

- Registered device inventory.
- Device heartbeat status.
- Source freshness monitoring.
- Per-device event and alert statistics.
- Device-level network metadata.

File:

`dashboard/pages/01_Device_Management.py`

### 3. Health Alert Center

Features:

- Operational alert overview.
- Alert lifecycle states.
- Severity and target filters.
- Health alert history.
- Automatic recovery information.

File:

`dashboard/pages/02_Health_Alerts.py`

### 4. Advanced Detection Center

Features:

- Detection overview.
- Device risk ranking.
- Security and correlation alert explorer.
- Device and evidence context.
- MITRE ATT&CK candidate annotations.
- Detection rule registry.
- Manual analyst review.
- Review history.
- Time and alert filters.

File:

`dashboard/pages/03_Advanced_Detection.py`

The advanced dashboard uses manual refresh to
avoid interrupting analyst note entry.

Alert summary metrics reflect the displayed
records, while risk scoring evaluates all
applicable records in the selected time window.

### Dashboard Navigation

| Page | Local URL |
|---|---|
| Live Monitor | `http://127.0.0.1:8502` |
| Device Management | `http://127.0.0.1:8502/Device_Management` |
| Health Alert Center | `http://127.0.0.1:8502/Health_Alerts` |
| Advanced Detection | `http://127.0.0.1:8502/Advanced_Detection` |

Monitoring data is accessed read-only.

Manual review submissions are stored in a
separate private database.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Collection, processing and analysis |
| PowerShell | Windows metadata export |
| SQLite | Local persistent storage |
| Streamlit | Multi-page dashboard |
| Pandas | Data processing and summaries |
| Plotly | Interactive visualizations |
| Pytest | Automated validation |
| Kali Linux | SOC laboratory environment |
| Windows | Monitored laboratory endpoint |
| Suricata | Authorized IDS telemetry |
| Wireshark / TShark | Local loopback metadata |
| VirtualBox | Isolated laboratory environment |
| Git & GitHub | Version control and documentation |

### Recorded Development Environment

- Python 3.14.8
- Pytest 9.2.0
- Streamlit 1.68.0
- Windows and Kali Linux
- SQLite local databases

See `requirements.txt` for project dependencies.

---

## Project Structure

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
│       ├── 02_Health_Alerts.py
│       └── 03_Advanced_Detection.py
│
├── data/
│   └── sample_auth.log
│
├── docs/
│   ├── architecture.md
│   ├── detection_rules.md
│   ├── device_monitoring.md
│   └── advanced_detection.md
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
│   ├── health_alerts.py
│   │
│   ├── detection_registry.py
│   ├── correlation_engine.py
│   ├── correlation_store.py
│   ├── correlation_monitor.py
│   ├── risk_scoring.py
│   ├── alert_enrichment.py
│   ├── attack_mapping.py
│   ├── alert_review.py
│   └── detection_evaluation.py
│
├── tests/
│   ├── test_detector.py
│   ├── test_live_v2.py
│   ├── test_device_manager.py
│   ├── test_device_health.py
│   ├── test_source_health.py
│   ├── test_device_statistics.py
│   ├── test_health_alerts.py
│   ├── test_detection_registry.py
│   ├── test_correlation_engine.py
│   ├── test_correlation_monitor.py
│   ├── test_risk_scoring.py
│   ├── test_alert_enrichment.py
│   ├── test_attack_mapping.py
│   ├── test_alert_review.py
│   └── test_detection_evaluation.py
│
├── config.devices.json
├── config.detection.json
├── config.live.example.json
├── requirements.txt
├── .gitignore
└── README.md
```

### Private Runtime Files

| Path | Purpose |
|---|---|
| `.venv/` | Python virtual environment |
| `config.live.local.json` | Local source configuration |
| `data/private/` | Private monitoring artifacts |
| `data/private/live_v2.sqlite3` | Live monitoring database |
| `data/private/correlation.sqlite3` | Correlation database |
| `data/private/alert_reviews.sqlite3` | Analyst review database |
| `data/private/kali-heartbeat.jsonl` | Local heartbeat snapshot |

These files are generated locally and must not
be committed when they contain private information.

---

## Validation Results

### 1. Historical Phase 7 Monitoring Snapshot

The following measurements were recorded during
local Phase 7 validation.

| Metric | Recorded Result |
|---|---:|
| Registered devices | 2 |
| Enabled sources | 6 |
| Normalized events | 4,242 |
| Heartbeat records | 387 |
| Security rule matches | 9 |
| Duplicate event IDs | 0 |
| SQLite integrity check | OK |

Network metadata measurements:

| Measurement | Recorded Value |
|---|---:|
| Suricata flow bytes | 167.95 MiB |
| Wireshark frame bytes | 103.91 KiB |

These measurements represent historical laboratory
snapshots, not current live repository statistics.

The two network measurements must not be summed
into a single traffic total.

### 2. Phase 8 Functional Validation

| Capability | Recorded Status |
|---|---|
| Rule registry validation | Passed |
| Synthetic correlation | Passed |
| Evidence deduplication | Passed |
| Late-event reconciliation | Passed |
| Read-only live database integration | Passed |
| Risk scoring | Passed |
| Alert enrichment | Passed |
| ATT&CK candidate annotation | Passed |
| Synthetic analyst review lifecycle | Passed |
| Advanced Detection overview | Observed running |
| Synthetic benchmark | Passed |

Full end-to-end dashboard interaction testing
remains an additional validation task.

### 3. Automated Test Results

<div align="center">

![Tests](https://img.shields.io/badge/Tests-153%2F153_Passed-22C55E?style=for-the-badge)
![Failures](https://img.shields.io/badge/Failures-0-22C55E?style=for-the-badge)

</div>

| Test Group | Tests Passed |
|---|---:|
| Core Live Pipeline | 6 |
| Device Registry | 8 |
| Device Health | 8 |
| Source Health | 9 |
| Device Statistics | 8 |
| Health Alert Engine | 10 |
| Detection Rule Registry | 15 |
| Correlation Engine | 15 |
| Correlation Monitor | 12 |
| Device Risk Scoring | 14 |
| Alert Enrichment | 12 |
| MITRE ATT&CK Mapping | 12 |
| Analyst Review | 12 |
| Detection Evaluation | 12 |
| **Total** | **153** |

Recorded local result:

```text
153 passed in 0.22s
```

The result was recorded on December 13, 2026.

Phase 8 adds 104 tests to the previous 49-test suite.

```mermaid
xychart-beta
    title "Automated Test Growth"
    x-axis ["7", "8.1", "8.2", "8.3", "8.4", "8.5", "8.6", "8.7", "8.9"]
    y-axis "Tests" 0 --> 160
    bar [49, 64, 79, 91, 105, 117, 129, 141, 153]
```

Test counts and passing test results do not
represent measured code coverage or production
detection accuracy.

### 4. Synthetic Detection Benchmark

| Property | Value |
|---|---|
| Benchmark version | 1.0 |
| Dataset | Synthetic |
| Evaluation unit | Scenario |
| Evaluated rule | SOC-CORR-002 |
| Total scenarios | 8 |

#### Confusion Matrix

| Actual / Predicted | Positive | Negative |
|---|---:|---:|
| Positive | 3 | 1 |
| Negative | 1 | 3 |

#### Evaluation Metrics

| Metric | Result |
|---|---:|
| Accuracy | 75.00% |
| Precision | 75.00% |
| Recall | 75.00% |
| F1-Score | 75.00% |
| False Positive Rate | 25.00% |

#### Error Analysis

The false-positive scenario represents approved
synthetic maintenance that produces service errors.

The false-negative scenario represents an incident
with incomplete synthetic telemetry.

The benchmark evaluates one rule on eight manually
designed scenarios.

These results do not establish real-world attack
detection accuracy or overall SOC effectiveness.

---

## Getting Started

### Prerequisites

- Python with virtual environment support.
- Git.
- Linux or Kali Linux.
- Authorized local telemetry.
- Windows and VirtualBox for optional integration.

### 1. Clone the Repository

```bash
git clone https://github.com/NganThuong1602/Mini_SOC.git
cd Mini_SOC
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 3. Prepare Local Configuration

```bash
mkdir -p data/private
chmod 700 data/private
umask 077

cp -n config.live.example.json config.live.local.json
```

Review the local source configuration before
starting the collector.

Enable only explicitly authorized sources
available in your laboratory.

Do not overwrite an existing local configuration.

### 4. Initialize the Heartbeat

```bash
python agents/device_heartbeat.py \
    --output data/private/kali-heartbeat.jsonl \
    --once
```

### 5. Initialize the Live Database

```bash
python -m src.live_monitor \
    --config config.live.local.json \
    --once
```

### 6. Initialize the Device Registry

```bash
python -m src.device_manager \
    --config config.devices.json \
    --database data/private/live_v2.sqlite3
```

Device names must match the corresponding
device labels in the collector configuration.

### 7. Initialize Health Monitoring

```bash
python -m src.health_alerts --once
```

### 8. Initialize Advanced Detection

```bash
python -m src.detection_registry
python -m src.correlation_monitor --once
```

The correlation database is created automatically.

The review database is not required until the
first manual analyst review.

### 9. Optional Windows Integration

Example laboratory shared folder:

```text
Windows:
D:\ANM\MiniSOC-Share\

Kali:
/media/sf_MiniSOCShare/
```

Supported exporter files:

- `agents/export_windows.ps1`
- `agents/export_wireshark.ps1`

Expected local export files:

```text
windows.jsonl
windows-heartbeat.jsonl
suricata-live/eve.json
wireshark-live/packets.csv
```

Only enable the corresponding sources when the
authorized exporters and configured paths exist.

The Wireshark exporter is restricted to local
Windows loopback metadata.

The Windows Event Log Exporter reads System
and Application channels by default.

Security channel access is optional and requires
appropriate authorization.

The monitoring VM should preferably access
the shared folder in read-only mode.

**Compatibility note:** The Windows Event Log
Exporter currently uses `$null` in `File.Replace()`.
Some Windows PowerShell environments require the
locally tested `[NullString]::Value` correction.

Physical router integration and ET Open validation
remain deferred.

---

## Running the Monitoring System

Start each continuous process in a separate
terminal from the project root.

Activate the virtual environment in each terminal:

```bash
source .venv/bin/activate
```

### Terminal 1 - Kali Heartbeat Agent

```bash
python agents/device_heartbeat.py \
    --output data/private/kali-heartbeat.jsonl \
    --interval 15
```

### Terminal 2 - Live Collector

```bash
python -m src.live_monitor \
    --config config.live.local.json
```

### Terminal 3 - Health Alert Engine

```bash
python -m src.health_alerts --interval 10
```

### Terminal 4 - Correlation Monitor

```bash
python -m src.correlation_monitor --interval 15
```

### Terminal 5 - Streamlit Dashboard

```bash
python -m streamlit run dashboard/live_app.py \
    --server.address 127.0.0.1 \
    --server.port 8502
```

Open:

**http://127.0.0.1:8502**

Use the sidebar to navigate between the
four dashboard pages.

### Process Overview

| Process | Default Interval |
|---|---|
| Kali Heartbeat Agent | 15 seconds |
| Live Collector | 5-second polling delay |
| Health Alert Engine | 10-second check delay |
| Correlation Monitor | 15-second check delay |
| Live and Health Dashboards | Configurable refresh |
| Advanced Detection Dashboard | Manual refresh |

The system uses independent monitoring processes.

Avoid running duplicate collector or analysis
workers against the same database.

---

## Command-line Monitoring

### Device Registry and Health

```bash
python -m src.device_manager
python -m src.device_health
python -m src.source_health
python -m src.device_statistics
```

### Detection Rule Registry

```bash
python -m src.detection_registry
```

### Synthetic Correlation Demo

```bash
python -m src.correlation_engine --demo
```

### Device Risk Scoring

```bash
python -m src.risk_scoring --hours 24
python -m src.risk_scoring --hours 168
```

### Alert Enrichment

```bash
python -m src.alert_enrichment --limit 5
```

### MITRE ATT&CK Mapping

```bash
python -m src.attack_mapping --limit 5
```

### Analyst Review

```bash
python -m src.alert_review demo
python -m src.alert_review list --limit 5
python -m src.alert_review history
```

The demo uses an in-memory database and does
not create real analyst review records.

### Detection Evaluation

```bash
python -m src.detection_evaluation
python -m src.detection_evaluation --json
```

### Original Batch Demonstration

```bash
python src/log_parser.py data/sample_auth.log \
    --output data/events.csv

python src/detector.py data/events.csv \
    --output data/alerts.csv
```

---

## Automated Testing

Run the complete test suite:

```bash
python -m pytest -q tests/
```

Run the tests with detailed output:

```bash
python -m pytest -v tests/
```

Run selected Phase 8 modules:

```bash
python -m pytest -v tests/test_correlation_engine.py
python -m pytest -v tests/test_correlation_monitor.py
python -m pytest -v tests/test_risk_scoring.py
python -m pytest -v tests/test_alert_enrichment.py
python -m pytest -v tests/test_attack_mapping.py
python -m pytest -v tests/test_alert_review.py
python -m pytest -v tests/test_detection_evaluation.py
```

Check Python syntax:

```bash
python -m compileall -q src dashboard agents tests
```

The tests use synthetic records, temporary files
and isolated SQLite databases.

Private live logs are not required.

The recorded validation was performed locally.
A fresh repository checkout should be tested
independently.

---

## Security & Privacy

Mini SOC is designed for authorized local
defensive monitoring.

Project safeguards include:

- Explicit device and source configuration.
- No automatic network discovery.
- Local-only dashboard access.
- Stable event identifiers and deduplication.
- Read-only advanced analysis connections.
- Separate analyst review storage.
- Private runtime database storage.
- Synthetic evaluation datasets.
- No automatic confirmation of attacks.
- No automatic alert suppression from review decisions.

Do not commit:

- Credentials or personal access tokens.
- Private system logs.
- Live SQLite databases.
- Packet captures.
- Sensitive local configuration.
- Personal investigation notes.
- Unsanitized dashboard screenshots.

---

## Known Limitations

- Polling-based monitoring rather than guaranteed
  real-time event delivery.
- Snapshot collection may miss records during downtime.
- Some timestamps represent ingestion time.
- SQLite is intended for a small local laboratory.
- Correlation recalculates relevant snapshots rather
  than maintaining a scalable streaming state.
- Independent database snapshots may temporarily differ.
- Correlation findings may change after reconciliation.
- Analysis timestamps do not establish worker availability.
- Risk weights have not been independently calibrated.
- Basic and correlation risk evidence may overlap.
- ATT&CK mapping coverage has not been measured.
- Review history is not tamper-proof.
- No enterprise authentication or role-based access control.
- No production-grade incident management yet.
- Full automated UI testing remains incomplete.
- Log rotation and retention remain future work.
- Physical Router Syslog integration remains deferred.
- ET Open integration and validation remain incomplete.
- Synthetic benchmark results are limited to one rule
  and eight manually designed scenarios.

---

## Roadmap

### Phase 1 - Environment Setup

- [x] Kali Linux laboratory environment.
- [x] Python virtual environment.
- [x] Git repository initialization.
- [x] Project structure.

### Phase 2 - Log Collection & Normalization

- [x] Linux journal collection.
- [x] Log parsing.
- [x] Normalized event representation.
- [x] CSV event reports.

### Phase 3 - Basic Detection Engine

- [x] Explainable security rules.
- [x] Severity classification.
- [x] Basic alert reports.
- [x] Synthetic demonstration.

### Phase 4 - Automated Monitoring

- [x] Continuous collector.
- [x] Persistent SQLite storage.
- [x] Event deduplication.
- [x] Collection checkpoints.
- [x] Live monitoring dashboard.

### Phase 5 - Windows Integration

- [x] Windows event metadata exporter.
- [x] Windows heartbeat exporter.
- [x] Shared-folder integration.
- [x] Multi-device event collection.

### Phase 6 - Network Security Monitoring

- [x] Suricata EVE JSON ingestion.
- [x] Wireshark loopback metadata integration.
- [x] Network metadata visualization.
- [x] Synthetic router log support.
- [ ] Physical router integration.
- [ ] ET Open integration and validation.

### Phase 7 - Device Monitoring & Health Management

- [x] Device registry.
- [x] Heartbeat-based device health.
- [x] Source health monitoring.
- [x] Device statistics.
- [x] Device Management Dashboard.
- [x] Operational Health Alert Engine.
- [x] Automatic recovery validation.
- [x] Health Alert Center.
- [x] 49 automated tests passed.

### Phase 8 - Advanced Detection Engine

- [x] 8.1 - Detection Rule Architecture.
- [x] 8.2 - Event Correlation Engine.
- [x] 8.3 - Time-window Analysis.
- [x] 8.4 - Device Risk Scoring.
- [x] 8.5 - Alert Enrichment.
- [x] 8.6 - MITRE ATT&CK Mapping.
- [x] 8.7 - False Positive Management.
- [x] 8.8 - Advanced Detection Dashboard.
- [x] 8.9 - Synthetic Detection Evaluation.
- [x] 8.10 - Phase 8 source synchronization.
- [x] 153 automated tests passed.

Remaining validation:

- [ ] Full end-to-end analyst review UI testing.
- [ ] Independent reproducibility testing.
- [ ] Broader detection evaluation.

### Phase 9 - Incident Management & Optimization

- [ ] Incident data model.
- [ ] Incident creation and alert linking.
- [ ] Incident lifecycle management.
- [ ] Investigation timelines.
- [ ] Incident reporting.
- [ ] Incident Management Dashboard.
- [ ] Log rotation and database retention.
- [ ] Performance optimization.
- [ ] Integration testing and continuous integration.
- [ ] Technical documentation update.

### Phase 10 - Documentation & Release

- [ ] Reproducible demonstration environment.
- [ ] Complete deployment documentation.
- [ ] Sanitized dashboard screenshots.
- [ ] Project demonstration video.
- [ ] Versioned GitHub release.
- [ ] Final technical evaluation.

---

## Documentation

| Document | Description |
|---|---|
| [System Architecture](docs/architecture.md) | Components, data flow and database design |
| [Detection Rules](docs/detection_rules.md) | Security, correlation and health rules |
| [Device Monitoring](docs/device_monitoring.md) | Device registry and operational monitoring |
| [Advanced Detection](docs/advanced_detection.md) | Phase 8 implementation and evaluation |

---

## References

- [Python Documentation](https://docs.python.org/3/)
- [SQLite Documentation](https://www.sqlite.org/docs.html)
- [Streamlit Documentation](https://docs.streamlit.io/)
- [Plotly Documentation](https://plotly.com/python/)
- [Pytest Documentation](https://docs.pytest.org/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Suricata Documentation](https://docs.suricata.io/)
- [Wireshark Documentation](https://www.wireshark.org/docs/)

---

## Author

<div align="center">

### NganThuong1602

**Cybersecurity Student | SOC & Defensive Security Enthusiast**

<a href="https://github.com/NganThuong1602">
  <img src="https://img.shields.io/badge/GitHub-NganThuong1602-181717?style=for-the-badge&logo=github"/>
</a>

---

**Mini SOC**

*Learn · Monitor · Analyze · Investigate · Improve*

Built for authorized defensive security education.

</div>
