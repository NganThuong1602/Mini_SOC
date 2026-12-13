
# Mini SOC - System Architecture

> Implementation milestone: Phase 8 - Advanced Detection Engine

## 1. Overview

Mini SOC is a modular, local defensive security
monitoring platform designed for a controlled laboratory.

The architecture separates telemetry collection,
normalization, basic detection, operational monitoring,
advanced analysis and manual analyst review.

This separation allows individual components to be
tested and improved without replacing the entire system.

## 2. Architectural Principles

The project follows these design principles:

- Modular processing components.
- Explicitly configured telemetry sources.
- Registered device identities.
- Explainable rule-based detection.
- Stable event identities.
- Transactional local storage.
- Independent monitoring processes.
- Read-only analysis of source databases.
- Separation of operational and security alerts.
- Separate manual review storage.
- Reproducible synthetic validation.

## 3. System Architecture

```mermaid
flowchart TD
    subgraph ENDPOINTS["Authorized Laboratory Endpoints"]
        WIN["Windows Host"]
        KALI["Kali Linux"]

        WE["Windows Event Exporter"]
        WH["Windows Heartbeat Exporter"]
        SI["Suricata EVE Metadata"]
        WI["Wireshark Loopback Metadata"]

        LJ["Linux Journal"]
        KH["Kali Heartbeat Agent"]

        WIN --> WE
        WIN --> WH
        WIN --> SI
        WIN --> WI

        KALI --> LJ
        KALI --> KH
    end

    SHARE["VirtualBox Shared Folder"]

    WE --> SHARE
    WH --> SHARE
    SI --> SHARE
    WI --> SHARE

    subgraph COLLECTION["Collection and Basic Detection"]
        LC["Live Collector"]
        ADAPTERS["Source Adapters"]
        NORMAL["Event Normalization"]
        RULES["Basic Security Rules"]
        STORE["Live Storage"]

        LC --> ADAPTERS
        ADAPTERS --> NORMAL
        NORMAL --> RULES
        RULES --> STORE
    end

    SHARE --> LC
    LJ --> LC
    KH --> LC

    LIVE[("Live Monitoring Database")]

    STORE --> LIVE

    subgraph HEALTH["Device and Operational Monitoring"]
        REG["Device Registry"]
        DH["Device Health"]
        SH["Source Health"]
        STATS["Device Statistics"]
        HA["Health Alert Engine"]

        DH --> HA
        SH --> HA
        DH --> STATS
        SH --> STATS
    end

    REG --> LIVE
    LIVE --> DH
    LIVE --> SH
    LIVE --> STATS
    HA --> LIVE

    subgraph ADVANCED["Advanced Detection Layer"]
        CONFIG["Detection Rule Registry"]
        MON["Correlation Monitor"]
        ENGINE["Correlation Engine"]
        CORR[("Correlation Database")]
        RISK["Device Risk Scoring"]
        ENRICH["Alert Enrichment"]
        MAP["MITRE ATT&CK Mapping"]
        REVIEW["Manual Analyst Review"]
        RDB[("Review Database")]

        CONFIG --> MON
        MON --> ENGINE
        ENGINE --> CORR

        CORR --> RISK
        CORR --> ENRICH

        ENRICH --> MAP
        MAP --> REVIEW
        REVIEW --> RDB
    end

    LIVE --> MON
    LIVE --> RISK
    LIVE --> ENRICH

    subgraph PRESENTATION["Presentation Layer"]
        D1["Live Monitor"]
        D2["Device Management"]
        D3["Health Alert Center"]
        D4["Advanced Detection Center"]
    end

    LIVE --> D1
    STATS --> D2
    LIVE --> D3
    RISK --> D4
    MAP --> D4
    RDB --> D4
    D4 --> REVIEW
```

The advanced analysis layer reads existing records
without modifying the original event database.

## 4. Component Responsibilities

### Collection and Basic Detection

| Module | Responsibility |
|---|---|
| `live_monitor.py` | Poll configured data sources |
| `live_sources.py` | Parse and normalize source records |
| `live_rules.py` | Evaluate individual event rules |
| `live_store.py` | Persist events, alerts and collection state |

### Device Monitoring

| Module | Responsibility |
|---|---|
| `device_manager.py` | Maintain registered device identities |
| `device_health.py` | Calculate heartbeat-based device health |
| `source_health.py` | Assess source availability and freshness |
| `device_statistics.py` | Aggregate per-device monitoring data |
| `health_alerts.py` | Maintain operational alert lifecycle |

### Advanced Detection

| Module | Responsibility |
|---|---|
| `detection_registry.py` | Validate advanced rule configuration |
| `correlation_engine.py` | Group related normalized records |
| `correlation_store.py` | Persist derived findings and analysis state |
| `correlation_monitor.py` | Recalculate changed event snapshots |
| `risk_scoring.py` | Calculate device investigation priority |
| `alert_enrichment.py` | Retrieve device context and evidence |
| `attack_mapping.py` | Assign conservative ATT&CK annotations |
| `alert_review.py` | Store manual review decisions |
| `detection_evaluation.py` | Evaluate labeled synthetic scenarios |

### Presentation

| File | Responsibility |
|---|---|
| `dashboard/live_app.py` | Live event monitoring |
| `01_Device_Management.py` | Device and source monitoring |
| `02_Health_Alerts.py` | Operational alert management |
| `03_Advanced_Detection.py` | Advanced analysis and analyst review |

## 5. Collection Pipeline

### 5.1 Source Configuration

`config.live.example.json` defines supported source entries.

A local configuration is used for environment-specific
paths and source availability:

`config.live.local.json`

The example configuration contains ten source entries.

Only the Kali Journal and Kali Heartbeat sources
are enabled by default.

Optional Windows, Suricata, Wireshark and router sources
require explicit configuration and availability.

### 5.2 Event Normalization

Source adapters convert incoming records into a
shared event representation.

The normalized fields include:

- Event identifier.
- Timestamp.
- Source adapter type.
- Device name.
- Event category.
- Event level.
- Local event description.
- Protocol metadata.
- Byte measurement.

A stable SHA-256 identifier is generated from
source identity, device identity and a source record key.

The source adapter may use ingestion time when
an original timestamp is missing or invalid.

### 5.3 Collection Sequence

```mermaid
sequenceDiagram
    participant Source as Configured Source
    participant Collector as Live Collector
    participant Adapter as Source Adapter
    participant Rules as Basic Rules
    participant DB as Live SQLite

    Collector->>DB: Read checkpoint
    Collector->>Source: Read available records
    Source-->>Collector: Source records
    Collector->>Adapter: Normalize records
    Adapter-->>Collector: Normalized events
    Collector->>Rules: Evaluate individual events
    Rules-->>Collector: Rule matches
    Collector->>DB: Insert events and alerts
    Collector->>DB: Update checkpoint and source status
```

Duplicate event identities are ignored by storage.

Security alerts use a composite event and rule identity.

Collection progress is maintained independently
for configured source names.

## 6. Device Identity and Health

The device registry is configured through:

`config.devices.json`

Device IDs remain stable across repeated registration.

Normalized events are associated with registered
devices by matching device names.

Heartbeat-based health evaluation uses the latest
valid heartbeat timestamp.

The device monitoring layer classifies device
and source availability separately.

An active device may still have a stale or
unavailable telemetry source.

## 7. Operational Alert Lifecycle

Operational health alerts are stored separately
from basic security alerts.

```mermaid
stateDiagram-v2
    [*] --> OPEN: Unhealthy target
    OPEN --> OPEN: Update current condition
    OPEN --> RESOLVED: Target recovers
    OPEN --> CLOSED: Target disabled or removed
    RESOLVED --> [*]
    CLOSED --> [*]
```

Only one OPEN health alert is maintained
for a given device or source target.

Repeated checks update the current open record.

A subsequent unhealthy period after resolution
creates a new alert.

UNKNOWN status alone does not establish recovery.

Operational severity represents monitoring priority,
not evidence of a cyberattack.

## 8. Advanced Detection Architecture

### 8.1 Rule Registry

Advanced detection policies are loaded from:

`config.detection.json`

The registry validates rule identities,
required fields, severity, data types and
analysis configuration.

### 8.2 Correlation Pipeline

```mermaid
flowchart TD
    A["Read authorized registered-device events"]
    B["Validate and normalize timestamps"]
    C["Group related records"]
    D["Remove duplicate event identities"]
    E["Evaluate configured time windows"]
    F["Create deterministic findings"]
    G["Reconcile derived findings"]
    H[("Correlation Database")]

    A --> B --> C --> D --> E --> F --> G --> H
```

The Correlation Monitor reads a consistent
snapshot of relevant event metadata.

A fingerprint represents the registered devices,
rule configuration and candidate event records.

If the fingerprint has not changed, previous
analysis results are reused.

If the fingerprint changes, the correlation
engine recalculates the relevant findings.

### 8.3 Correlation Sequence

```mermaid
sequenceDiagram
    participant Monitor as Correlation Monitor
    participant Live as Live Database
    participant Engine as Correlation Engine
    participant Output as Correlation Database

    Monitor->>Live: Read-only event snapshot
    Live-->>Monitor: Registered-device event metadata
    Monitor->>Output: Read previous analysis state

    alt Input fingerprint unchanged
        Output-->>Monitor: Reuse existing result
    else Input fingerprint changed
        Monitor->>Engine: Evaluate current snapshot
        Engine-->>Monitor: Derived findings and evidence
        Monitor->>Output: Reconcile findings and state
    end
```

The source database is not modified.

Late-arriving records may change evidence groups.

Derived findings that are no longer present in
the recalculated snapshot may be removed from
the correlation database.

This is snapshot reconciliation, not permanent
incident history.

## 9. Database Architecture

Mini SOC maintains three independent runtime
database types.

### 9.1 Live Monitoring Database

Path:

`data/private/live_v2.sqlite3`

The live database contains six main application tables.

| Table | Purpose |
|---|---|
| events | Normalized event records |
| alerts | Individual event rule matches |
| checkpoints | Source collection progress |
| sources | Collector and source status |
| devices | Registered device metadata |
| health_alerts | Operational alert history |

Important relationships:

- Security alerts reference normalized events.
- Event and device records share the device name.
- Health alerts identify device or source targets.
- Registered device IDs remain stable.

### 9.2 Correlation Database

Path:

`data/private/correlation.sqlite3`

| Table | Purpose |
|---|---|
| correlation_alerts | Current derived findings |
| correlation_evidence | Event references |
| correlation_state | Last completed analysis state |

Each finding has a deterministic identity.

Evidence references use a composite key consisting
of finding ID and event ID.

The analysis state records:

- Input fingerprint.
- Last analysis timestamp.
- Input event count.
- Finding count.

The last analysis timestamp can remain unchanged
when no relevant input changes occur.

It must not be interpreted as a process heartbeat.

### 9.3 Analyst Review Database

Path:

`data/private/alert_reviews.sqlite3`

Main table:

`alert_review_history`

The table records:

- Review identity.
- Alert kind.
- Alert identity.
- Rule identity.
- Device name.
- Previous review status.
- Current review status.
- Analyst note.
- Review timestamp.

The latest review determines the displayed status.

History remains available even when a derived
correlation finding is no longer present.

### 9.4 Database Relationships

```mermaid
erDiagram
    EVENTS ||--o{ ALERTS : produces
    DEVICES ||..o{ EVENTS : associated_with
    CORRELATION_ALERTS ||--o{ CORRELATION_EVIDENCE : contains
    EVENTS ||..o{ CORRELATION_EVIDENCE : referenced_by

    EVENTS {
        text id PK
        text timestamp
        text source
        text device
        text category
        text level
        text message
        text protocol
        int bytes
        text ingested_at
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
        text registered_at
    }

    CORRELATION_ALERTS {
        text finding_id PK
        text rule_id
        text device
        text category
        text severity
        text title
        text first_seen
        text last_seen
        int event_count
    }

    CORRELATION_EVIDENCE {
        text finding_id PK, FK
        text event_id PK
    }
```

Relationships across separate databases are
logical references, not enforced foreign keys.

### 9.5 Access Boundaries

| Component | Live DB | Correlation DB | Review DB |
|---|---|---|---|
| Live Collector | Read/write | None | None |
| Device Registry | Read/write | None | None |
| Health Alert Engine | Read/write | None | None |
| Correlation Monitor | Read-only | Read/write | None |
| Risk Scoring | Read-only | Read-only | None |
| Alert Enrichment | Read-only | Read-only | None |
| ATT&CK Report | Read-only | Read-only | None |
| Analyst Review | Read-only | Read-only | Read/write |
| Synthetic Evaluation | None | None | None |

The live and correlation databases use WAL mode
in their normal monitoring processes.

Separate database snapshots do not guarantee
a globally synchronized transaction.

## 10. Risk and Evidence Analysis

The risk scoring module reads security alerts
and derived correlation findings.

It calculates a bounded investigation priority
for each registered device.

The enrichment layer retrieves relevant device
metadata and event evidence references.

ATT&CK annotations add a conservative review
context when the configured mapping is applicable.

The analyst review layer stores manual decisions
without modifying the original detection results.

## 11. Dashboard Architecture

The application contains four Streamlit pages.

### Live Monitor

Displays normalized events, basic security alerts,
source status and available network metadata.

### Device Management

Displays registered devices, heartbeat status,
source health and per-device statistics.

### Health Alert Center

Displays operational alert records and their
lifecycle information.

### Advanced Detection Center

Displays risk ranking, enriched alerts,
correlation findings, ATT&CK annotations,
rule configuration and analyst review history.

The Advanced Detection page provides manual refresh.

Review submissions modify only the separate
analyst review database.

## 12. Monitoring Intervals

| Component | Default |
|---|---|
| Kali Heartbeat Agent | 15 seconds |
| Windows Heartbeat Export | 15 seconds |
| Live Collector | 5-second polling delay |
| Health Alert Engine | 10-second check delay |
| Correlation Monitor | 15-second check delay |
| Advanced Detection Dashboard | Manual refresh |

Intervals represent configured delays or capture
windows rather than guaranteed processing latency.

## 13. Evaluation Architecture

The evaluation module uses isolated, labeled
synthetic scenarios.

```mermaid
flowchart LR
    A["Synthetic Scenarios"]
    B["Configured Correlation Rule"]
    C["Correlation Engine"]
    D["Predicted Labels"]
    E["Confusion Matrix"]
    F["Evaluation Metrics"]

    A --> C
    B --> C
    C --> D
    A --> E
    D --> E
    E --> F
```

No private live database is required.

The current benchmark measures one rule on
eight synthetic scenarios.

## 14. Security and Privacy

- Only authorized local telemetry is processed.
- Sources and devices are explicitly configured.
- The dashboard is intended for localhost access.
- Runtime databases remain outside version control.
- Advanced analysis preserves original events.
- Manual review records are stored separately.
- Network measurements remain source-specific.
- Evaluation uses isolated synthetic data.

## 15. Validation

Phase 7 recorded 49 passing automated tests.

Phase 8 recorded 153 passing automated tests.

Validated components include:

- Source ingestion and event deduplication.
- Device registration and heartbeat classification.
- Source health and operational alert lifecycle.
- Correlation and late-event reconciliation.
- Read-only database access.
- Risk scoring and evidence enrichment.
- ATT&CK candidate annotation.
- Analyst review persistence.
- Synthetic detection evaluation.

The Advanced Detection overview has been observed
running in the local Streamlit environment.

Full automated UI validation remains incomplete.

## 16. Architectural Limitations

- SQLite storage is intended for a small local lab.
- Source snapshots can be incomplete.
- Some source timestamps use ingestion time.
- Monitoring processes require independent startup.
- Correlation uses snapshot-based recalculation.
- Separate database snapshots may temporarily differ.
- Finding reconciliation can change derived identities.
- Review history is not a tamper-proof audit system.
- Device risk weights are heuristic.
- No enterprise authentication or authorization.
- No production-grade data retention or incident workflow.
- Router integration and ET Open validation remain deferred.

## 17. Related Documentation

- [Project Overview](../README.md)
- [Detection Rules](detection_rules.md)
- [Device Monitoring](device_monitoring.md)
- [Advanced Detection](advanced_detection.md)
