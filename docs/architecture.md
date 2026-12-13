
# Mini SOC - System Architecture

## 1. Overview

Mini SOC is a local, defensive security monitoring platform
designed to collect, normalize, analyze and visualize logs
from explicitly enrolled devices and data sources.

The system combines endpoint monitoring, network metadata,
rule-based detection, device health monitoring and
operational alert lifecycle management.

## 2. Architecture Diagram

```mermaid
flowchart TD

    subgraph Windows["Windows Host"]
        WE[Windows Event Log Exporter]
        WH[Windows Heartbeat]
        SI[Suricata IDS Metadata]
        WI[Wireshark Metadata Exporter]
    end

    SF[VirtualBox Shared Folder]

    WE --> SF
    WH --> SF
    SI --> SF
    WI --> SF

    subgraph Kali["Kali Linux SOC Server"]

        LJ[Linux Journal]
        KH[Kali Heartbeat Agent]

        LC[Live Collector]
        NR[Normalization]
        DE[Rule-based Detection Engine]

        DB[(SQLite Database)]

        DM[Device Registry]
        DH[Device Health]
        SH[Source Health]
        DS[Device Statistics]
        HA[Health Alert Engine]

        DASH[Streamlit Dashboard]

        LJ --> LC
        KH --> LC

        LC --> NR
        NR --> DE
        DE --> DB

        DM --> DB

        DB --> DH
        DB --> SH
        DB --> DS

        DH --> DS
        SH --> DS

        DH --> HA
        SH --> HA
        HA --> DB

        DB --> DASH
        DS --> DASH
    end

    SF --> LC
```

## 3. Core Components

| Component | Responsibility |
|---|---|
| Live Collector | Periodic collection from configured sources |
| Source Adapters | Normalize different log formats |
| Detection Engine | Evaluate explainable security rules |
| SQLite Storage | Store events, alerts and monitoring state |
| Device Registry | Maintain registered device identities |
| Device Health | Calculate heartbeat-based device status |
| Source Health | Evaluate source availability and freshness |
| Device Statistics | Aggregate events, alerts and metadata |
| Health Alert Engine | Manage operational alert lifecycle |
| Streamlit Dashboard | Provide read-only visualization |

## 4. Database Architecture

The current database contains seven main tables.

| Table | Purpose |
|---|---|
| events | Normalized events |
| alerts | Rule-based security alerts |
| checkpoints | Collection progress |
| sources | Collector status and source metadata |
| devices | Registered device identities |
| health_alerts | Operational alert history |

Security alerts reference their associated events.

Device-related records are logically associated using
the registered device name.

Device IDs remain stable across repeated registration.

The database uses SQLite WAL mode to support concurrent
collection and read-only dashboard access.

## 5. Data Processing Pipeline

1. Collect configured endpoint logs and network metadata.
2. Normalize records into a common event format.
3. Generate stable event identifiers.
4. Evaluate security detection rules.
5. Store new events and associated alerts.
6. Update collection checkpoints and source status.
7. Evaluate heartbeat and source freshness.
8. Create, update or resolve operational alerts.
9. Display monitoring results in Streamlit.

## 6. Monitoring Intervals

| Component | Default Interval |
|---|---:|
| Live Collector | 5 seconds |
| Windows Heartbeat | 15 seconds |
| Kali Heartbeat | 15 seconds |
| Health Alert Engine | 10 seconds |
| Device Dashboard | 5 seconds |
| Health Alert Dashboard | 10 seconds |

## 7. Dashboard Pages

### Live Monitor

Provides normalized events, security alerts,
event timelines and network metadata.

### Device Management

Provides registered device information,
heartbeat status, device statistics and source health.

### Health Alert Center

Provides operational alerts, severity filters,
alert history and automatic recovery information.

## 8. Security and Privacy

- Monitoring is limited to explicitly enrolled sources.
- No automatic network discovery is performed.
- The dashboard is bound to localhost.
- Real logs and databases remain private.
- Dashboard database connections are read-only.
- Health alerts are separate from security alerts.
- Network metadata measurements are not combined
  into a single traffic total.

## 9. Validation

The Phase 7 implementation passed 49 automated tests.

Live validation demonstrated:

- Two registered devices.
- Six enabled data sources.
- Heartbeat-based device monitoring.
- Source freshness monitoring.
- Operational alert deduplication.
- Automatic alert recovery.

## 10. Known Limitations

- SQLite is intended for a small local lab.
- Heartbeat status measures agent responsiveness,
  not definitive physical device availability.
- File freshness does not always indicate process health.
- Network metadata may be incomplete.
- Log rotation and data retention require further work.
- Router integration and ET Open validation remain deferred.
- Health monitoring requires independently running processes.
