
# Mini SOC - Device Monitoring

## 1. Introduction

Phase 7 extends Mini SOC with centralized device
monitoring and operational health management.

The system monitors registered endpoints,
heartbeat freshness, source availability and
operational alert lifecycle.

## 2. Registered Devices

| Device ID | Device Name | Type | Operating System |
|---|---|---|---|
| DEV-001 | Windows Host | Workstation | Windows |
| DEV-002 | Kali Linux | SOC Server | Kali Linux |

Device configuration is stored in:

    config.devices.json

Device registration is idempotent. Repeated
synchronization does not create duplicate devices.

## 3. Modules

| Module | Responsibility |
|---|---|
| src/device_manager.py | Device registry |
| src/device_health.py | Heartbeat-based health |
| src/source_health.py | Source freshness |
| src/device_statistics.py | Per-device statistics |
| src/health_alerts.py | Operational alerts |
| agents/device_heartbeat.py | Periodic heartbeat |
| dashboard/pages/01_Device_Management.py | Device dashboard |
| dashboard/pages/02_Health_Alerts.py | Health alert dashboard |

## 4. Initialization

Run from the project root.

```bash
source .venv/bin/activate

python -m src.device_manager
```

Expected initial result:

    New devices: 2

Repeated synchronization should report:

    New devices: 0
    Existing devices: 2

An existing live database is required.

## 5. Start Monitoring

### Windows Host

Run the configured Windows Event Log Exporter.

Run the local Wireshark metadata exporter.

Suricata metadata may be imported from an authorized
lab environment using a previously validated setup.

### Kali Heartbeat Agent

```bash
python agents/device_heartbeat.py \
    --output data/private/kali-heartbeat.jsonl \
    --interval 15
```

### Live Collector

```bash
python -m src.live_monitor \
    --config config.live.local.json
```

### Health Alert Engine

```bash
python -m src.health_alerts --interval 10
```

### Streamlit Dashboard

```bash
python -m streamlit run dashboard/live_app.py \
    --server.address 127.0.0.1 \
    --server.port 8502
```

Run each continuous process in a separate terminal.

## 6. Command-line Reports

### Device Health

```bash
python -m src.device_health
```

### Source Health

```bash
python -m src.source_health
```

### Device Statistics

```bash
python -m src.device_statistics
```

## 7. Dashboard Navigation

Local dashboard:

    http://127.0.0.1:8502

Device Management:

    http://127.0.0.1:8502/Device_Management

Health Alert Center:

    http://127.0.0.1:8502/Health_Alerts

The dashboard provides read-only monitoring views.

## 8. Device Health

Device health is calculated from valid heartbeat
timestamps stored in the event database.

Supported states:

- ONLINE
- OFFLINE
- UNKNOWN
- CLOCK ERROR

A device without a recent heartbeat is not
necessarily physically disconnected.

## 9. Source Health

Supported states:

- ACTIVE
- STALE
- ERROR
- WAITING
- DISABLED
- UNKNOWN

Source health considers configuration, collector
polling status and file freshness.

## 10. Device Statistics

The statistics module provides:

- Total events.
- Total security alerts.
- Alert severity distribution.
- Total heartbeats.
- Events by source.
- Enabled and active sources.
- Suricata flow bytes.
- Wireshark frame bytes.

Network measurements are displayed separately
to avoid double-counting overlapping traffic.

## 11. Health Alert Management

Health alerts are stored independently from
security alerts.

An ongoing unhealthy condition maintains one
OPEN alert per target.

Confirmed recovery changes the state to RESOLVED.

Disabled or removed targets close their alerts.

Historical records are preserved.

## 12. Validation Results

| Test Group | Passed |
|---|---:|
| Core Collection and Detection | 6 |
| Device Registry | 8 |
| Device Health | 8 |
| Source Health | 9 |
| Device Statistics | 8 |
| Health Alerts | 10 |
| Total | 49 |

All 49 automated tests passed during Phase 7 validation.

### Recorded Lab Statistics

A previous lab snapshot contained:

- 4,242 normalized events.
- 387 heartbeat records.
- 9 security alerts.
- 2 registered devices.
- 6 enabled sources.

These values represent a historical snapshot,
not current live statistics.

### Automatic Recovery Validation

The live Health Alert Center displayed:

- Total health alerts: 3
- Open alerts: 1
- Resolved alerts: 2
- Closed alerts: 0

This demonstrated the operational alert
creation and recovery lifecycle.

## 13. Privacy Requirements

Do not commit:

- Real event logs.
- Live SQLite databases.
- Personal packet captures.
- Local configuration files.
- Credentials or access tokens.

Keep the dashboard accessible only through localhost.

## 14. Future Improvements

- Health alert transition history.
- Automatic process startup.
- Database retention policies.
- Log rotation.
- Historical device availability reporting.
- Advanced security event correlation.
- Incident management.
