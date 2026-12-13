
# Mini SOC - Detection Rules

## 1. Overview

Mini SOC uses explainable rule-based detection to
identify security-relevant events and operational
monitoring problems.

The system maintains two independent alert categories:

- Security Alerts
- Health Alerts

A rule match is an observation that requires review.
It is not proof of a confirmed security incident.

## 2. Security Detection Rules

| Rule ID | Severity | Detection Condition |
|---|---|---|
| SOC-AUTH-01 | LOW | Authentication failure recorded |
| SOC-WIN-01 | HIGH | Windows audit log cleared |
| SOC-WIN-02 | MEDIUM | New Windows service recorded |
| SOC-SYS-01 | MEDIUM | Service failure recorded |
| SOC-IDS-01 | Dynamic | Suricata signature alert |
| SOC-IDS-02 | LOW | Suricata anomaly metadata |
| SOC-ROUTER-01 | MEDIUM | Router warning recorded |
| SOC-SYS-02 | MEDIUM | System error recorded |

Suricata signature severity is mapped to HIGH,
MEDIUM or LOW using the normalized event metadata.

Router rule logic has been tested using synthetic
records. Integration with a physical router
remains deferred.

## 3. Operational Health Rules

| Rule ID | Severity | Target | Condition |
|---|---|---|---|
| SOC-HEALTH-01 | HIGH | Device | OFFLINE |
| SOC-HEALTH-02 | MEDIUM | Device | CLOCK ERROR |
| SOC-HEALTH-03 | MEDIUM | Source | STALE |
| SOC-HEALTH-04 | HIGH | Source | ERROR |
| SOC-HEALTH-05 | LOW | Source | WAITING |

Health severity represents operational priority,
not the severity of a cyberattack.

## 4. Device Health Thresholds

| Status | Condition |
|---|---|
| ONLINE | Valid heartbeat within 90 seconds |
| OFFLINE | Last heartbeat exceeds 90 seconds |
| UNKNOWN | No valid heartbeat available |
| CLOCK ERROR | Heartbeat exceeds the SOC clock by over 30 seconds |

## 5. Source Health Thresholds

The collector polling threshold is calculated as:

    max(30 seconds, polling interval * 3)

The default file freshness threshold is 90 seconds.

A source can be successfully read by the collector
while its underlying file remains stale.

Linux Journal sources are evaluated through polling
health rather than file modification time.

## 6. Health Alert Lifecycle

```mermaid
stateDiagram-v2
    [*] --> OPEN: Unhealthy condition
    OPEN --> OPEN: Repeated observation
    OPEN --> RESOLVED: Confirmed recovery
    OPEN --> CLOSED: Disabled or removed target
    RESOLVED --> [*]
    CLOSED --> [*]
```

### OPEN

An unhealthy device or source has been detected.

### RESOLVED

The affected target has returned to ONLINE or ACTIVE.

### CLOSED

The target has been disabled or removed from monitoring.

A subsequent failure creates a new alert record.

## 7. Alert Deduplication

Security alerts use the event ID and rule ID
as their composite primary key.

Health alerts use a partial unique index to maintain
at most one OPEN alert per device or source.

Repeated health checks update an existing alert
instead of generating duplicate records.

## 8. Validation

Phase 7 automated tests cover:

- Device offline detection.
- Source stale detection.
- Alert deduplication.
- Alert recovery.
- Repeated failure handling.
- Condition escalation.
- Disabled source handling.
- Unknown status handling.
- Removed target handling.
- Alert summary calculations.

All ten Health Alert Engine tests passed.

## 9. Limitations

The current security detection engine primarily
evaluates individual events.

Advanced event correlation and incident management
are planned for future phases.

Health alerts are operational records and should
not be interpreted as confirmed attacks.
