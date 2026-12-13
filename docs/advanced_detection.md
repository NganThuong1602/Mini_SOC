
# Mini SOC - Advanced Detection Engine

<div align="center">

![Phase](https://img.shields.io/badge/Phase-8-2563EB?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Implemented-22C55E?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-153_Passed-22C55E?style=for-the-badge)

**Event Correlation · Risk Scoring · Evidence Analysis · Analyst Review**

</div>

---

## 1. Introduction

Phase 8 extends Mini SOC from individual event
monitoring into an explainable advanced analysis
and alert review platform.

The implementation builds on the existing
multi-source collector, device registry,
source health monitoring and operational
alert lifecycle.

The advanced detection modules operate
independently of the original collector
and Health Alert Engine.

The project remains a controlled local
defensive cybersecurity laboratory.

## 2. Development Objectives

The objectives of Phase 8 are:

- Centralize advanced detection configuration.
- Group related normalized event observations.
- Support chronological time-window analysis.
- Handle duplicate and late-arriving events.
- Preserve evidence references.
- Prioritize registered devices for investigation.
- Enrich alerts with device and source context.
- Provide conservative MITRE ATT&CK annotations.
- Maintain manual analyst review history.
- Visualize analysis results in Streamlit.
- Evaluate selected detection behavior using synthetic data.

## 3. Phase 8 Implementation Roadmap

| Phase | Component | Status |
|---|---|---|
| 8.1 | Detection Rule Architecture | Implemented |
| 8.2 | Event Correlation Engine | Implemented |
| 8.3 | Time-window Analysis | Implemented |
| 8.4 | Device Risk Scoring | Implemented |
| 8.5 | Alert Enrichment | Implemented |
| 8.6 | MITRE ATT&CK Mapping | Implemented |
| 8.7 | False Positive Management | Implemented |
| 8.8 | Advanced Detection Dashboard | Implemented |
| 8.9 | Detection Evaluation | Validated |
| 8.10 | Documentation and Synchronization | Phase 8 sources committed |

Full end-to-end UI validation remains an
additional testing requirement.

## 4. Architecture

```mermaid
flowchart TD
    LC["Live Collector"]
    LIVE[("Live Database")]

    LC --> LIVE

    REG["Detection Rule Registry"]
    MON["Correlation Monitor"]
    ENG["Correlation Engine"]
    CDB[("Correlation Database")]

    LIVE --> MON
    REG --> MON
    MON --> ENG
    ENG --> CDB

    RISK["Device Risk Scoring"]
    ENRICH["Alert Enrichment"]
    MITRE["MITRE ATT&CK Annotation"]

    LIVE --> RISK
    CDB --> RISK

    LIVE --> ENRICH
    CDB --> ENRICH
    ENRICH --> MITRE

    DASH["Advanced Detection Dashboard"]
    REVIEW["Manual Analyst Review"]
    RDB[("Review Database")]

    RISK --> DASH
    MITRE --> DASH
    DASH --> REVIEW
    REVIEW --> RDB
    RDB --> DASH

    SYN["Labeled Synthetic Scenarios"]
    EVAL["Detection Evaluation"]
    METRICS["Confusion Matrix and Metrics"]

    SYN --> EVAL
    REG --> EVAL
    EVAL --> METRICS
```

Three local database types separate source
monitoring data, derived analysis results
and analyst review decisions.

## 5. Source Code Components

| Module | Responsibility |
|---|---|
| `detection_registry.py` | Rule loading and validation |
| `correlation_engine.py` | Deterministic event grouping |
| `correlation_store.py` | Findings, evidence and analysis state |
| `correlation_monitor.py` | Periodic snapshot reconciliation |
| `risk_scoring.py` | Device investigation priority |
| `alert_enrichment.py` | Evidence and device context |
| `attack_mapping.py` | Conservative ATT&CK annotations |
| `alert_review.py` | Manual review decisions |
| `detection_evaluation.py` | Synthetic benchmark and metrics |

Configuration:

`config.detection.json`

Dashboard:

`dashboard/pages/03_Advanced_Detection.py`

---

## 6. Phase 8.1 - Detection Rule Architecture

### Purpose

The detection registry provides a centralized
configuration format for correlation policies.

The configuration is separated from the
analysis implementation.

### Implementation

File:

`src/detection_registry.py`

Main interfaces:

- `DetectionRule`
- `load_rules()`
- `enabled_rules()`

The module validates:

- Required configuration fields.
- Supported schema version.
- Unique rule identities.
- Event categories.
- Severity values.
- Analysis window configuration.
- Event count configuration.
- Enabled or disabled state.

The rule model is represented by an
immutable Python dataclass.

### Configured Rules

| Rule ID | Purpose |
|---|---|
| SOC-CORR-001 | Review repeated authentication failure observations |
| SOC-CORR-002 | Review repeated service failure observations |

Both rules use experimental laboratory policies.

They are not validated production detection policies.

### Validation

15 automated registry tests passed.

The test suite checks valid configuration,
duplicate rule rejection, invalid data types
and configuration schema validation.

---

## 7. Phase 8.2 - Event Correlation Engine

### Purpose

The correlation engine groups related
normalized observations into derived findings.

Each finding preserves the source event
identities used as evidence.

### Implementation

Files:

- `src/correlation_engine.py`
- `src/correlation_store.py`

Main interfaces:

- `CorrelationFinding`
- `parse_time()`
- `correlate()`
- `initialize_store()`
- `save_findings()`

### Processing Model

The engine:

1. Receives normalized event records.
2. Validates registered device membership.
3. Validates event identity and timestamp.
4. Groups records by device and event category.
5. Processes records in chronological order.
6. Evaluates enabled correlation rules.
7. Creates deterministic findings.
8. Preserves related evidence references.

### Timestamp Handling

Valid timezone-aware timestamps are
normalized to UTC for analysis.

Invalid timestamps are excluded from
correlation evaluation.

Source-level timestamp substitution
remains a limitation of the upstream
normalization process.

### Duplicate Handling

Repeated event identities are not counted
as independent observations.

Conflicting records sharing the same event
identity raise a validation error.

Findings use deterministic SHA-256 identities.

The same rule and evidence combination
produces the same finding identity.

### Finding Model

| Field | Purpose |
|---|---|
| finding_id | Deterministic finding identity |
| rule_id | Associated correlation rule |
| device | Registered device name |
| category | Related event category |
| severity | Investigation priority |
| title | Human-readable description |
| first_seen | First evidence timestamp |
| last_seen | Last evidence timestamp |
| event_ids | Related event identities |

### Validation

15 automated correlation tests passed.

Coverage includes event grouping,
device separation, duplicate handling,
timestamp validation, ordering and
database deduplication.

### Isolated Demonstration

```bash
python -m src.correlation_engine --demo
```

Recorded demonstration behavior:

```text
Input events: 3
Findings: 1
New findings: 1
Replay new findings: 0
Live database unchanged.
```

The demonstration uses synthetic
service records and in-memory storage.

---

## 8. Phase 8.3 - Time-window Analysis

### Purpose

The Correlation Monitor connects advanced
analysis to the existing live monitoring data.

It runs independently of the live collector.

### Implementation

File:

`src/correlation_monitor.py`

Main interfaces:

- `validate_paths()`
- `read_snapshot()`
- `make_fingerprint()`
- `run_once()`

Additional storage interfaces:

- `get_state()`
- `reconcile_findings()`

### Snapshot Processing

Each analysis cycle reads a consistent
snapshot of relevant event metadata and
registered devices.

A fingerprint represents:

- Analysis implementation version.
- Registered device names.
- Detection rule configuration.
- Relevant event identities and metadata.

### Recalculation

If the fingerprint has not changed,
existing findings are reused.

If the fingerprint changes, the
correlation engine recalculates findings.

The derived output is reconciled with
the newly calculated result.

### Late-arriving Records

Late-arriving records are processed using
their normalized event timestamps rather
than their collection order alone.

Recalculation can change existing evidence
groups and derived finding identities.

### Transactional Storage

Finding reconciliation and analysis state
updates occur in a single transaction.

If a storage error occurs, the transaction
can be rolled back.

The original live database remains read-only.

### Execution

Initialize analysis:

```bash
python -m src.correlation_monitor --once
```

Run continuous analysis:

```bash
python -m src.correlation_monitor --interval 15
```

### Recorded Integration Validation

The local integration test confirmed:

- Two registered devices were loaded.
- The live database was opened read-only.
- The correlation database was initialized.
- Unchanged input reused the previous analysis.
- The SQLite integrity check returned `ok`.

A result of zero findings is valid when
the available records do not match the
configured analysis policies.

### Limitations

The implementation recalculates relevant
snapshots rather than maintaining an
incremental streaming event processor.

Analysis timestamps do not establish
whether the worker is currently running.

### Validation

12 automated Correlation Monitor tests passed.

The tests include late-arriving records,
policy changes, device registry changes,
transaction rollback and input preservation.

---

## 9. Phase 8.4 - Device Risk Scoring

### Purpose

Risk scoring provides an explainable
investigation priority for each registered device.

The score is bounded between 0 and 100.

### Implementation

File:

`src/risk_scoring.py`

Main interfaces:

- `classify_risk()`
- `get_window()`
- `collect_points()`
- `calculate_scores()`
- `get_risk_report()`

### Severity Weights

| Severity | Security Weight | Correlation Weight |
|---|---:|---:|
| LOW | 2 | 5 |
| MEDIUM | 8 | 15 |
| HIGH | 20 | 30 |

### Scoring Formula

```text
Security Points = min(60, Security Raw Points)

Correlation Points = min(40, Correlation Raw Points)

Risk Score = Security Points + Correlation Points
```

Security observations are deduplicated
by event identity.

If several basic rules reference the
same event, the highest applicable
severity weight is retained.

Correlation findings are deduplicated
by finding identity.

### Risk Classification

| Score | Priority |
|---|---|
| 0 | NO FINDINGS |
| 1-24 | LOW |
| 25-49 | MEDIUM |
| 50-100 | HIGH |

### Time Window

The default analysis window is 24 hours.

Risk calculations support a selected
window between 1 and 168 hours.

Expired, future-dated and invalid
timestamps are excluded by the
risk evaluation logic.

### Operational Alert Separation

Health alerts are not included in
security risk scoring.

An offline device is not automatically
classified as a compromised device.

### Recorded Laboratory Example

During Phase 8.4 validation:

| Device | 24-hour Score | 7-day Score |
|---|---:|---:|
| Kali Linux | 32 | 60 |
| Windows Host | 0 | 0 |

These values represent one historical
laboratory observation.

Later data collection produced additional
Windows and Kali security observations.

The recorded scores are not current
live device statistics.

### Execution

```bash
python -m src.risk_scoring --hours 24
python -m src.risk_scoring --hours 168
```

### Limitations

The scoring weights are heuristic and
have not been independently calibrated.

Basic and correlation components may
share underlying evidence.

The score is not a probability of
compromise.

### Validation

14 automated risk scoring tests passed.

---

## 10. Phase 8.5 - Alert Enrichment

### Purpose

Alert enrichment provides additional
context for security observations and
correlation findings.

### Implementation

File:

`src/alert_enrichment.py`

Main interfaces:

- `read_devices()`
- `read_security_alerts()`
- `read_correlation_alerts()`
- `read_evidence_ids()`
- `read_evidence()`
- `enrich_alert()`
- `get_alert_report()`

### Enriched Context

| Context | Information |
|---|---|
| Device | Registered identity and name |
| Environment | Device type and operating system |
| Detection | Rule identity and severity |
| Event | Category, timestamp and source |
| Evidence | Linked event references |
| Evidence quality | Available and missing references |
| Analyst guidance | Suggested review context |

### Evidence Classification

| Status | Meaning |
|---|---|
| COMPLETE | Expected evidence references were retrieved |
| PARTIAL | Evidence references are missing or inconsistent |

Evidence is checked against the expected
device and event category.

The enriched evidence report does not
include raw event message content.

### Example Report

```text
Alert: System error recorded
Rule: SOC-SYS-02
Severity: MEDIUM
Device: Registered laboratory endpoint
Evidence: 1/1 COMPLETE
Review: Contextual verification required
```

This is an illustrative report structure.

Complete evidence does not automatically
establish malicious behavior.

### Execution

```bash
python -m src.alert_enrichment --limit 5
```

### Validation

12 automated alert enrichment tests passed.

The tests cover device context, evidence
retrieval, missing evidence, filtering
and database preservation.

---

## 11. Phase 8.6 - MITRE ATT&CK Mapping

### Purpose

The annotation layer provides additional
review context for selected detection rules.

### Implementation

File:

`src/attack_mapping.py`

Main interfaces:

- `TechniqueMapping`
- `map_alert()`
- `annotate_report()`
- `get_attack_report()`

### Mapping Process

```mermaid
flowchart TD
    A["Enriched Alert"]
    B["Reviewed Mapping Available?"]
    C["Context and Evidence Valid?"]
    D["CANDIDATE"]
    E["UNMAPPED"]
    F["INSUFFICIENT EVIDENCE"]

    A --> B
    B -->|No| E
    B -->|Yes| C
    C -->|Yes| D
    C -->|No| F
```

### Mapping Statuses

CANDIDATE indicates that a configured
annotation is applicable to the observation.

UNMAPPED indicates that no reviewed
annotation is appropriate.

INSUFFICIENT EVIDENCE indicates missing
or inconsistent required context.

No mapping status automatically
confirms an attack.

The local mapping inventory is documented
in [Detection Rules](detection_rules.md).

### Recorded Local Validation

A Phase 8.6 report contained:

| Metric | Recorded Result |
|---|---:|
| Reviewed alerts | 12 |
| Candidate alerts | 0 |
| Unmapped alerts | 12 |
| Insufficient evidence | 0 |

All twelve observations in that report
were generic system errors.

They remained unmapped because the available
context did not establish a specific
adversarial technique.

### Execution

```bash
python -m src.attack_mapping --limit 5
```

### Validation

12 automated ATT&CK annotation tests passed.

The tests validate mapping selection,
context checks, evidence checks and
report integration.

### Limitations

The module uses a small manually maintained
mapping registry.

ATT&CK coverage has not been measured.

Official reference:

https://attack.mitre.org/

---

## 12. Phase 8.7 - False Positive Management

### Purpose

The analyst review module provides manual
classification and review history.

It separates detection observations from
human assessment.

### Implementation

File:

`src/alert_review.py`

Main interfaces:

- `initialize_store()`
- `record_review()`
- `get_latest_review()`
- `annotate_reviews()`
- `select_alert()`
- `get_history()`

### Review States

| Status | Meaning |
|---|---|
| NEW | Not yet reviewed |
| UNDER REVIEW | Analysis in progress |
| BENIGN | Valid observation assessed as non-malicious |
| FALSE POSITIVE | Incorrect positive relative to the detection objective |
| NEEDS INVESTIGATION | Additional investigation required |

### Illustrative Review Workflow

```mermaid
flowchart TD
    A["NEW"]
    B["UNDER REVIEW"]
    C["BENIGN"]
    D["FALSE POSITIVE"]
    E["NEEDS INVESTIGATION"]

    A --> B
    B --> C
    B --> D
    B --> E
    C --> B
    D --> B
    E --> B
```

This diagram illustrates an analyst workflow.

The current implementation allows manual
reclassification and does not enforce
a strict incident state machine.

### Review History

Each review creates a new history record.

The application records:

- Alert kind.
- Alert identity.
- Rule identity.
- Device name.
- Previous status.
- Selected status.
- Investigation note.
- Review timestamp.

The latest record determines the
current displayed review status.

Review notes are validated before storage.

### Data Preservation

Review decisions do not:

- Delete original event records.
- Delete original security alerts.
- Disable detection rules.
- Automatically suppress alerts.
- Automatically reduce risk scores.

The review database is separate from
the source monitoring databases.

### Execution

Run an isolated demonstration:

```bash
python -m src.alert_review demo
```

List current alerts:

```bash
python -m src.alert_review list --limit 5
```

View review history:

```bash
python -m src.alert_review history
```

The synthetic demonstration does not
write real review records.

### Validation

12 automated analyst review tests passed.

The tests cover persistence, state changes,
alert identity separation, note validation,
history ordering and database path protection.

### Limitations

The implementation is designed for
a single local analyst.

The review history is application-level
append-only storage, not tamper-proof auditing.

Authentication, multi-user authorization
and formal incident management remain
future development objectives.

---

## 13. Phase 8.8 - Advanced Detection Dashboard

### Implementation

File:

`dashboard/pages/03_Advanced_Detection.py`

The page integrates the advanced analysis
modules with the existing Streamlit application.

### Dashboard Sections

| Section | Function |
|---|---|
| Overview | Detection metrics and distributions |
| Device Risk | Registered device risk ranking |
| Alert Explorer | Alert context and evidence |
| Detection Rules | Read-only advanced rule inventory |
| Review History | Local analyst review records |

### Overview Metrics

The dashboard displays:

- Security Alerts.
- Correlation Findings.
- Pending Review.
- MITRE Candidates.
- Complete Evidence.

### Visualizations

The dashboard provides:

- Severity distribution.
- ATT&CK annotation distribution.
- Analyst review distribution.
- Alerts by registered device.
- Alert activity timeline.
- Device risk comparison.

### Filters

Supported controls include:

- Analysis time window.
- Registered device.
- Alert type.
- Severity.
- Review status.
- Maximum displayed alerts.

Alert loading is bounded to a maximum
of 200 recent records.

Overview metrics and charts represent
the currently displayed records.

Risk scoring uses the applicable records
in the selected time window independently
of the severity and review filters.

### Evidence Explorer

The selected alert displays device context,
rule information, available evidence and
analyst guidance.

Missing evidence references remain visible.

### Manual Review

Analysts can submit a review status
and supporting note.

The application rechecks the selected
alert before saving its review record.

Review submissions modify only the
separate review database.

### Refresh Strategy

The Advanced Detection page uses
manual refresh to avoid interrupting
analyst note entry.

The collector and correlation processes
operate independently of the dashboard.

### Launch

```bash
python -m streamlit run dashboard/live_app.py \
    --server.address 127.0.0.1 \
    --server.port 8502
```

Open the Advanced Detection page through
the Streamlit sidebar.

### Validation Status

The Advanced Detection overview has been
observed running in the local laboratory.

Severity, ATT&CK, review distribution and
device alert charts were displayed.

The project does not yet include full
automated UI tests.

Complete interaction testing of all tabs
and review submissions remains necessary.

---

## 14. Phase 8.9 - Detection Evaluation

### Purpose

The evaluation module provides a reproducible
measurement of selected detection behavior
using labeled synthetic scenarios.

It does not access or modify live databases.

### Implementation

File:

`src/detection_evaluation.py`

Main interfaces:

- `EvaluationCase`
- `build_events()`
- `calculate_metrics()`
- `classify_outcome()`
- `evaluate_cases()`
- `get_evaluation_report()`

### Benchmark Definition

| Property | Value |
|---|---|
| Benchmark version | 1.0 |
| Dataset type | SYNTHETIC |
| Evaluated rule | SOC-CORR-002 |
| Evaluation unit | Scenario |
| Positive label | Synthetic service incident requiring review |
| Total scenarios | 8 |

The benchmark evaluates every scenario
independently.

A positive prediction represents a
correlation finding for that scenario.

### Evaluation Scenarios

| Case | Description | Outcome |
|---|---|---|
| CASE-001 | Simulated service incident A | TP |
| CASE-002 | Simulated service incident B | TP |
| CASE-003 | Simulated service incident C | TP |
| CASE-004 | Approved synthetic maintenance | FP |
| CASE-005 | Simulated incident with incomplete telemetry | FN |
| CASE-006 | Normal synthetic operation | TN |
| CASE-007 | Isolated recoverable service error | TN |
| CASE-008 | Expected temporary maintenance errors | TN |

### Confusion Matrix

| Actual / Predicted | Positive | Negative |
|---|---:|---:|
| Positive | 3 | 1 |
| Negative | 1 | 3 |

Where:

- TP = True Positive.
- TN = True Negative.
- FP = False Positive.
- FN = False Negative.

### Metric Formulas

Accuracy:

```text
(TP + TN) / (TP + TN + FP + FN)
```

Precision:

```text
TP / (TP + FP)
```

Recall:

```text
TP / (TP + FN)
```

F1-Score:

```text
2 * TP / (2 * TP + FP + FN)
```

False Positive Rate:

```text
FP / (FP + TN)
```

Undefined ratios return `None`
and are displayed as `N/A`.

### Recorded Results

| Metric | Result |
|---|---:|
| True Positive | 3 |
| True Negative | 3 |
| False Positive | 1 |
| False Negative | 1 |
| Accuracy | 75.00% |
| Precision | 75.00% |
| Recall | 75.00% |
| F1-Score | 75.00% |
| False Positive Rate | 25.00% |

```mermaid
xychart-beta
    title "Synthetic Evaluation Metrics"
    x-axis ["Accuracy", "Precision", "Recall", "F1", "FPR"]
    y-axis "Percentage" 0 --> 100
    bar [75, 75, 75, 75, 25]
```

### Error Analysis

#### False Positive

The approved synthetic maintenance scenario
produces a correlation finding even though
its expected label is negative.

The current rule does not incorporate
approved maintenance context.

#### False Negative

The incomplete telemetry scenario represents
a synthetic incident requiring review.

The available evidence does not produce
a correlation finding.

The result demonstrates the importance
of telemetry completeness and data quality.

### Interpretation

The dataset is small, manually constructed
and limited to one correlation rule.

The results are useful for validating
evaluation logic and documenting known
classification limitations.

They are not an independent measurement
of real-world attack detection accuracy.

### Reproduction

Console report:

```bash
python -m src.detection_evaluation
```

JSON report:

```bash
python -m src.detection_evaluation --json
```

No private live database is required.

### Validation

12 automated evaluation tests passed.

The tests cover metric correctness,
undefined ratios, invalid labels,
scenario isolation and reproducibility.

---

## 15. Database Design

### 15.1 Live Database

`data/private/live_v2.sqlite3`

Contains original events, security alerts,
collection state, devices and health alerts.

Phase 8 analysis modules access this
database read-only.

### 15.2 Correlation Database

`data/private/correlation.sqlite3`

```mermaid
erDiagram
    CORRELATION_ALERTS ||--o{ CORRELATION_EVIDENCE : contains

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

    CORRELATION_STATE {
        int id PK
        text fingerprint
        text analyzed_at
        int input_count
        int finding_count
    }
```

The database maintains current derived
findings and their evidence references.

### 15.3 Analyst Review Database

`data/private/alert_reviews.sqlite3`

```mermaid
erDiagram
    ALERT_REVIEW_HISTORY {
        int review_id PK
        text alert_kind
        text alert_id
        text rule_id
        text device
        text previous_status
        text status
        text note
        text reviewed_at
    }
```

The review database is initialized when
the first manual review is saved.

Review history is logically associated
with security or correlation alert identities.

Cross-database relationships are not
enforced by SQLite foreign keys.

---

## 16. Automated Testing

### Phase 8 Test Modules

| Test Module | Tests Passed |
|---|---:|
| Detection Rule Registry | 15 |
| Correlation Engine | 15 |
| Correlation Monitor | 12 |
| Device Risk Scoring | 14 |
| Alert Enrichment | 12 |
| MITRE ATT&CK Mapping | 12 |
| Analyst Review | 12 |
| Detection Evaluation | 12 |
| Phase 8 subtotal | 104 |
| Previous Phase 1-7 tests | 49 |
| **Total** | **153** |

### Recorded Local Result

```text
153 passed in 0.22s
```

Recorded on December 13, 2026.

### Run All Tests

```bash
python -m pytest -q tests/
```

### Test Design

The test suite uses:

- Synthetic event records.
- Temporary SQLite databases.
- In-memory databases.
- Controlled configuration fixtures.
- Deterministic timestamps.
- Isolated benchmark scenarios.

Tests do not require private live logs.

Passing test results do not measure
production throughput, code coverage
or overall detection effectiveness.

---

## 17. Running the Advanced Detection Layer

Commands assume the project root and
an activated Python virtual environment.

### Initialize Analysis

```bash
python -m src.detection_registry

python -m src.correlation_monitor --once
```

### Continuous Correlation

```bash
python -m src.correlation_monitor --interval 15
```

### Risk Report

```bash
python -m src.risk_scoring --hours 24
```

### Enriched Alert Report

```bash
python -m src.alert_enrichment --limit 5
```

### ATT&CK Report

```bash
python -m src.attack_mapping --limit 5
```

### Synthetic Review Demo

```bash
python -m src.alert_review demo
```

### Synthetic Benchmark

```bash
python -m src.detection_evaluation
```

### Dashboard

```bash
python -m streamlit run dashboard/live_app.py \
    --server.address 127.0.0.1 \
    --server.port 8502
```

Only one continuous correlation worker
should write to a given correlation database.

---

## 18. Security and Privacy

The advanced detection layer is designed
for authorized local analysis.

Safeguards include:

- Registered-device correlation scope.
- Read-only source database access.
- Separate derived analysis storage.
- Separate manual review storage.
- Evidence reference preservation.
- Synthetic evaluation data.
- Conservative ATT&CK annotations.
- No automatic confirmation of attacks.
- No automatic alert suppression from manual review.
- Local-only dashboard deployment.

Runtime databases, source telemetry,
personal investigation notes and
credentials must remain private.

---

## 19. Known Limitations

### Analysis

- Snapshot-based recalculation is not optimized
  for large-scale streaming workloads.
- Late records can change derived finding identities.
- Available source timestamps may represent ingestion time.
- Separate database snapshots can temporarily differ.
- Analysis timestamps do not establish worker availability.

### Risk Scoring

- Experimental severity weights.
- No independent score calibration.
- Potential evidence overlap between scoring components.

### MITRE ATT&CK

- Small manually maintained mapping registry.
- No measured technique coverage.
- No automatic attack confirmation.

### Analyst Review

- Single-analyst local deployment.
- No enterprise authentication or authorization.
- History is not tamper-proof.
- CLI selection is limited to the current bounded report.

### Dashboard

- Maximum displayed alert limit.
- Manual refresh.
- Full automated interaction tests remain incomplete.

### Evaluation

- Eight manually constructed synthetic scenarios.
- One evaluated correlation rule.
- No independent real-world evaluation dataset.
- No measured production detection accuracy.

---

## 20. Future Improvements

Phase 9 will focus on:

- Incident data modeling.
- Alert-to-incident association.
- Incident lifecycle management.
- Investigation timelines.
- Incident reporting.
- Incident Management Dashboard.
- Log rotation and retention.
- Performance optimization.
- Integration testing.
- Continuous integration.

Phase 10 will focus on reproducible
deployment, documentation, sanitized
demonstration materials and project release.

---

## 21. Related Documentation

- [Project Overview](../README.md)
- [System Architecture](architecture.md)
- [Detection Rules](detection_rules.md)
- [Device Monitoring](device_monitoring.md)

---

<div align="center">

**MINI SOC - ADVANCED DETECTION ENGINE**

*Explainable analysis. Preserved evidence. Human review.*

</div>
