# Architecture

This document describes the technical architecture of the Auth Anomaly Detector,
including data flow, component design, and design decisions.

---

## System Overview

The Auth Anomaly Detector is a **pipeline-based detection system** that processes
authentication log data through modular detection components and produces
risk-scored, MITRE ATT&CK-mapped security alerts.

```
┌─────────────────────────────────────────────────────────────────────┐
│                        DATA SOURCES                                 │
│  auth_logs.csv   (synthetic)  │  Windows Event Log  │  auth.log    │
└────────────────────┬────────────────────────────────────────────────┘
                     │  pandas DataFrame (normalized schema)
                     ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     DETECTION LAYER (11 detectors)                  │
│                                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────────┐ │
│  │ brute_force  │  │impossible_   │  │  credential_stuffing      │ │
│  │ T1110        │  │travel T1078  │  │  T1110.004                │ │
│  └──────────────┘  └──────────────┘  └───────────────────────────┘ │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────────┐ │
│  │ off_hours    │  │ new_device   │  │  password_spraying        │ │
│  │ T1078        │  │ T1078.002    │  │  T1110.003                │ │
│  └──────────────┘  └──────────────┘  └───────────────────────────┘ │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────────┐ │
│  │ mfa_bypass   │  │ privilege_   │  │  account_takeover         │ │
│  │ T1111        │  │ escalation   │  │  T1078                    │ │
│  │              │  │ T1078.003    │  │                           │ │
│  └──────────────┘  └──────────────┘  └───────────────────────────┘ │
│  ┌──────────────┐  ┌──────────────────────────────────────────────┐ │
│  │suspicious_ip │  │  multiple_failed_logins  T1110               │ │
│  │ T1090        │  │                                              │ │
│  └──────────────┘  └──────────────────────────────────────────────┘ │
└────────────────────────┬────────────────────────────────────────────┘
                         │  Per-detector DataFrames of flagged events
                         ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      RISK SCORING ENGINE                            │
│                                                                     │
│  score = Σ weight[detector]   (capped at 100)                       │
│  severity: Critical(≥80) │ High(≥50) │ Medium(≥20) │ Low(<20)       │
└────────────────────────┬────────────────────────────────────────────┘
                         │  (score, severity) per user
                         ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      ALERT GENERATOR                                │
│                                                                     │
│  - Aggregates detections per user                                   │
│  - Maps to MITRE ATT&CK technique IDs                               │
│  - Generates unique alert_id                                        │
│  - Attaches recommended remediation actions                         │
│  → alerts.json                                                      │
└────────────────────────┬────────────────────────────────────────────┘
                         │  Structured JSON alerts
                         ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    STREAMLIT DASHBOARD                              │
│                                                                     │
│  • KPI cards: Total / Critical / High / Avg Score                   │
│  • Severity distribution chart                                      │
│  • Detection frequency chart                                        │
│  • Filterable, sortable alert table                                 │
│  • MITRE ATT&CK technique breakdown                                 │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Data Flow (Sequence Diagram)

```mermaid
sequenceDiagram
    participant User
    participant main.py
    participant Detectors
    participant RiskScorer
    participant AlertGen
    participant Dashboard

    User->>main.py: python main.py
    main.py->>main.py: load config.yaml + mitre_mapping.json
    main.py->>main.py: load auth_logs.csv → DataFrame
    main.py->>Detectors: run all 11 detectors(df, cfg)
    Detectors-->>main.py: dict of flagged DataFrames
    main.py->>AlertGen: generate_alerts(results, weights, thresholds)
    AlertGen->>RiskScorer: score_and_classify(detections, weights)
    RiskScorer-->>AlertGen: (score, severity)
    AlertGen-->>main.py: List[alert_dict]
    main.py->>main.py: save alerts.json
    User->>Dashboard: streamlit run dashboard/app.py
    Dashboard->>Dashboard: load alerts.json
    Dashboard-->>User: interactive SOC view
```

---

## Component Design

### Detectors (`detectors/`)

Each detector is a **pure function**:
```python
def detect_<name>(df: pd.DataFrame, **config_params) -> pd.DataFrame:
```

**Why pure functions?**
- Easy to test in isolation
- No side effects — each run is deterministic
- Easy to swap implementations without changing callers

**Algorithm types used:**
| Detector | Algorithm |
|----------|-----------|
| brute_force | Fixed-window resampling (`pandas resample`) |
| impossible_travel | Lag/shift comparison per user group |
| credential_stuffing | Sliding window (two-pointer) |
| password_spraying | Sliding window + ratio calculation |
| off_hours | Hour-of-day filter with cross-midnight support |
| new_device | Deduplication via `drop_duplicates` |
| mfa_bypass | Two-pattern composite (fatigue + rate check) |
| privilege_escalation | Baseline window + IP set comparison |
| account_takeover | Composite signal stacking |
| suspicious_ip | Set membership lookup |
| multiple_failed_logins | Sliding window on target username |

### Risk Scorer (`engine/risk_scorer.py`)

Uses an **additive weighted scoring model**:
```
risk_score = min(100, Σ weight[detector_name] for each fired detector)
```

This is similar to the scoring model used in:
- Microsoft Sentinel's Fusion ML model
- Splunk's risk-based alerting (RBA)
- CrowdStrike's Threat Score

### Configuration (`config.yaml`)

All thresholds are **externalized to config** — no hardcoded numbers in code.
This is industry best practice:
- Tune detection sensitivity without code deployments
- Different configs for different environments (prod vs staging)
- Auditable, version-controlled configuration

---

## MITRE ATT&CK Coverage

```
Tactic              │ Techniques Covered
────────────────────┼──────────────────────────────────────────
Credential Access   │ T1110, T1110.003, T1110.004, T1111
Initial Access      │ T1078, T1078.002, T1078.003
Persistence         │ T1078
Privilege Escalation│ T1078.003
Defense Evasion     │ T1078, T1090
Command & Control   │ T1090
```

---

## Design Decisions

### Why pandas, not a streaming framework?
For educational clarity and portfolio value. Batch pandas processing is how most
small-to-medium SIEM detection rules actually work in practice (Splunk SPL,
KQL in Sentinel). Streaming (Kafka, Flink) is a v2.x goal.

### Why Streamlit, not a React dashboard?
Streamlit lets a Python developer build an interactive dashboard with zero frontend
code. For security engineers who are not frontend developers, this is the industry
pragmatic choice. Used in real SOC tools like Streamlit-based threat intel dashboards.

### Why JSON alerts, not a database?
For portability and simplicity. The JSON format matches what real SIEMs emit and
can be directly ingested by Splunk, Elastic, or Sentinel. Adding a database is
a v2.0 goal.

### Why configurable weights, not ML?
Interpretability. A security analyst needs to explain to a manager why an alert
fired. "The user scored 90 because brute_force(40) + mfa_bypass(60) = 100" is
explainable. A neural network score of "0.93" is not.
