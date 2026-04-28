# Security Log Anomaly Detection Pipeline

Production-style Python project for large-scale network flow anomaly detection inspired by CICIDS2017.

## Features
- Synthetic generation or CSV ingestion of 2.8M+ flow records with realistic class imbalance
- 30+ raw network-flow features plus engineered behavioral features
- Dual-model detection with XGBoost + Isolation Forest
- Ensemble alerting with SIGMA-style rule mapping and MITRE ATT&CK metadata
- AWS integration stubs for S3, CloudWatch, and Lambda
- Dark-themed dashboard for simulated live monitoring
- JSON exports: `metrics.json` and `alert_summary.json`

## Architecture

The pipeline is designed as a modular security analytics system that moves from raw flow data to prioritized incident alerts and dashboard-ready outputs.

### 1. Data source layer
The system starts with either:
- **synthetic flow generation** that mimics CICIDS2017-style traffic patterns and attack imbalance, or
- **CSV ingestion** of pre-existing network flow logs.

Each log record contains network-level attributes such as packet counts, byte counts, durations, inter-arrival timing, TCP flag counts, ports, protocol, packet length statistics, and window sizes.

### 2. Feature engineering layer
Raw flow records are transformed into a model-ready feature set.  
This stage adds derived behavioral indicators such as:
- forward/backward **byte ratio**
- forward/backward **packet ratio**
- **flag density**
- **burst score**
- **packet size entropy**
- **size asymmetry**

These features help separate benign traffic from attack behavior more effectively than raw counters alone.

### 3. Detection layer
Two models run in parallel:

- **XGBoost classifier** performs supervised multi-class classification across benign traffic and the 14 attack categories.
- **Isolation Forest** performs unsupervised anomaly detection to identify statistically unusual flows that may represent novel or zero-day attack patterns.

The outputs are combined in an **ensemble decision layer**, where a flow is flagged if either:
- the classifier predicts a malicious class, or
- the anomaly detector marks the flow as suspicious.

This provides both known-attack classification and broader anomaly coverage.

### 4. Alert enrichment layer
Detected malicious or suspicious flows are passed into a **SIGMA-style rule engine**.

This layer:
- maps each attack type to a **rule ID**
- assigns **severity** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
- attaches **MITRE ATT&CK tactic and technique IDs**
- computes a **numeric risk score**
- boosts risk when the flow is also flagged by Isolation Forest

The result is a prioritized alert stream for analyst triage.

### 5. Output and monitoring layer
The pipeline exports:
- `metrics.json` for model evaluation results
- `alert_summary.json` for alert counts and top-risk alerts
- dashboard-ready datasets for visualization

It also supports AWS-oriented integration points:
- **S3 ingestion** for raw log files
- **S3 export** for alert JSON output
- **CloudWatch metrics** for monitoring precision, recall, and F1
- **Lambda hooks** for near-real-time inference on streaming logs

### 6. Presentation layer
A dark-themed monitoring dashboard reads the exported outputs and simulates a live SOC-style view with:
- live alert feed
- severity breakdown
- attack category distribution
- model comparison
- risk score timeline
- MITRE ATT&CK tactic breakdown

## End-to-end flow

```text
Raw Logs / Synthetic Data
        |
        v
Data Ingestion & Validation
        |
        v
Feature Engineering
        |
        v
+---------------------------+
|  XGBoost Classification   |
|  Isolation Forest         |
+---------------------------+
        |
        v
Ensemble Detection Decision
        |
        v
SIGMA Rule Mapping + MITRE ATT&CK Enrichment
        |
        v
Risk Scoring & Alert Prioritization
        |
        +----------------------+
        |                      |
        v                      v
 metrics.json          alert_summary.json
        |                      |
        +----------+-----------+
                   |
                   v
        Dashboard + AWS Export/Monitoring