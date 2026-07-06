# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] — 2026-07-06

### 🎉 Initial Production Release

#### Added
- **11 detection modules** covering the full attack spectrum:
  - `brute_force` — T1110: Repeated failed logins (single user, single IP)
  - `impossible_travel` — T1078: Country-hopping logins within minutes
  - `credential_stuffing` — T1110.004: One IP targeting many accounts
  - `off_hours` — T1078: Successful logins during 12 AM–5 AM window
  - `new_device` — T1078.002: First-ever (username, IP) combination
  - `password_spraying` — T1110.003: One password against many accounts
  - `mfa_bypass` — T1111: MFA fatigue and MFA-not-enforced patterns
  - `privilege_escalation` — T1078.003: Admin login from new IP
  - `account_takeover` — T1078: Composite off-hours + new IP + clean login
  - `suspicious_ip` — T1090: Logins from threat-intel flagged countries
  - `multiple_failed_logins` — T1110: Distributed botnet-style attacks
- **Weighted risk scoring engine** (0–100) with configurable weights
- **MITRE ATT&CK mapping** for all 11 detectors with technique IDs and URLs
- **Structured JSON alert output** with recommended remediation actions
- **Streamlit SOC dashboard** with real-time metrics and filterable table
- **Synthetic log generator** with 8-column schema + 10 injected attack types
- **Full test suite** — 30+ tests across all detectors
- **GitHub Actions CI** — automated test pipeline on every push
- **Docker support** — one-command deployment via `docker-compose up`
- **pyproject.toml** — modern Python packaging standard
- **Makefile** — developer-friendly one-command tasks

#### Security
- Cross-midnight off-hours window bug fixed (OR logic for wrap-around ranges)
- MFA bypass noise reduced with 80% historical MFA rate threshold
- False positive impossible-travel rate reduced from 1% to 0.1% in data generator
- Hardcoded relative paths replaced with `pathlib` absolute paths

---

## [Unreleased]

### Planned
- Real log format ingest (Windows Event Logs, Linux auth.log, AWS CloudTrail)
- Sigma rule export for direct SIEM import
- Email / Slack alert notifications for Critical severity
- Interactive threshold tuning UI in dashboard
- GeoIP database integration for real country resolution
- REST API endpoint for log submission
