# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 1.x     | ✅ Active support  |

## Reporting a Vulnerability

**Please do NOT open a public GitHub Issue for security vulnerabilities.**

If you discover a security vulnerability in this project, please report it responsibly:

1. **Email:** `security@satendra-jaiswal.dev` (or open a [GitHub Security Advisory](https://github.com/satendra-jaiswal/auth-anomaly-detector/security/advisories/new))
2. Include a description of the vulnerability, steps to reproduce it, and its potential impact.
3. You will receive an acknowledgement within **48 hours**.
4. We aim to release a fix within **14 days** of confirmed severity.

## Security Design Principles

This project follows these security practices:

- **No secrets in code** — all configuration is in `config.yaml` (never hardcoded)
- **No external network calls** — all analysis is performed locally on your data
- **No data exfiltration** — the tool only reads logs you provide; it writes only to `alerts.json`
- **Input validation** — log files are validated for required columns before processing
- **Principle of least privilege** — runs without elevated system permissions

## Scope

This is a **detection simulation tool** for educational and portfolio purposes.
It processes synthetic log data. It does **not** connect to live systems, databases,
or external APIs unless explicitly configured by the operator.

## Disclaimer

This tool is provided for educational purposes. The detection logic is simplified
for clarity. **Do not use this as your sole security monitoring solution** in a
production environment without proper review by qualified security engineers.
