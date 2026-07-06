"""
main.py

Entry point for the Auth Anomaly Detector pipeline.

Pipeline stages:
  1. Load configuration and MITRE ATT&CK mapping
  2. Load authentication logs (CSV)
  3. Run all 11 detectors
  4. Compute weighted risk scores and severity classifications
  5. Generate structured JSON alerts with MITRE IDs and remediation steps
  6. Save alerts to disk

Usage:
    python main.py
    python main.py --config path/to/config.yaml
    python main.py --logs path/to/custom_logs.csv
"""

import argparse
import json
import logging
import sys
from pathlib import Path

import pandas as pd
import yaml

from detectors import (
    detect_brute_force,
    detect_impossible_travel,
    detect_credential_stuffing,
    detect_off_hours,
    detect_new_device,
    detect_password_spraying,
    detect_mfa_bypass,
    detect_privilege_escalation,
    detect_account_takeover,
    detect_suspicious_ip,
    detect_multiple_failed_logins,
)
from engine.alert_generator import generate_alerts, save_alerts

# ── Logging setup ─────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("auth_anomaly_detector")


# ── Config / data loaders ─────────────────────────────────────────────────────

def load_config(path: str = "config.yaml") -> dict:
    """Load YAML configuration file."""
    config_path = Path(path)
    if not config_path.exists():
        logger.error(f"Config file not found: {config_path.resolve()}")
        sys.exit(1)
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def load_mitre_mapping(path: str = "mitre_mapping.json") -> dict:
    """Load MITRE ATT&CK technique mapping."""
    mapping_path = Path(path)
    if not mapping_path.exists():
        logger.error(f"MITRE mapping file not found: {mapping_path.resolve()}")
        sys.exit(1)
    with open(mapping_path, "r") as f:
        return json.load(f)


def load_logs(path: str) -> pd.DataFrame:
    """
    Load and validate the authentication log CSV.

    Parses timestamps automatically and validates that required columns
    are present. Exits with a clear error message if the file is malformed.
    """
    log_path = Path(path)
    if not log_path.exists():
        logger.error(
            f"Log file not found: {log_path.resolve()}\n"
            "Run: python data/generate_logs.py"
        )
        sys.exit(1)

    df = pd.read_csv(log_path, parse_dates=["timestamp"])

    required_columns = {"timestamp", "username", "source_ip", "country", "status"}
    missing = required_columns - set(df.columns)
    if missing:
        logger.error(f"Log file is missing required columns: {missing}")
        sys.exit(1)

    logger.info(f"Loaded {len(df):,} log entries from {log_path}")
    return df


# ── Detector runner ───────────────────────────────────────────────────────────

def run_detectors(df: pd.DataFrame, cfg: dict) -> dict:
    """
    Run all 11 detectors and return a dictionary of results.

    Each detector receives the full DataFrame and its specific config
    parameters. Results are DataFrames of flagged events.
    """
    d_cfg = cfg["detectors"]

    detector_runs = [
        ("brute_force", lambda: detect_brute_force(
            df,
            fail_threshold=d_cfg["brute_force"]["fail_threshold"],
            window_minutes=d_cfg["brute_force"]["window_minutes"],
        )),
        ("impossible_travel", lambda: detect_impossible_travel(
            df,
            max_minutes_between=d_cfg["impossible_travel"]["max_minutes_between"],
        )),
        ("credential_stuffing", lambda: detect_credential_stuffing(
            df,
            distinct_users_threshold=d_cfg["credential_stuffing"]["distinct_users_threshold"],
            window_minutes=d_cfg["credential_stuffing"]["window_minutes"],
        )),
        ("off_hours", lambda: detect_off_hours(
            df,
            start_hour=d_cfg["off_hours"]["start_hour"],
            end_hour=d_cfg["off_hours"]["end_hour"],
        )),
        ("new_device", lambda: (
            detect_new_device(df) if d_cfg["new_device"]["enabled"] else pd.DataFrame()
        )),
        ("password_spraying", lambda: detect_password_spraying(
            df,
            distinct_users_threshold=d_cfg["password_spraying"]["distinct_users_threshold"],
            window_minutes=d_cfg["password_spraying"]["window_minutes"],
            min_attempts_per_user_ratio=d_cfg["password_spraying"]["min_attempts_per_user_ratio"],
        )),
        ("mfa_bypass", lambda: detect_mfa_bypass(
            df,
            mfa_fail_threshold=d_cfg["mfa_bypass"]["mfa_fail_threshold"],
            window_minutes=d_cfg["mfa_bypass"]["window_minutes"],
        )),
        ("privilege_escalation", lambda: detect_privilege_escalation(
            df,
            privileged_roles=tuple(d_cfg["privilege_escalation"]["privileged_roles"]),
            baseline_fraction=d_cfg["privilege_escalation"]["baseline_fraction"],
        )),
        ("account_takeover", lambda: detect_account_takeover(
            df,
            off_hours_start=d_cfg["account_takeover"]["off_hours_start"],
            off_hours_end=d_cfg["account_takeover"]["off_hours_end"],
            lookback_minutes=d_cfg["account_takeover"]["lookback_minutes"],
        )),
        ("suspicious_ip", lambda: detect_suspicious_ip(
            df,
            suspicious_countries=d_cfg["suspicious_ip"]["suspicious_countries"],
        )),
        ("multiple_failed_logins", lambda: detect_multiple_failed_logins(
            df,
            distinct_ip_threshold=d_cfg["multiple_failed_logins"]["distinct_ip_threshold"],
            window_minutes=d_cfg["multiple_failed_logins"]["window_minutes"],
        )),
    ]

    results = {}
    for name, run_fn in detector_runs:
        logger.info(f"  Running detector: {name}")
        try:
            result_df = run_fn()
            results[name] = result_df
            count = len(result_df) if result_df is not None and not result_df.empty else 0
            logger.info(f"    → {count} flagged event(s)")
        except Exception as exc:
            logger.warning(f"    → {name} raised an error: {exc}. Skipping.")
            results[name] = pd.DataFrame()

    return results


# ── Entry point ───────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Auth Anomaly Detector — Authentication Log Analysis Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py\n"
            "  python main.py --config configs/production.yaml\n"
            "  python main.py --logs data/custom_logs.csv\n"
        ),
    )
    parser.add_argument(
        "--config", default="config.yaml",
        help="Path to YAML configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--logs", default=None,
        help="Override log file path from config (optional)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    logger.info("=" * 60)
    logger.info("Auth Anomaly Detector — Starting Pipeline")
    logger.info("=" * 60)

    cfg           = load_config(args.config)
    mitre_mapping = load_mitre_mapping(cfg["paths"].get("mitre_mapping", "mitre_mapping.json"))

    log_path      = args.logs or cfg["paths"]["raw_logs"]
    df            = load_logs(log_path)

    logger.info("Running all 11 detectors...")
    detector_results = run_detectors(df, cfg)

    logger.info("Generating risk-scored alerts...")
    alerts = generate_alerts(
        detector_results,
        weights=cfg["risk_weights"],
        thresholds=cfg["severity_thresholds"],
        mitre_mapping=mitre_mapping,
    )

    output_path = cfg["paths"]["alerts_output"]
    save_alerts(alerts, output_path)

    # ── Summary report ────────────────────────────────────────────────────────
    by_severity = {}
    for alert in alerts:
        sev = alert["severity"]
        by_severity[sev] = by_severity.get(sev, 0) + 1

    logger.info("=" * 60)
    logger.info("PIPELINE COMPLETE — Alert Summary")
    logger.info(f"  Total alerts : {len(alerts)}")
    for sev in ("Critical", "High", "Medium", "Low"):
        count = by_severity.get(sev, 0)
        if count:
            logger.info(f"  {sev:<10}: {count}")
    logger.info(f"  Output file  : {output_path}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
