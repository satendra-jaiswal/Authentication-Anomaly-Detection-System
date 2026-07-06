"""
test_multiple_failed_logins.py

Tests for the distributed failed login detector (T1110).

Scenario: same user targeted by fails from many different IPs
(botnet / proxy rotation attack).
"""

from datetime import datetime, timedelta

import pandas as pd
import pytest

from detectors.multiple_failed_logins import detect_multiple_failed_logins

COLS = ["timestamp", "username", "source_ip", "country", "status"]


def make_df(rows):
    return pd.DataFrame(rows, columns=COLS)


class TestMultipleFailedLogins:

    def test_detects_distributed_attack(self):
        """Same user fails from 4 different IPs in 30 min → flagged."""
        base = datetime(2026, 1, 1, 12, 0, 0)
        rows = [
            [base + timedelta(minutes=i * 5), "alice", f"10.0.0.{i}", "USA", "fail"]
            for i in range(4)
        ]
        df = make_df(rows)
        result = detect_multiple_failed_logins(df, distinct_ip_threshold=3, window_minutes=60)
        assert not result.empty
        assert result.iloc[0]["username"] == "alice"
        assert result.iloc[0]["distinct_fail_ips"] >= 3

    def test_no_flag_for_single_ip_brute_force(self):
        """Many fails from ONE IP → brute force, not distributed. No flag here."""
        base = datetime(2026, 1, 1, 12, 0, 0)
        rows = [
            [base + timedelta(minutes=i), "bob", "192.168.1.1", "Germany", "fail"]
            for i in range(10)
        ]
        df = make_df(rows)
        result = detect_multiple_failed_logins(df, distinct_ip_threshold=3)
        assert result.empty

    def test_no_flag_below_ip_threshold(self):
        """Only 2 distinct IPs (below threshold of 3) → no flag."""
        base = datetime(2026, 1, 1, 12, 0, 0)
        rows = [
            [base,                         "carol", "10.0.0.1", "India", "fail"],
            [base + timedelta(minutes=10), "carol", "10.0.0.2", "India", "fail"],
        ]
        df = make_df(rows)
        result = detect_multiple_failed_logins(df, distinct_ip_threshold=3)
        assert result.empty

    def test_success_events_not_counted(self):
        """Successful logins should not count toward the fail-IP threshold."""
        base = datetime(2026, 1, 1, 12, 0, 0)
        rows = [
            [base,                         "dave", "10.0.0.1", "USA", "success"],
            [base + timedelta(minutes=1),  "dave", "10.0.0.2", "USA", "success"],
            [base + timedelta(minutes=2),  "dave", "10.0.0.3", "USA", "success"],
            [base + timedelta(minutes=3),  "dave", "10.0.0.4", "USA", "success"],
        ]
        df = make_df(rows)
        result = detect_multiple_failed_logins(df, distinct_ip_threshold=3)
        assert result.empty  # successes don't trigger this detector

    def test_attacking_ips_list_in_output(self):
        """Output should include the list of attacking IPs."""
        base = datetime(2026, 1, 1, 12, 0, 0)
        attacking_ips = ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]
        rows = [
            [base + timedelta(minutes=i * 5), "erin", ip, "Russia", "fail"]
            for i, ip in enumerate(attacking_ips)
        ]
        df = make_df(rows)
        result = detect_multiple_failed_logins(df, distinct_ip_threshold=3)
        assert not result.empty
        assert "attacking_ips" in result.columns
        assert len(result.iloc[0]["attacking_ips"]) >= 3
