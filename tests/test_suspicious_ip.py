"""
test_suspicious_ip.py

Tests for the suspicious IP / high-risk country detector (T1090).
"""

from datetime import datetime

import pandas as pd
import pytest

from detectors.suspicious_ip import detect_suspicious_ip

COLS = ["timestamp", "username", "source_ip", "country", "status",
        "mfa_status", "role", "user_agent"]


def make_df(rows):
    return pd.DataFrame(rows, columns=COLS)


class TestSuspiciousIPDetection:

    def test_flags_login_from_suspicious_country(self):
        """Login from 'North Korea' → should be flagged."""
        base = datetime(2026, 1, 1, 10, 0, 0)
        df = make_df([[base, "alice", "1.1.1.1", "North Korea", "success",
                       "pass", "user", "Chrome"]])
        result = detect_suspicious_ip(df, suspicious_countries=["North Korea"])
        assert not result.empty
        assert result.iloc[0]["country"] == "North Korea"

    def test_no_flag_for_normal_country(self):
        """Login from 'Germany' → safe country, no flag."""
        base = datetime(2026, 1, 1, 10, 0, 0)
        df = make_df([[base, "bob", "2.2.2.2", "Germany", "success",
                       "pass", "user", "Firefox"]])
        result = detect_suspicious_ip(df, suspicious_countries=["North Korea", "Iran"])
        assert result.empty

    def test_flags_multiple_suspicious_countries(self):
        """Logins from Iran and Belarus both flagged."""
        base = datetime(2026, 1, 1, 10, 0, 0)
        rows = [
            [base, "carol", "3.3.3.3", "Iran",    "fail", "fail", "user", "Chrome"],
            [base, "dave",  "4.4.4.4", "Belarus", "success", "pass", "user", "Chrome"],
            [base, "erin",  "5.5.5.5", "Germany", "success", "pass", "user", "Chrome"],
        ]
        df = make_df(rows)
        result = detect_suspicious_ip(df, suspicious_countries=["Iran", "Belarus"])
        assert len(result) == 2
        assert set(result["country"]) == {"Iran", "Belarus"}

    def test_is_successful_column(self):
        """Successful logins from suspicious IPs have is_successful=True."""
        base = datetime(2026, 1, 1, 10, 0, 0)
        rows = [
            [base, "alice", "1.1.1.1", "North Korea", "success", "pass", "user", "Chrome"],
            [base, "bob",   "2.2.2.2", "North Korea", "fail",    "fail", "user", "Firefox"],
        ]
        df = make_df(rows)
        result = detect_suspicious_ip(df, suspicious_countries=["North Korea"])
        successful = result[result["is_successful"] == True]
        failed     = result[result["is_successful"] == False]
        assert len(successful) == 1
        assert len(failed)     == 1

    def test_empty_input(self):
        """Empty DataFrame → empty result."""
        df = make_df([])
        result = detect_suspicious_ip(df)
        assert result.empty

    def test_case_insensitive_match(self):
        """Country matching is case-insensitive."""
        base = datetime(2026, 1, 1, 10, 0, 0)
        df = make_df([[base, "alice", "1.1.1.1", "north korea", "success",
                       "pass", "user", "Chrome"]])
        result = detect_suspicious_ip(df, suspicious_countries=["North Korea"])
        assert not result.empty
