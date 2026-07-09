"""
test_account_takeover.py

Tests for the account takeover (ATO) detector.

Key scenarios covered:
  - A login from the user's routine, frequently-used IP during off-hours
    must NOT be flagged (it is a known IP, not "never seen before").
  - A login from a genuinely never-seen-before IP during off-hours, with
    no prior failures, MUST be flagged (Pattern A: clean takeover).
  - A login during normal business hours is never flagged, regardless of IP.
"""

from datetime import datetime, timedelta

import pandas as pd

from detectors.account_takeover import detect_account_takeover


def make_df(rows):
    """Helper: build a DataFrame with the required schema from a list of rows."""
    return pd.DataFrame(
        rows,
        columns=["timestamp", "username", "source_ip", "country", "status"],
    )


class TestKnownIpNotFlagged:
    """Regression test for the 'is_new_ip always True' tautology bug."""

    def test_routine_home_ip_used_offhours_is_not_flagged(self):
        """
        alice has 10 successful daytime logins from her home IP, then one
        more successful login from that SAME IP at 2 AM. Because the IP
        has been used many times before, this must NOT be treated as a
        "never seen before" IP, even though it happens during off-hours.
        """
        base = datetime(2026, 1, 1, 9, 0, 0)
        rows = [
            [base + timedelta(days=i), "alice", "10.0.0.1", "USA", "success"]
            for i in range(10)
        ]
        # Same routine IP, but at 2 AM (off-hours)
        rows.append(
            [base.replace(hour=2) + timedelta(days=11), "alice", "10.0.0.1", "USA", "success"]
        )
        df = make_df(rows)

        result = detect_account_takeover(df, off_hours_start=0, off_hours_end=5)

        assert result.empty, (
            "False positive! A routine, frequently-used IP was flagged as "
            "'never seen before' during off-hours."
        )


class TestGenuineNewIpFlagged:
    """The detector must still catch the real attack pattern."""

    def test_new_ip_offhours_clean_login_is_flagged(self):
        """
        bob always logs in from 10.0.0.2. One night at 2 AM, a successful
        login arrives from a completely different IP (20.0.0.9) with no
        prior failed attempts from that IP. This is the classic "clean
        takeover" pattern and must be flagged.
        """
        base = datetime(2026, 1, 1, 9, 0, 0)
        rows = [
            [base + timedelta(days=i), "bob", "10.0.0.2", "USA", "success"]
            for i in range(5)
        ]
        rows.append(
            [base.replace(hour=2) + timedelta(days=6), "bob", "20.0.0.9", "Russia", "success"]
        )
        df = make_df(rows)

        result = detect_account_takeover(df, off_hours_start=0, off_hours_end=5)

        assert len(result) == 1
        assert result.iloc[0]["username"] == "bob"
        assert result.iloc[0]["source_ip"] == "20.0.0.9"
        assert bool(result.iloc[0]["is_new_ip"]) is True

    def test_new_ip_during_business_hours_is_not_flagged(self):
        """A new IP used at 2 PM (not off-hours) must not be flagged."""
        base = datetime(2026, 1, 1, 9, 0, 0)
        rows = [
            [base + timedelta(days=i), "carol", "10.0.0.3", "USA", "success"]
            for i in range(5)
        ]
        rows.append(
            [base.replace(hour=14) + timedelta(days=6), "carol", "30.0.0.5", "France", "success"]
        )
        df = make_df(rows)

        result = detect_account_takeover(df, off_hours_start=0, off_hours_end=5)

        assert result.empty
