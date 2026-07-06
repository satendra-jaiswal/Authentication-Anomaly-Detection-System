import pandas as pd
from datetime import datetime, timedelta

from detectors.brute_force import detect_brute_force


def make_df(rows):
    return pd.DataFrame(rows, columns=["timestamp", "username", "source_ip", "country", "status"])


def test_detects_brute_force_burst():
    start = datetime(2026, 1, 1, 3, 0, 0)
    rows = [
        [start + timedelta(seconds=i * 10), "bob", "1.2.3.4", "Russia", "fail"]
        for i in range(6)
    ]
    df = make_df(rows)
    result = detect_brute_force(df, fail_threshold=5, window_minutes=5)
    assert not result.empty
    assert result.iloc[0]["username"] == "bob"
    assert result.iloc[0]["fail_count"] >= 5


def test_no_false_positive_on_normal_activity():
    start = datetime(2026, 1, 1, 9, 0, 0)
    rows = [
        [start + timedelta(hours=i), "alice", "5.6.7.8", "USA", "fail"]
        for i in range(3)
    ]
    df = make_df(rows)
    result = detect_brute_force(df, fail_threshold=5, window_minutes=5)
    assert result.empty
