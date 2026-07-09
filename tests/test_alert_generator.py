"""
test_alert_generator.py

Tests for alert generation, in particular that alert IDs are derived from
the actual current year rather than a hardcoded value. A hardcoded year
would silently mislabel every alert once the calendar rolls over.
"""

from datetime import datetime, timezone

import pandas as pd

import engine.alert_generator as alert_generator
from engine.alert_generator import generate_alerts


class _FixedDateTime(datetime):
    """A datetime subclass whose .now() always returns a fixed instant."""

    @classmethod
    def now(cls, tz=None):
        return datetime(2031, 3, 14, 12, 0, 0, tzinfo=tz)


def test_alert_id_uses_current_year_not_a_hardcoded_one(monkeypatch):
    """
    Freeze "now" to a year far from whenever this test happens to run
    (2031) and assert the generated alert_id reflects THAT year. If the
    year is hardcoded in the source, this test fails regardless of what
    the real current year is.
    """
    monkeypatch.setattr(alert_generator, "datetime", _FixedDateTime)

    detector_results = {
        "brute_force": pd.DataFrame([{"username": "alice", "source_ip": "1.2.3.4"}]),
    }
    weights = {"brute_force": 40}
    thresholds = {"critical": 80, "high": 50, "medium": 20}
    mitre_mapping = {
        "brute_force": {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "recommended_action": "Lock account.",
        }
    }

    alerts = generate_alerts(detector_results, weights, thresholds, mitre_mapping)

    assert len(alerts) == 1
    assert alerts[0]["alert_id"] == "ALT-2031-00001"
    assert alerts[0]["generated_at"].startswith("2031-03-14")
