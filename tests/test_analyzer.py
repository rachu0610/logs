import pandas as pd
from analyzer import load_events, analyze_events

def sample():
    return pd.DataFrame([
        ["2026-05-01T10:00:00Z", "192.0.2.10", "alex", "login", "failed"],
        ["2026-05-01T10:01:00Z", "192.0.2.10", "alex", "login", "failed"],
        ["2026-05-01T10:02:00Z", "192.0.2.10", "alex", "login", "failed"],
        ["2026-05-01T10:03:00Z", "192.0.2.10", "alex", "login", "failed"],
        ["2026-05-01T10:04:00Z", "192.0.2.10", "alex", "login", "failed"],
        ["2026-05-01T10:05:00Z", "192.0.2.10", "alex", "login", "success"],
    ], columns=["timestamp", "source_ip", "username", "event_type", "status"])

def test_detects_repeated_failures():
    events = load_events(sample())
    alerts = analyze_events(events, threshold=5, window_minutes=10)
    assert "Repeated failed logins" in alerts["alert_type"].tolist()

def test_detects_success_after_failures():
    events = load_events(sample())
    alerts = analyze_events(events)
    assert "Success after repeated failures" in alerts["alert_type"].tolist()

def test_rejects_missing_columns():
    try:
        load_events(pd.DataFrame({"timestamp": []}))
    except ValueError as exc:
        assert "Missing required" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
