import pandas as pd

REQUIRED_COLUMNS = ["timestamp", "source_ip", "username", "event_type", "status"]

def load_events(frame: pd.DataFrame) -> pd.DataFrame:
    """Validate and normalize an authentication-event dataframe."""
    missing = [c for c in REQUIRED_COLUMNS if c not in frame.columns]
    if missing:
        raise ValueError(f"Missing required column(s): {', '.join(missing)}")

    events = frame[REQUIRED_COLUMNS].copy()
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce", utc=True)
    if events["timestamp"].isna().any():
        raise ValueError("Some timestamps could not be parsed. Use ISO 8601 timestamps.")
    for col in ["source_ip", "username", "event_type", "status"]:
        events[col] = events[col].astype(str).str.strip()
    events["status"] = events["status"].str.lower()
    events["event_type"] = events["event_type"].str.lower()
    if not events["status"].isin(["success", "failed"]).all():
        raise ValueError("status must contain only 'success' or 'failed'.")
    if (events[["source_ip", "username"]].eq("")).any().any():
        raise ValueError("source_ip and username cannot be empty.")
    events = events.sort_values("timestamp").reset_index(drop=True)
    events["hour"] = events["timestamp"].dt.floor("h")
    return events

def analyze_events(events: pd.DataFrame, threshold: int = 5, window_minutes: int = 10) -> pd.DataFrame:
    """Generate simple, explainable alerts from normalized authentication events."""
    rows = []
    failures = events[events["status"] == "failed"]

    # Rule 1: repeated failures from one IP against one account in a rolling time window.
    for (ip, user), group in failures.groupby(["source_ip", "username"]):
        times = group["timestamp"].sort_values().tolist()
        left = 0
        for right, current in enumerate(times):
            while current - times[left] > pd.Timedelta(minutes=window_minutes):
                left += 1
            count = right - left + 1
            if count == threshold:
                rows.append({
                    "severity": "High",
                    "alert_type": "Repeated failed logins",
                    "source_ip": ip,
                    "username": user,
                    "time": current,
                    "details": f"{count} failed attempts within {window_minutes} minutes"
                })

    # Rule 2: successful login after at least 3 earlier failures for the same IP/account.
    for (ip, user), group in events.groupby(["source_ip", "username"]):
        group = group.sort_values("timestamp")
        recent_failures = []
        for row in group.itertuples():
            if row.status == "failed":
                recent_failures.append(row.timestamp)
                recent_failures = [t for t in recent_failures
                                   if row.timestamp - t <= pd.Timedelta(minutes=30)]
            elif row.status == "success" and len(recent_failures) >= 3:
                rows.append({
                    "severity": "Medium",
                    "alert_type": "Success after repeated failures",
                    "source_ip": ip,
                    "username": user,
                    "time": row.timestamp,
                    "details": f"Successful login after {len(recent_failures)} failures in the prior 30 minutes"
                })
                recent_failures = []

    columns = ["severity", "alert_type", "source_ip", "username", "time", "details"]
    return pd.DataFrame(rows, columns=columns).sort_values("time", ascending=False).reset_index(drop=True)
