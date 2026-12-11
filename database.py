"""SQLite persistence helpers for normalized authentication events."""
import sqlite3
import pandas as pd

DB_PATH = "cybershield.db"

def save_events(events: pd.DataFrame, db_path: str = DB_PATH) -> None:
    """Replace the local events table with the currently analyzed dataset."""
    with sqlite3.connect(db_path) as connection:
        events.drop(columns=["hour"], errors="ignore").to_sql(
            "auth_events", connection, if_exists="replace", index=False
        )

def get_status_counts(db_path: str = DB_PATH) -> pd.DataFrame:
    """Example SQL aggregation used by the dashboard."""
    query = """
        SELECT status, COUNT(*) AS events
        FROM auth_events
        GROUP BY status
        ORDER BY events DESC
    """
    with sqlite3.connect(db_path) as connection:
        return pd.read_sql_query(query, connection)
