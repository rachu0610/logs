import io
import pandas as pd
import streamlit as st
import plotly.express as px
from analyzer import analyze_events, load_events, REQUIRED_COLUMNS
from database import save_events, get_status_counts

st.set_page_config(page_title="CyberShield | Security Log Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ CyberShield")
st.caption("Security Log Analyzer & Threat Detection Dashboard")
st.markdown("Analyze authentication events, identify suspicious patterns, and export alerts. "
            "The included dataset is synthetic and intended for learning.")

with st.sidebar:
    st.header("Data source")
    uploaded = st.file_uploader("Upload an authentication CSV", type=["csv"])
    st.divider()
    threshold = st.slider("Failed attempts alert threshold", min_value=3, max_value=15, value=5)
    window = st.slider("Detection window (minutes)", min_value=1, max_value=60, value=10)
    st.caption("Rules are configurable heuristics, not proof of compromise.")

try:
    if uploaded:
        raw = pd.read_csv(uploaded)
        events = load_events(raw)
        source_label = uploaded.name
    else:
        events = load_events(pd.read_csv("data/sample_auth_logs.csv"))
        source_label = "Built-in synthetic sample"
except Exception as exc:
    st.error(f"Could not read the data: {exc}")
    st.info("Required CSV columns: " + ", ".join(REQUIRED_COLUMNS))
    st.stop()

save_events(events)
alerts = analyze_events(events, threshold=threshold, window_minutes=window)

st.caption(f"Data source: **{source_label}** · {len(events):,} events analyzed")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total events", f"{len(events):,}")
c2.metric("Failed logins", f"{(events['status'] == 'failed').sum():,}")
c3.metric("Unique source IPs", f"{events['source_ip'].nunique():,}")
c4.metric("Alerts generated", f"{len(alerts):,}")

st.subheader("Authentication activity")
by_status = events.groupby(["hour", "status"]).size().reset_index(name="events")
fig = px.line(by_status, x="hour", y="events", color="status", markers=True,
              title="Events over time", labels={"hour": "Time", "events": "Event count"})
st.plotly_chart(fig, use_container_width=True)

left, right = st.columns(2)
with left:
    ip_counts = events[events.status == "failed"].groupby("source_ip").size().nlargest(10).reset_index(name="failed_attempts")
    st.subheader("Top IPs by failed attempts")
    if len(ip_counts):
        st.plotly_chart(px.bar(ip_counts, x="source_ip", y="failed_attempts"), use_container_width=True)
    else:
        st.info("No failed logins in this dataset.")
with right:
    st.subheader("Event status distribution")
    status_counts = get_status_counts()
    st.plotly_chart(px.pie(status_counts, names="status", values="events", hole=0.45), use_container_width=True)

st.subheader("Detection alerts")
if alerts.empty:
    st.success("No alerts matched the current detection rules.")
else:
    st.dataframe(alerts, use_container_width=True, hide_index=True)
    csv_bytes = alerts.to_csv(index=False).encode("utf-8")
    st.download_button("⬇️ Download alerts CSV", csv_bytes, "cybershield_alerts.csv", "text/csv")

with st.expander("View normalized events"):
    st.dataframe(events.drop(columns=["hour"]), use_container_width=True, hide_index=True)

st.caption("Educational tool only. Validate alerts with additional context before taking action.")
