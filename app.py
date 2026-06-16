import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

from utils.db import init_db
from analyzer import ingest_logs, run_detectors, get_stats, get_all_alerts, get_all_events

# ── Page config ───────────────────────────────────────────────
st.set_page_config(
    page_title="LogSentinel — SIEM Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── Custom CSS ────────────────────────────────────────────────
st.markdown("""
<style>
  .metric-card {
    background: #1a1a2e; color: white;
    border-radius: 10px; padding: 16px;
    text-align: center;
  }
  .alert-high   { border-left: 4px solid #e74c3c; padding-left: 8px; }
  .alert-medium { border-left: 4px solid #f39c12; padding-left: 8px; }
  .alert-low    { border-left: 4px solid #2ecc71; padding-left: 8px; }
  .stDataFrame { font-size: 13px; }
</style>
""", unsafe_allow_html=True)

# ── Init DB ───────────────────────────────────────────────────
init_db()

# ── Sidebar ───────────────────────────────────────────────────
with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/security-checked.png", width=60)
    st.title("LogSentinel")
    st.caption("SIEM Log Analysis Tool")
    st.divider()

    st.subheader("⚙️ Controls")
    if st.button("🔄 Re-analyze Logs", use_container_width=True, type="primary"):
        with st.spinner("Ingesting and analyzing logs..."):
            ingest_logs()
            run_detectors()
        st.success("Analysis complete!")
        st.rerun()

    st.divider()
    st.subheader("🎛️ Filters")
    sev_filter = st.multiselect(
        "Alert Severity",
        ["HIGH", "MEDIUM", "LOW"],
        default=["HIGH", "MEDIUM", "LOW"]
    )
    type_filter = st.multiselect(
        "Alert Type",
        ["brute_force", "port_scan", "priv_esc", "anomaly"],
        default=["brute_force", "port_scan", "priv_esc", "anomaly"]
    )

    st.divider()
    st.caption(f"Last updated: {datetime.now().strftime('%H:%M:%S')}")


    st.divider()
    st.subheader("🔄 Live Mode")
    auto_refresh = st.toggle("Auto-refresh dashboard", value=False)
    refresh_rate = st.slider("Refresh every (seconds)", 3, 30, 5)
    if auto_refresh:
        st.caption(f"⚡ Refreshing every {refresh_rate}s")

# ── Load data ─────────────────────────────────────────────────
stats  = get_stats()
alerts = get_all_alerts()
events = get_all_events()

# ── Header ────────────────────────────────────────────────────
st.title("🛡️ LogSentinel — SIEM Dashboard")
st.caption("Real-time log analysis | Brute force · Port scan · Privilege escalation · Anomaly detection")
st.divider()

# ── KPI Row ───────────────────────────────────────────────────
k1, k2, k3, k4, k5 = st.columns(5)

with k1:
    st.metric("📋 Total Events",   stats["total_events"])
with k2:
    st.metric("🚨 Total Alerts",   stats["total_alerts"])
with k3:
    delta = f"+{stats['high_alerts']} critical" if stats["high_alerts"] else None
    st.metric("🔴 HIGH Severity",  stats["high_alerts"], delta=delta,
              delta_color="inverse")
with k4:
    med = sum(1 for a in alerts if a["severity"] == "MEDIUM")
    st.metric("🟡 MEDIUM Severity", med)
with k5:
    low = sum(1 for a in alerts if a["severity"] == "LOW")
    st.metric("🟢 LOW Severity",   low)

st.divider()

# ── Charts Row ────────────────────────────────────────────────
col1, col2, col3 = st.columns([2, 1, 1])

with col1:
    st.subheader("📈 Event Timeline")
    if stats["timeline"]:
        df_tl = pd.DataFrame(stats["timeline"])
        df_tl.columns = ["Time", "Events"]
        fig = px.area(
            df_tl, x="Time", y="Events",
            color_discrete_sequence=["#1a5fb4"],
            template="plotly_dark"
        )
        fig.update_layout(
            margin=dict(l=0, r=0, t=10, b=0),
            height=220,
            xaxis_title="", yaxis_title="Events",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0.05)"
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No timeline data — click Re-analyze Logs")

with col2:
    st.subheader("📂 Events by Type")
    if stats["events_by_type"]:
        df_et = pd.DataFrame(stats["events_by_type"])
        df_et.columns = ["Type", "Count"]
        fig2 = px.pie(
            df_et, names="Type", values="Count",
            color_discrete_sequence=px.colors.sequential.Blues_r,
            template="plotly_dark", hole=0.4
        )
        fig2.update_layout(
            margin=dict(l=0, r=0, t=10, b=0), height=220,
            paper_bgcolor="rgba(0,0,0,0)",
            showlegend=True,
            legend=dict(font=dict(size=11))
        )
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("No data yet")

with col3:
    st.subheader("🚨 Alerts by Type")
    if stats["alerts_by_type"]:
        df_at = pd.DataFrame(stats["alerts_by_type"])
        df_at.columns = ["Type", "Count"]
        color_map = {
            "brute_force": "#e74c3c",
            "port_scan":   "#e67e22",
            "priv_esc":    "#9b59b6",
            "anomaly":     "#3498db"
        }
        fig3 = px.bar(
            df_at, x="Count", y="Type", orientation="h",
            color="Type", color_discrete_map=color_map,
            template="plotly_dark"
        )
        fig3.update_layout(
            margin=dict(l=0, r=0, t=10, b=0), height=220,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0.05)",
            showlegend=False, xaxis_title="", yaxis_title=""
        )
        st.plotly_chart(fig3, use_container_width=True)
    else:
        st.info("No alerts yet")

st.divider()

# ── Top attacker IPs ─────────────────────────────────────────
col4, col5 = st.columns([1, 2])

with col4:
    st.subheader("🌍 Top Attacker IPs")
    if stats["top_ips"]:
        df_ip = pd.DataFrame(stats["top_ips"])
        df_ip.columns = ["IP Address", "Failed Logins"]
        df_ip = df_ip.sort_values("Failed Logins", ascending=False)
        fig4 = px.bar(
            df_ip, x="Failed Logins", y="IP Address",
            orientation="h",
            color="Failed Logins",
            color_continuous_scale="Reds",
            template="plotly_dark"
        )
        fig4.update_layout(
            margin=dict(l=0, r=0, t=10, b=0), height=260,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0.05)",
            coloraxis_showscale=False,
            yaxis_title="", xaxis_title="Failed Logins"
        )
        st.plotly_chart(fig4, use_container_width=True)
    else:
        st.info("No attacker IPs found")

with col5:
    st.subheader("🚨 Active Alerts")

    # Apply sidebar filters
    filtered = [
        a for a in alerts
        if a["severity"] in sev_filter
        and a["alert_type"] in type_filter
    ]

    if filtered:
        SEV_COLORS = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}
        TYPE_LABELS = {
            "brute_force": "🔨 Brute Force",
            "port_scan":   "🔍 Port Scan",
            "priv_esc":    "⬆️ Priv Esc",
            "anomaly":     "👁️ Anomaly"
        }
        for alert in filtered[:15]:
            sev_icon  = SEV_COLORS.get(alert["severity"], "⚪")
            type_icon = TYPE_LABELS.get(alert["alert_type"], alert["alert_type"])
            ts = alert.get("timestamp", "")[:16]
            with st.container():
                st.markdown(
                    f"{sev_icon} **{type_icon}** &nbsp;|&nbsp; "
                    f"`{alert['source_ip']}` &nbsp;|&nbsp; "
                    f"*{ts}*  \n"
                    f"{alert['description']}",
                    unsafe_allow_html=True
                )
                st.markdown("---")
    else:
        st.success("✅ No alerts match current filters")

st.divider()

# ── Raw log events table ──────────────────────────────────────
st.subheader("📋 Raw Log Events (last 500)")
tab1, tab2 = st.tabs(["All Events", "Alerts Table"])

with tab1:
    if events:
        df_ev = pd.DataFrame(events)[
            ["timestamp", "log_type", "source_ip", "user", "action"]
        ]
        df_ev.columns = ["Timestamp", "Type", "Source IP", "User", "Action"]

        # Color code by action
        def highlight_row(row):
            if "failed" in str(row["Action"]).lower():
                return ["background-color: #2d1515"] * len(row)
            elif "sudo" in str(row["Action"]).lower():
                return ["background-color: #1a1a2d"] * len(row)
            return [""] * len(row)

        st.dataframe(
            df_ev.style.apply(highlight_row, axis=1),
            use_container_width=True, height=300
        )
    else:
        st.info("No events ingested yet — click Re-analyze Logs in the sidebar")

with tab2:
    if alerts:
        df_al = pd.DataFrame(alerts)[
            ["timestamp", "alert_type", "severity", "source_ip", "description"]
        ]
        df_al.columns = ["Timestamp", "Type", "Severity", "Source IP", "Description"]

        def color_severity(val):
            if val == "HIGH":
                return "color: #e74c3c; font-weight: bold"
            elif val == "MEDIUM":
                return "color: #f39c12; font-weight: bold"
            return "color: #2ecc71"

        st.dataframe(
            df_al.style.map(color_severity, subset=["Severity"]),
            use_container_width=True, height=300
        )
    else:
        st.info("No alerts yet")

# ── Auto-refresh ─────────────────────────────────────────────
if auto_refresh:
    import time as _time
    _time.sleep(refresh_rate)
    st.rerun()

    
# ── Footer ────────────────────────────────────────────────────
st.divider()
st.caption(
    "LogSentinel | Detects: Brute Force · Port Scan · "
    "Privilege Escalation · Off-hours Logins · System Anomalies"
)