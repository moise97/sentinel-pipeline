"""
dashboard.py — the ANALYST VIEW: an interactive dashboard that reads
from the FastAPI service built in Phase 3.

This is the layer a SOC manager, a Tier 1 analyst, or an executive
would actually look at every morning. It does NOT touch the database
directly — it goes through the API, exactly like any real downstream
consumer would. That separation is the whole point of building an API:
the dashboard is just one client among many.

Run it (with the API server running in another terminal):
    streamlit run sentinel/dashboard.py

Design decisions worth being able to defend in an interview:

  READS THE API, NOT THE DB — the dashboard has no idea SQLite exists.
  If tomorrow I swap SQLite for Postgres, the dashboard doesn't change.

  CACHED FETCHES — @st.cache_data(ttl=30) means Streamlit calls the API
  at most every 30 seconds even if the user clicks around, saving
  round trips.

  GRACEFUL WHEN THE API IS DOWN — no crash, just a red banner.
"""

import os

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

API_BASE = os.environ.get("SENTINEL_API", "http://127.0.0.1:8000")
SEVERITY_COLORS = {"critical": "#c62828", "high": "#ef6c00",
                   "medium": "#f9a825", "low": "#2e7d32"}


@st.cache_data(ttl=30)
def api_get(path: str):
    """Fetch a JSON endpoint with a friendly error if the API is down."""
    try:
        r = requests.get(f"{API_BASE}{path}", timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        st.error(f"API unreachable at {API_BASE} — is the server running?  ({exc})")
        return None


st.set_page_config(page_title="Sentinel Pipeline", page_icon="🛡️", layout="wide")
st.title("🛡️ Sentinel Pipeline — SOC Dashboard")
st.caption(f"Live data from `{API_BASE}` — refreshes every 30 seconds")

stats = api_get("/stats")
if not stats:
    st.stop()

# ---- header tiles: the numbers a manager glances at first ----------------
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total events", f"{stats['total_events']:,}")
col2.metric("Incidents", stats["total_incidents"])
col3.metric("Critical", stats["incidents_by_severity"].get("critical", 0))
col4.metric("High", stats["incidents_by_severity"].get("high", 0))

st.divider()

# ---- two-column layout: charts on the left, hit list on the right --------
left, right = st.columns([3, 2])

with left:
    st.subheader("Incidents by severity")
    sev_df = pd.DataFrame(
        [{"severity": s, "count": n}
         for s, n in stats["incidents_by_severity"].items()]
    )
    if not sev_df.empty:
        fig = px.bar(sev_df, x="severity", y="count", color="severity",
                     color_discrete_map=SEVERITY_COLORS,
                     category_orders={"severity": ["critical", "high", "medium", "low"]})
        fig.update_layout(showlegend=False, height=320)
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Events by type")
    type_df = pd.DataFrame(
        [{"event_type": t, "count": n}
         for t, n in stats["events_by_type"].items()]
    )
    if not type_df.empty:
        fig2 = px.pie(type_df, names="event_type", values="count", hole=0.5)
        fig2.update_layout(height=320)
        st.plotly_chart(fig2, use_container_width=True)

with right:
    st.subheader("Top attackers")
    ta = api_get("/top-attackers?limit=10")
    if ta and ta["top_attackers"]:
        df = pd.DataFrame(ta["top_attackers"])
        st.dataframe(df[["source_ip", "failed_attempts", "users_targeted"]],
                     hide_index=True, use_container_width=True)
    else:
        st.info("No attacker data yet — run `analyze` on a log file first.")

st.divider()

# ---- incident queue: the analyst's actual work list ----------------------
st.subheader("Incident queue")

severity_filter = st.selectbox(
    "Filter by severity",
    ["all", "critical", "high", "medium", "low"],
    index=0,
)
q = "" if severity_filter == "all" else f"?severity={severity_filter}"
data = api_get(f"/incidents{q}")

if data and data["count"]:
    for inc in data["incidents"]:
        color = SEVERITY_COLORS.get(inc["severity"], "#666")
        with st.expander(
            f"#{inc['id']}  [{inc['severity'].upper()}]  {inc['rule_name']}  —  {inc['source_ip']}"
        ):
            st.markdown(
                f"<span style='background:{color};color:white;padding:2px 8px;"
                f"border-radius:4px;font-size:12px'>{inc['severity'].upper()}"
                f"</span>", unsafe_allow_html=True)
            st.write(inc["summary"])
            c1, c2, c3 = st.columns(3)
            c1.metric("Events", inc["event_count"])
            c2.metric("First seen", inc["first_seen"].split("T")[1])
            c3.metric("Last seen", inc["last_seen"].split("T")[1])
            detail = api_get(f"/incidents/{inc['id']}")
            if detail and detail["evidence"]:
                st.markdown("**Supporting evidence**")
                ev_df = pd.DataFrame(detail["evidence"])[
                    ["timestamp", "event_type", "user"]]
                st.dataframe(ev_df, hide_index=True, use_container_width=True)
else:
    st.success("Queue is clear — no incidents matching that filter.")

st.caption("Sentinel Pipeline · github.com/moise97/sentinel-pipeline")
