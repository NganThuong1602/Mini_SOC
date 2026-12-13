
"""
Mini SOC - Phase 7.7
Health Alert Center.

Read-only dashboard for operational alerts.
"""

import sys
import sqlite3

from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import streamlit as st


ROOT = Path(__file__).resolve().parents[2]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from src.live_monitor import load_config
from src.health_alerts import database_path


st.set_page_config(
    page_title="Mini SOC | Health Alerts",
    page_icon="🔔",
    layout="wide"
)


CONFIG_PATH = ROOT / "config.live.local.json"

COLORS = {
    "HIGH": "#ef4444",
    "MEDIUM": "#f97316",
    "LOW": "#eab308",
    "OPEN": "#ef4444",
    "RESOLVED": "#22c55e",
    "CLOSED": "#94a3b8"
}


st.title("🔔 MINI SOC | Health Alert Center")

st.caption(
    "Phase 7.7 · Operational alerts · UTC timestamps"
)

st.warning(
    "Private live data. Keep this dashboard on localhost."
)


with st.sidebar:

    st.header("Health Alerts")

    refresh_interval = st.selectbox(
        "Refresh interval",
        [5, 10, 15, 30, 60],
        index=1
    )

    auto_refresh = st.toggle(
        "Automatic refresh",
        value=True
    )

    st.divider()

    state_filter = st.selectbox(
        "Alert state",
        ["ALL", "OPEN", "RESOLVED", "CLOSED"]
    )

    severity_filter = st.selectbox(
        "Severity",
        ["ALL", "HIGH", "MEDIUM", "LOW"]
    )

    target_filter = st.selectbox(
        "Target type",
        ["ALL", "DEVICE", "SOURCE"]
    )

    st.divider()

    st.caption(
        "Health Alert Engine runs independently."
    )


def color_status(value):

    color = COLORS.get(value)

    if color:
        return f"color: {color}; font-weight: bold;"

    return ""


def read_health_alerts():

    config = load_config(CONFIG_PATH)

    database = database_path(config)

    if not database.is_file():

        raise FileNotFoundError(
            "Live database not found."
        )

    uri = database.as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(
            uri,
            uri=True,
            timeout=10
        )
    ) as db:

        db.execute("PRAGMA query_only=ON")

        db.execute("BEGIN")

        table = db.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'health_alerts'
        """).fetchone()

        if table is None:
            return None, None, None

        summary = pd.read_sql_query("""
            SELECT state, COUNT(*) AS count
            FROM health_alerts
            GROUP BY state
        """, db)

        severity = pd.read_sql_query("""
            SELECT severity, COUNT(*) AS count
            FROM health_alerts
            WHERE state = 'OPEN'
            GROUP BY severity
        """, db)

        alerts = pd.read_sql_query("""
            SELECT
                id,
                target_type,
                target_name,
                device_name,
                rule,
                severity,
                title,
                condition,
                state,
                first_seen,
                last_seen,
                closed_at,
                resolution_reason,
                detail
            FROM health_alerts
            WHERE (? = 'ALL' OR state = ?)
              AND (? = 'ALL' OR severity = ?)
              AND (? = 'ALL' OR target_type = ?)
            ORDER BY
                CASE WHEN state = 'OPEN' THEN 0 ELSE 1 END,
                first_seen DESC,
                id DESC
            LIMIT 1000
        """, db, params=(
            state_filter,
            state_filter,
            severity_filter,
            severity_filter,
            target_filter,
            target_filter
        ))

    return summary, severity, alerts


@st.fragment(
    run_every=refresh_interval
    if auto_refresh
    else None
)
def render_dashboard():

    st.button("Refresh now")

    try:

        summary, severity, alerts = (
            read_health_alerts()
        )

    except (
        sqlite3.Error,
        pd.errors.DatabaseError,
        ValueError,
        OSError,
        KeyError
    ):

        st.error(
            "Unable to read health alert data."
        )

        return

    if summary is None:

        st.info(
            "Health Alert Engine has not been initialized. "
            "Run python -m src.health_alerts --once."
        )

        return

    now = datetime.now(timezone.utc)

    st.caption(
        "Last refresh: "
        + now.strftime("%Y-%m-%d %H:%M:%S UTC")
    )

    counts = dict(
        zip(summary["state"], summary["count"])
    )

    severity_counts = dict(
        zip(severity["severity"], severity["count"])
    )

    st.subheader("Health Alert Overview")

    columns = st.columns(4)

    columns[0].metric(
        "Total Health Alerts",
        int(sum(counts.values()))
    )

    columns[1].metric(
        "Open Alerts",
        int(counts.get("OPEN", 0))
    )

    columns[2].metric(
        "Resolved",
        int(counts.get("RESOLVED", 0))
    )

    columns[3].metric(
        "Closed",
        int(counts.get("CLOSED", 0))
    )

    columns = st.columns(3)

    columns[0].metric(
        "High Priority",
        int(severity_counts.get("HIGH", 0))
    )

    columns[1].metric(
        "Medium Priority",
        int(severity_counts.get("MEDIUM", 0))
    )

    columns[2].metric(
        "Low Priority",
        int(severity_counts.get("LOW", 0))
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Alert Lifecycle")

        if summary.empty:

            st.info("No health alerts recorded.")

        else:

            figure = px.pie(
                summary,
                names="state",
                values="count",
                color="state",
                color_discrete_map=COLORS,
                hole=0.55
            )

            st.plotly_chart(
                figure,
                width="stretch"
            )

    with right:

        st.subheader("Open Alert Severity")

        if severity.empty:

            st.success("No open health alerts recorded.")

        else:

            figure = px.bar(
                severity,
                x="severity",
                y="count",
                color="severity",
                color_discrete_map=COLORS,
                text_auto=True
            )

            figure.update_layout(
                showlegend=False
            )

            st.plotly_chart(
                figure,
                width="stretch"
            )

    st.divider()

    st.subheader("Health Alert History")

    if alerts.empty:

        st.info("No matching alerts.")

        return

    table = alerts[[
        "id",
        "target_type",
        "target_name",
        "severity",
        "rule",
        "condition",
        "state",
        "first_seen",
        "last_seen"
    ]].rename(columns={
        "id": "ID",
        "target_type": "Type",
        "target_name": "Target",
        "severity": "Severity",
        "rule": "Rule",
        "condition": "Condition",
        "state": "State",
        "first_seen": "First Seen",
        "last_seen": "Last Seen"
    })

    st.dataframe(
        table.style.map(
            color_status,
            subset=["Severity", "State"]
        ),
        hide_index=True,
        width="stretch"
    )

    st.caption(
        "Latest 1,000 matching health alerts. "
        "Health alerts are separate from security alerts."
    )

    st.divider()

    st.subheader("Alert Details")

    options = alerts["id"].tolist()

    selected_id = st.selectbox(
        "Select Alert ID",
        options,
        format_func=lambda value: f"HEALTH-{value:06d}"
    )

    alert = alerts.loc[
        alerts["id"] == selected_id
    ].iloc[0]

    with st.container(border=True):

        st.markdown(
            f'### HEALTH-{selected_id:06d}'
        )

        columns = st.columns(3)

        columns[0].metric(
            "Severity",
            alert["severity"]
        )

        columns[1].metric(
            "State",
            alert["state"]
        )

        columns[2].metric(
            "Condition",
            alert["condition"]
        )

        st.text(f'Rule: {alert["rule"]}')
        st.text(f'Target: {alert["target_name"]}')
        st.text(f'Device: {alert["device_name"]}')
        st.text(f'Title: {alert["title"]}')
        st.text(f'Detail: {alert["detail"]}')

        st.divider()

        st.write("First Seen:", alert["first_seen"])
        st.write("Last Seen:", alert["last_seen"])

        st.write(
            "Closed At:",
            alert["closed_at"]
            if pd.notna(alert["closed_at"])
            else "N/A"
        )

        st.write(
            "Resolution:",
            alert["resolution_reason"]
            if pd.notna(alert["resolution_reason"])
            else "N/A"
        )


render_dashboard()

st.divider()

st.caption(
    "Mini SOC · Health Alert Center · "
    "Operational monitoring, not confirmed attacks."
)
