
"""
Mini SOC - Phase 7.6
Device Management Dashboard.

Read-only dashboard for registered devices,
heartbeat monitoring, source health and statistics.
"""

import sys
import sqlite3

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

import pandas as pd
import plotly.express as px
import streamlit as st


# ==================================================
# PROJECT PATH
# ==================================================

ROOT = Path(__file__).resolve().parents[2]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


# ==================================================
# IMPORT MINI SOC MODULES
# ==================================================

from src.live_monitor import load_config

from src.device_health import (
    get_health_summary
)

from src.source_health import (
    get_source_health,
    get_source_summary
)

from src.device_statistics import (
    get_device_statistics,
    get_statistics_summary,
    format_bytes
)


# ==================================================
# STREAMLIT CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="Mini SOC | Device Management",
    page_icon="🖥️",
    layout="wide"
)

CONFIG_PATH = ROOT / "config.live.local.json"

STATUS_COLORS = {
    "ONLINE": "#22c55e",
    "OFFLINE": "#ef4444",
    "UNKNOWN": "#94a3b8",
    "CLOCK ERROR": "#f59e0b",
    "ACTIVE": "#22c55e",
    "STALE": "#f59e0b",
    "ERROR": "#ef4444",
    "WAITING": "#eab308",
    "DISABLED": "#94a3b8"
}

ALERT_COLORS = {
    "HIGH": "#ef4444",
    "MEDIUM": "#f97316",
    "LOW": "#eab308",
    "OTHER": "#94a3b8"
}


# ==================================================
# HEADER
# ==================================================

st.title("🖥️ MINI SOC | Device Management")

st.caption(
    "Phase 7.6 · Device Monitoring · "
    "Near real-time · UTC timestamps"
)

st.warning(
    "Private live data. "
    "Keep this dashboard on localhost."
)


# ==================================================
# SIDEBAR
# ==================================================

with st.sidebar:

    st.header("Device Monitoring")

    refresh_interval = st.selectbox(
        "Refresh interval",
        [5, 10, 15, 30, 60],
        index=0,
        format_func=lambda value: f"{value} seconds"
    )

    auto_refresh = st.toggle(
        "Automatic refresh",
        value=True
    )

    st.divider()

    st.caption("Heartbeat interval: 15 seconds")
    st.caption("Offline threshold: 90 seconds")
    st.caption("Dataset: Live / private")
    st.caption("Statistics: All history")

    st.divider()

    st.info(
        "Only explicitly registered devices "
        "are displayed."
    )


# ==================================================
# HELPER FUNCTIONS
# ==================================================

def format_number(value):

    return f"{int(value):,}"


def status_badge(status):

    icons = {
        "ONLINE": "🟢",
        "ACTIVE": "🟢",
        "OFFLINE": "🔴",
        "ERROR": "🔴",
        "STALE": "🟠",
        "CLOCK ERROR": "🟠",
        "WAITING": "🟡",
        "UNKNOWN": "⚪",
        "DISABLED": "⚪"
    }

    return f"{icons.get(status, '⚪')} {status}"


def highlight_status(value):

    color = STATUS_COLORS.get(value)

    if color:

        return (
            f"color: {color};"
            "font-weight: bold;"
        )

    return ""


def source_dataframe(sources):

    rows = []

    for source in sources:

        rows.append({
            "Source": source["name"],
            "Device": source["device"],
            "Type": source["kind"],
            "Status": source["status"],
            "Poll Age (s)": source["poll_age"],
            "File Age (s)": source["file_age"],
            "Reason": source["reason"]
        })

    return pd.DataFrame(rows)


# ==================================================
# DATABASE
# ==================================================

def read_dashboard_data():
    """Read a consistent snapshot from SQLite."""

    config = load_config(CONFIG_PATH)

    database = Path(
        config["database"]
    ).expanduser()

    if not database.is_absolute():
        database = ROOT / database

    if not database.is_file():

        raise FileNotFoundError(
            "Live database was not found."
        )

    database_uri = (
        database.resolve().as_uri() + "?mode=ro"
    )

    now = datetime.now(timezone.utc)

    with closing(
        sqlite3.connect(
            database_uri,
            uri=True,
            timeout=10
        )
    ) as db:

        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")

        sources = get_source_health(
            db,
            config,
            now=now
        )

        devices = get_device_statistics(
            db,
            sources,
            now=now
        )

        return devices, sources, now


def read_recent_alerts(device_name, severity):

    config = load_config(CONFIG_PATH)

    database = Path(
        config["database"]
    ).expanduser()

    if not database.is_absolute():
        database = ROOT / database

    database_uri = (
        database.resolve().as_uri() + "?mode=ro"
    )

    sql = """
        SELECT
            e.timestamp AS Time,
            a.rule AS Rule,
            a.severity AS Severity,
            a.title AS Title

        FROM alerts a

        INNER JOIN events e
            ON a.event_id = e.id

        WHERE e.device = ?
          AND (? = 'ALL' OR a.severity = ?)

        ORDER BY
            e.timestamp DESC,
            a.rule

        LIMIT 100
    """

    with closing(
        sqlite3.connect(
            database_uri,
            uri=True,
            timeout=10
        )
    ) as db:

        db.execute("PRAGMA query_only=ON")

        return pd.read_sql_query(
            sql,
            db,
            params=(
                device_name,
                severity,
                severity
            )
        )


# ==================================================
# OVERVIEW
# ==================================================

def render_overview(devices, sources):

    health = get_health_summary(devices)

    stats = get_statistics_summary(devices)

    source_health = get_source_summary(sources)

    st.subheader("📊 Device Overview")

    columns = st.columns(5)

    columns[0].metric(
        "Registered Devices",
        health["total_devices"]
    )

    columns[1].metric(
        "🟢 Online",
        health["online"]
    )

    columns[2].metric(
        "🔴 Offline",
        health["offline"]
    )

    columns[3].metric(
        "⚪ Unknown",
        health["unknown"]
    )

    columns[4].metric(
        "🟠 Clock Errors",
        health["clock_error"]
    )

    columns = st.columns(4)

    columns[0].metric(
        "Total Events",
        format_number(stats["total_events"])
    )

    columns[1].metric(
        "Total Alerts",
        format_number(stats["total_alerts"])
    )

    columns[2].metric(
        "Total Heartbeats",
        format_number(stats["total_heartbeats"])
    )

    columns[3].metric(
        "Active Sources",
        f'{source_health["active"]}/'
        f'{source_health["enabled"]}'
    )

    st.caption(
        "Event and alert totals cover registered devices. "
        "Source totals cover all configured sources."
    )


# ==================================================
# DEVICE INVENTORY
# ==================================================

def render_device_inventory(devices):

    st.subheader("🖥️ Device Inventory")

    rows = []

    for device in devices:

        rows.append({
            "Device ID": device["device_id"],
            "Device": device["device_name"],
            "Type": device["device_type"],
            "OS": device["os_family"],
            "Status": device["status"],
            "Events": device["total_events"],
            "Alerts": device["total_alerts"],
            "Heartbeat Age": device["heartbeat_age_text"],
            "Active Sources": (
                f'{device["active_sources"]}/'
                f'{device["enabled_sources"]}'
            )
        })

    if not rows:

        st.info("No registered devices.")

        return

    df = pd.DataFrame(rows)

    st.dataframe(
        df.style.map(
            highlight_status,
            subset=["Status"]
        ),
        hide_index=True,
        width="stretch"
    )


# ==================================================
# DEVICE DETAILS
# ==================================================

def render_device_details(device):

    st.subheader("🔍 Device Details")

    with st.container(border=True):

        left, right = st.columns([3, 1])

        with left:

            st.markdown(
                f'### {device["device_name"]}'
            )

            st.caption(
                f'{device["device_id"]} · '
                f'{device["device_type"]} · '
                f'{device["os_family"]}'
            )

        with right:

            st.metric(
                "Device Status",
                status_badge(device["status"])
            )

        st.divider()

        columns = st.columns(4)

        columns[0].metric(
            "Events",
            format_number(device["total_events"])
        )

        columns[1].metric(
            "Alerts",
            format_number(device["total_alerts"])
        )

        columns[2].metric(
            "Heartbeats",
            format_number(device["total_heartbeats"])
        )

        columns[3].metric(
            "Heartbeat Age",
            device["heartbeat_age_text"]
        )

        st.write(
            "Last Seen:",
            device["last_seen"] or "N/A"
        )

        st.write(
            "Registered:",
            device["registered_at"]
        )

        age = device["heartbeat_age"]

        if age is not None and age >= 0:

            st.progress(
                min(age / 90, 1.0),
                text=(
                    f"Heartbeat age: {age:.1f}s "
                    "/ 90s threshold"
                )
            )

        if device["status"] == "OFFLINE":

            st.warning(
                "Heartbeat is overdue. "
                "The device or its agent may be unavailable."
            )

        elif device["status"] == "UNKNOWN":

            st.info(
                "No valid heartbeat has been received."
            )

        elif device["status"] == "CLOCK ERROR":

            st.warning(
                "Device timestamp is ahead of the SOC clock."
            )


# ==================================================
# EVENT AND ALERT CHARTS
# ==================================================

def render_charts(device):

    left, right = st.columns(2)

    with left:

        st.subheader("Events by Source")

        event_data = pd.DataFrame([
            {
                "Source": source,
                "Events": count
            }
            for source, count in
            device["events_by_source"].items()
        ])

        if event_data.empty:

            st.info("No events recorded.")

        else:

            figure = px.bar(
                event_data,
                x="Source",
                y="Events",
                color="Source",
                text_auto=True
            )

            figure.update_layout(
                showlegend=False,
                margin=dict(
                    l=10, r=10, t=20, b=10
                )
            )

            st.plotly_chart(
                figure,
                width="stretch"
            )

    with right:

        st.subheader("Alert Severity")

        alert_data = pd.DataFrame([
            {
                "Severity": "HIGH",
                "Count": device["high_alerts"]
            },
            {
                "Severity": "MEDIUM",
                "Count": device["medium_alerts"]
            },
            {
                "Severity": "LOW",
                "Count": device["low_alerts"]
            },
            {
                "Severity": "OTHER",
                "Count": device["other_alerts"]
            }
        ])

        if device["total_alerts"] == 0:

            st.info(
                "No rule matches recorded. "
                "This does not prove the device is secure."
            )

        else:

            figure = px.pie(
                alert_data[
                    alert_data["Count"] > 0
                ],
                names="Severity",
                values="Count",
                color="Severity",
                color_discrete_map=ALERT_COLORS,
                hole=0.55
            )

            figure.update_layout(
                margin=dict(
                    l=10, r=10, t=20, b=10
                )
            )

            st.plotly_chart(
                figure,
                width="stretch"
            )


# ==================================================
# NETWORK METADATA
# ==================================================

def render_network_statistics(device):

    st.subheader("🌐 Network Metadata")

    left, right = st.columns(2)

    left.metric(
        "Suricata Flow Bytes",
        format_bytes(
            device["suricata_flow_bytes"]
        )
    )

    right.metric(
        "Wireshark Frame Bytes",
        format_bytes(
            device["wireshark_frame_bytes"]
        )
    )

    st.caption(
        "These are separate measurements of imported "
        "network metadata. Do not add them together."
    )


# ==================================================
# DEVICE SOURCE HEALTH
# ==================================================

def render_device_sources(device):

    st.subheader("📡 Device Source Health")

    st.metric(
        "Active Sources",
        f'{device["active_sources"]}/'
        f'{device["enabled_sources"]}'
    )

    sources = device["source_details"]

    if not sources:

        st.info(
            "No sources configured for this device."
        )

        return

    df = source_dataframe(sources)

    st.dataframe(
        df.style.map(
            highlight_status,
            subset=["Status"]
        ),
        hide_index=True,
        width="stretch"
    )


# ==================================================
# ALERT TABLE
# ==================================================

def render_alerts(device):

    st.subheader("🚨 Device Security Alerts")

    severity = st.selectbox(
        "Alert severity",
        ["ALL", "HIGH", "MEDIUM", "LOW"],
        key="device_alert_filter"
    )

    try:

        alerts = read_recent_alerts(
            device["device_name"],
            severity
        )

        if alerts.empty:

            st.info("No matching alerts.")

        else:

            st.dataframe(
                alerts,
                hide_index=True,
                width="stretch"
            )

        st.caption(
            "Latest 100 matching rule alerts. "
            "A rule match is not a confirmed incident."
        )

    except (
        sqlite3.Error,
        pd.errors.DatabaseError,
        OSError,
        ValueError,
        KeyError
    ):

        st.error(
            "Unable to read recent alerts."
        )


# ==================================================
# ALL CONFIGURED SOURCES
# ==================================================

def render_all_sources(sources):

    st.subheader("⚙️ All Configured Sources")

    summary = get_source_summary(sources)

    columns = st.columns(6)

    columns[0].metric(
        "Active",
        summary["active"]
    )

    columns[1].metric(
        "Stale",
        summary["stale"]
    )

    columns[2].metric(
        "Error",
        summary["error"]
    )

    columns[3].metric(
        "Waiting",
        summary["waiting"]
    )

    columns[4].metric(
        "Disabled",
        summary["disabled"]
    )

    columns[5].metric(
        "Unknown",
        summary["unknown"]
    )

    if not sources:

        st.info("No configured sources.")

        return

    df = source_dataframe(sources)

    st.dataframe(
        df.style.map(
            highlight_status,
            subset=["Status"]
        ),
        hide_index=True,
        width="stretch"
    )

    st.caption(
        "STALE means a freshness threshold was exceeded. "
        "It does not necessarily mean a process has stopped."
    )


# ==================================================
# AUTO REFRESH DASHBOARD
# ==================================================

@st.fragment(
    run_every=(
        refresh_interval
        if auto_refresh
        else None
    )
)
def render_dashboard():

    st.button(
        "Refresh now",
        key="manual_device_refresh"
    )

    try:

        devices, sources, now = (
            read_dashboard_data()
        )

    except (
        sqlite3.Error,
        ValueError,
        OSError,
        KeyError
    ):

        st.error(
            "Unable to load device information. "
            "Check the live configuration and database."
        )

        return

    st.caption(
        "Last dashboard refresh: "
        + now.strftime("%Y-%m-%d %H:%M:%S UTC")
    )

    render_overview(
        devices,
        sources
    )

    st.divider()

    render_device_inventory(devices)

    st.divider()

    if not devices:

        st.info(
            "Run python -m src.device_manager "
            "to initialize the Device Registry."
        )

        render_all_sources(sources)

        return

    device_map = {
        device["device_id"]: device
        for device in devices
    }

    selected_id = st.selectbox(
        "Select a device",
        options=list(device_map.keys()),
        format_func=lambda device_id: (
            f'{device_map[device_id]["device_name"]}'
            f' ({device_id})'
        ),
        key="selected_soc_device"
    )

    device = device_map[selected_id]

    render_device_details(device)

    st.divider()

    render_charts(device)

    st.divider()

    render_network_statistics(device)

    st.divider()

    render_device_sources(device)

    st.divider()

    render_alerts(device)

    st.divider()

    with st.expander(
        "View all configured sources",
        expanded=False
    ):

        render_all_sources(sources)


# ==================================================
# MAIN
# ==================================================

render_dashboard()

st.divider()

st.caption(
    "Mini SOC · Phase 7.6 · "
    "Local Device Management Dashboard"
)
