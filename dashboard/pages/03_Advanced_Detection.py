
"""Mini SOC - Advanced Detection Dashboard."""

import os
import sys
import sqlite3

from pathlib import Path
from contextlib import closing
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone


# ==========================================================
# PROJECT PATH
# ==========================================================

ROOT = Path(__file__).resolve().parents[2]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import pandas as pd
import plotly.express as px
import streamlit as st


# ==========================================================
# IMPORT PHASE 8 MODULES
# ==========================================================

from src.detection_registry import load_rules

from src.risk_scoring import (
    DEFAULT_DATABASE,
    DEFAULT_CORRELATION,
    get_risk_report,
    open_readonly,
)

from src.attack_mapping import get_attack_report

from src.alert_review import (
    DEFAULT_REVIEWS,
    STATUSES,
    initialize_store,
    record_review,
    load_review_report,
    get_history,
    select_alert,
    validate_review_path,
)


# ==========================================================
# PAGE CONFIGURATION
# ==========================================================

st.set_page_config(
    page_title="Advanced Detection | Mini SOC",
    page_icon="🛡️",
    layout="wide",
)


# ==========================================================
# CONSTANTS
# ==========================================================

SEVERITY_COLORS = {
    "LOW": "#22c55e",
    "MEDIUM": "#f59e0b",
    "HIGH": "#ef4444",
    "UNKNOWN": "#64748b",
}

RISK_COLORS = {
    "NO FINDINGS": "#64748b",
    "LOW": "#22c55e",
    "MEDIUM": "#f59e0b",
    "HIGH": "#ef4444",
}

REVIEW_COLORS = {
    "NEW": "#64748b",
    "UNDER REVIEW": "#3b82f6",
    "BENIGN": "#22c55e",
    "FALSE POSITIVE": "#a855f7",
    "NEEDS INVESTIGATION": "#f59e0b",
}

ATTACK_COLORS = {
    "CANDIDATE": "#3b82f6",
    "UNMAPPED": "#64748b",
    "INSUFFICIENT EVIDENCE": "#f59e0b",
}


# ==========================================================
# HEADER
# ==========================================================

st.title("🛡️ Advanced Detection Center")

st.caption(
    "MINI SOC | Correlation · Risk Scoring · "
    "MITRE ATT&CK · Analyst Review"
)

st.divider()


# ==========================================================
# SIDEBAR
# ==========================================================

with st.sidebar:

    st.header("⚙️ Detection Settings")

    hours = st.selectbox(
        "Analysis window",
        options=[1, 6, 12, 24, 48, 168],
        index=3,
        format_func=lambda h: (
            "Last 7 days"
            if h == 168
            else f"Last {h} hours"
        )
    )

    limit = st.selectbox(
        "Maximum alerts",
        options=[20, 50, 100, 200],
        index=1
    )

    kind = st.selectbox(
        "Alert type",
        options=[
            "ALL",
            "SECURITY",
            "CORRELATION"
        ]
    )

    severity_filter = st.multiselect(
        "Severity",
        options=["LOW", "MEDIUM", "HIGH"],
        default=["LOW", "MEDIUM", "HIGH"]
    )

    review_filter = st.multiselect(
        "Review status",
        options=list(STATUSES),
        default=list(STATUSES)
    )

    st.button(
        "🔄 Refresh data",
        use_container_width=True
    )

    st.divider()

    st.caption("Local database only")

    st.code(
        "live_v2.sqlite3\n"
        "correlation.sqlite3\n"
        "alert_reviews.sqlite3",
        language="text"
    )


# ==========================================================
# LOAD DATA
# ==========================================================

now = datetime.now(timezone.utc)

try:

    review_path = validate_review_path(
        DEFAULT_REVIEWS,
        DEFAULT_DATABASE,
        DEFAULT_CORRELATION
    )

    risk_report = get_risk_report(
        database=DEFAULT_DATABASE,
        correlation_database=DEFAULT_CORRELATION,
        now=now,
        hours=hours
    )

    device_names = [
        row["device"]
        for row in risk_report["devices"]
    ]

    with st.sidebar:

        selected_device = st.selectbox(
            "Registered device",
            options=[None, *device_names],
            format_func=lambda value: (
                "ALL DEVICES"
                if value is None
                else value
            )
        )

    report = get_attack_report(
        database=DEFAULT_DATABASE,
        correlation_database=DEFAULT_CORRELATION,
        now=now,
        hours=hours,
        limit=limit,
        kind=kind,
        device=selected_device
    )

    report = load_review_report(
        report,
        review_path
    )

    rules = load_rules()

except (OSError, ValueError, sqlite3.Error) as exc:

    st.error(f"Unable to load detection data: {exc}")

    st.info(
        "Check that the live database and "
        "correlation analysis have been initialized."
    )

    st.stop()


# ==========================================================
# FILTER ALERTS
# ==========================================================

alerts = [

    alert

    for alert in report["alerts"]

    if (
        alert["severity"] in severity_filter
        and alert["review"]["status"] in review_filter
    )

]

security_alerts = [
    a for a in alerts
    if a["kind"] == "SECURITY"
]

correlation_alerts = [
    a for a in alerts
    if a["kind"] == "CORRELATION"
]

pending_alerts = [

    a for a in alerts

    if a["review"]["status"] in {
        "NEW",
        "UNDER REVIEW",
        "NEEDS INVESTIGATION"
    }

]

mitre_candidates = [

    a for a in alerts

    if a["attack"]["status"] == "CANDIDATE"

]

complete_evidence = [

    a for a in alerts

    if a["evidence_status"] == "COMPLETE"

]

risk_rows = [

    row for row in risk_report["devices"]

    if (
        selected_device is None
        or row["device"] == selected_device
    )

]


# ==========================================================
# LAST UPDATE
# ==========================================================

st.caption(
    f"Report generated: "
    f"{now.strftime('%Y-%m-%d %H:%M:%S UTC')}"
)

st.caption(
    "Correlation last analysis: "
    f"{report['correlation_analyzed_at']}"
)

st.caption(
    "The analysis timestamp may remain unchanged "
    "when there are no relevant new events."
)

st.info(
    "Risk scores represent investigation priority. "
    "Rule matches and ATT&CK candidates are not "
    "confirmed attacks."
)

if "advanced_review_message" in st.session_state:

    st.success(
        st.session_state.pop(
            "advanced_review_message"
        )
    )


# ==========================================================
# OVERVIEW METRICS
# ==========================================================

st.subheader("📊 Detection Overview")

c1, c2, c3, c4, c5 = st.columns(5)

c1.metric(
    "Security Alerts",
    len(security_alerts)
)

c2.metric(
    "Correlation Findings",
    len(correlation_alerts)
)

c3.metric(
    "Pending Review",
    len(pending_alerts)
)

c4.metric(
    "MITRE Candidates",
    len(mitre_candidates)
)

c5.metric(
    "Complete Evidence",
    f"{len(complete_evidence)}/{len(alerts)}"
)

st.caption(
    f"Matching alerts before severity/review filters: "
    f"{report['total_matches']} | "
    f"Loaded: {report['returned']} | "
    f"Displayed: {len(alerts)}"
)

if report["total_matches"] > report["returned"]:

    st.warning(
        "The report is limited to the most recent alerts. "
        "Displayed metrics do not represent every alert "
        "in the selected time window."
    )

st.divider()


# ==========================================================
# DASHBOARD TABS
# ==========================================================

overview_tab, risk_tab, explorer_tab, rules_tab, history_tab = (
    st.tabs([
        "📊 Overview",
        "🎯 Device Risk",
        "🔍 Alert Explorer",
        "📋 Detection Rules",
        "📝 Review History",
    ])
)


# ==========================================================
# CHART HELPER
# ==========================================================

def donut_chart(values, title, colors):

    if not values:

        st.info(f"No data for {title.lower()}.")

        return

    frame = pd.DataFrame({

        "Category": list(values.keys()),

        "Count": list(values.values()),

    })

    figure = px.pie(

        frame,

        names="Category",

        values="Count",

        hole=0.60,

        title=title,

        color="Category",

        color_discrete_map=colors

    )

    figure.update_layout(

        height=340,

        margin=dict(
            l=10, r=10, t=55, b=10
        ),

        legend=dict(
            orientation="h"
        )

    )

    st.plotly_chart(
        figure,
        use_container_width=True
    )


# ==========================================================
# TAB 1: OVERVIEW
# ==========================================================

with overview_tab:

    st.subheader("Detection Analytics")

    left, right = st.columns(2)

    with left:

        donut_chart(

            Counter(
                a["severity"] for a in alerts
            ),

            "Alert Severity",

            SEVERITY_COLORS

        )

    with right:

        donut_chart(

            Counter(
                a["attack"]["status"]
                for a in alerts
            ),

            "MITRE ATT&CK Mapping",

            ATTACK_COLORS

        )

    left, right = st.columns(2)

    with left:

        donut_chart(

            Counter(
                a["review"]["status"]
                for a in alerts
            ),

            "Analyst Review Status",

            REVIEW_COLORS

        )

    with right:

        counts = Counter(
            a["device"] for a in alerts
        )

        if counts:

            frame = pd.DataFrame({

                "Device": list(counts.keys()),

                "Alerts": list(counts.values()),

            })

            figure = px.bar(

                frame,

                x="Device",

                y="Alerts",

                color="Device",

                title="Alerts by Device",

                text_auto=True

            )

            figure.update_layout(
                height=340,
                showlegend=False
            )

            st.plotly_chart(
                figure,
                use_container_width=True
            )

        else:

            st.info("No matching device alerts.")

    st.subheader("Detection Timeline")

    if alerts:

        timeline = pd.DataFrame([

            {
                "Timestamp": a["timestamp"],
                "Kind": a["kind"],
            }

            for a in alerts

        ])

        timeline["Timestamp"] = pd.to_datetime(

            timeline["Timestamp"],

            utc=True,

            errors="coerce",

            format="mixed"

        )

        timeline = timeline.dropna(
            subset=["Timestamp"]
        )

        if not timeline.empty:

            frequency = (
                "5min" if hours <= 1
                else "h" if hours <= 48
                else "D"
            )

            timeline["Time"] = (
                timeline["Timestamp"]
                .dt.floor(frequency)
            )

            grouped = (

                timeline.groupby(
                    ["Time", "Kind"]
                )

                .size()

                .reset_index(name="Count")

            )

            figure = px.bar(

                grouped,

                x="Time",

                y="Count",

                color="Kind",

                labels={"Time": "Time (UTC)"},

                barmode="stack",

                title="Alert Activity"

            )

            st.plotly_chart(
                figure,
                use_container_width=True
            )

        else:

            st.info("No valid timestamps.")

    else:

        st.info("No matching alerts in this view.")


# ==========================================================
# TAB 2: DEVICE RISK
# ==========================================================

with risk_tab:

    st.subheader("🎯 Device Risk Ranking")

    st.caption(
        "Risk scoring uses all applicable alerts "
        "in the selected time window, independently "
        "of the alert severity and review filters."
    )

    st.caption(
        "Security points: maximum 60 | "
        "Correlation points: maximum 40"
    )

    for row in risk_rows:

        with st.container(border=True):

            left, right = st.columns([3, 1])

            with left:

                st.markdown(
                    f"### {row['device']}"
                )

                st.write(
                    f"Risk level: {row['risk_level']}"
                )

            with right:

                st.metric(
                    "Risk Score",
                    f"{row['risk_score']}/100"
                )

            st.progress(
                row["risk_score"] / 100
            )

            a, b, c, d = st.columns(4)

            a.metric(
                "Security Events",
                row["security_events"]
            )

            b.metric(
                "Correlation Findings",
                row["correlation_findings"]
            )

            c.metric(
                "Security Points",
                f"{row['security_points']}/60"
            )

            d.metric(
                "Correlation Points",
                f"{row['correlation_points']}/40"
            )

    if risk_rows:

        frame = pd.DataFrame(risk_rows)

        figure = px.bar(

            frame,

            x="risk_score",

            y="device",

            color="risk_level",

            color_discrete_map=RISK_COLORS,

            orientation="h",

            text="risk_score",

            range_x=[0, 100],

            labels={
                "risk_score": "Risk Score",
                "device": "Registered Device",
                "risk_level": "Risk Level",
            },

            title="Device Risk Comparison"

        )

        figure.update_yaxes(
            autorange="reversed"
        )

        st.plotly_chart(
            figure,
            use_container_width=True
        )

        st.dataframe(

            frame[[
                "device",
                "risk_score",
                "risk_level",
                "security_events",
                "correlation_findings",
                "security_points",
                "correlation_points",
            ]],

            use_container_width=True,

            hide_index=True

        )

    else:

        st.info("No registered devices available.")


# ==========================================================
# TAB 3: ALERT EXPLORER
# ==========================================================

with explorer_tab:

    st.subheader("🔍 Security & Correlation Alerts")

    if not alerts:

        st.info(
            "No alerts match the current filters."
        )

    else:

        table = pd.DataFrame([

            {

                "Timestamp": a["timestamp"],

                "Device": a["device"],

                "Rule": a["rule_id"],

                "Kind": a["kind"],

                "Severity": a["severity"],

                "MITRE": a["attack"]["status"],

                "Evidence": (
                    f"{a['evidence_found']}/"
                    f"{a['expected_evidence']}"
                ),

                "Review": a["review"]["status"],

            }

            for a in alerts

        ])

        st.dataframe(

            table,

            use_container_width=True,

            hide_index=True

        )

        st.divider()

        st.subheader("Alert Details")

        alert_index = {

            (a["kind"], a["alert_id"]): a

            for a in alerts

        }

        def alert_label(key):

            a = alert_index[key]

            return (

                f"{a['device']} | "

                f"{a['rule_id']} | "

                f"{a['timestamp']} | "

                f"{a['alert_id'][:10]}"

            )

        selected_key = st.selectbox(

            "Select an alert",

            options=list(alert_index),

            format_func=alert_label

        )

        selected = alert_index[selected_key]

        st.markdown(
            f"### {selected['title']}"
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Severity",
            selected["severity"]
        )

        c2.metric(
            "Evidence Status",
            selected["evidence_status"]
        )

        c3.metric(
            "Review Status",
            selected["review"]["status"]
        )

        # --------------------------------------------------
        # DEVICE CONTEXT
        # --------------------------------------------------

        with st.expander(
            "💻 Device & Alert Context",
            expanded=True
        ):

            context = {

                "Alert ID": selected["alert_id"],

                "Rule ID": selected["rule_id"],

                "Alert type": selected["kind"],

                "Device ID": selected["device_id"],

                "Device": selected["device"],

                "Device type": selected["device_type"],

                "Operating system": selected["os_family"],

                "Category": selected["category"],

                "Timestamp": selected["timestamp"],

                "Sources": (
                    ", ".join(selected["sources"])
                    or "Unknown"
                ),

            }

            st.dataframe(

                pd.DataFrame(

                    context.items(),

                    columns=["Property", "Value"]

                ),

                use_container_width=True,

                hide_index=True

            )

        # --------------------------------------------------
        # MITRE ATT&CK
        # --------------------------------------------------

        with st.expander(
            "🎯 MITRE ATT&CK",
            expanded=True
        ):

            attack = selected["attack"]

            st.write(
                "Mapping status:",
                attack["status"]
            )

            if attack["technique_id"]:

                st.write(
                    "Technique ID:",
                    attack["technique_id"]
                )

                st.write(
                    "Technique:",
                    attack["technique_name"]
                )

                st.write(
                    "Tactics:",
                    ", ".join(attack["tactics"])
                )

                st.write(
                    "Reference:",
                    attack["reference"]
                )

            st.write(
                "Mapping rationale:",
                attack["rationale"]
            )

            st.caption(
                "Candidate mappings require "
                "analyst verification."
            )

        # --------------------------------------------------
        # EVIDENCE EXPLORER
        # --------------------------------------------------

        with st.expander(
            "📂 Event Evidence",
            expanded=True
        ):

            a, b, c = st.columns(3)

            a.metric(
                "Expected",
                selected["expected_evidence"]
            )

            b.metric(
                "Available",
                selected["evidence_found"]
            )

            c.metric(
                "Missing",
                selected["evidence_missing"]
            )

            if selected["evidence"]:

                st.dataframe(

                    pd.DataFrame(
                        selected["evidence"]
                    ),

                    use_container_width=True,

                    hide_index=True

                )

            else:

                st.info("No evidence available.")

            if selected["missing_event_ids"]:

                st.warning(
                    "Some evidence references "
                    "could not be retrieved."
                )

                st.write(
                    selected["missing_event_ids"]
                )

        # --------------------------------------------------
        # ANALYST GUIDANCE
        # --------------------------------------------------

        with st.expander(
            "📝 Analyst Guidance",
            expanded=True
        ):

            st.write(
                selected["review_guidance"]
            )

            if selected["review"]["note"]:

                st.write(
                    "Previous note:",
                    selected["review"]["note"]
                )

                st.caption(
                    selected["review"]["reviewed_at"]
                )

        # --------------------------------------------------
        # MANUAL REVIEW FORM
        # --------------------------------------------------

        st.divider()

        st.subheader("📝 Analyst Review")

        st.caption(
            "Only classify an alert after reviewing "
            "its available evidence. Reviews do not "
            "delete alerts or change risk scores."
        )

        current_status = selected["review"]["status"]

        form_key = (

            f"review_{selected['kind']}_"

            f"{selected['alert_id']}"

        )

        with st.form(
            key=form_key,
            clear_on_submit=True
        ):

            new_status = st.selectbox(

                "Review status",

                options=list(STATUSES),

                index=STATUSES.index(
                    current_status
                )

            )

            note = st.text_input(

                "Investigation note",

                max_chars=500,

                placeholder=(
                    "Enter the assessment "
                    "and supporting context..."
                )

            )

            confirm = st.checkbox(
                "I have reviewed the available evidence."
            )

            submitted = st.form_submit_button(

                "💾 Save Analyst Review",

                use_container_width=True

            )

        if submitted:

            if not confirm:

                st.warning(
                    "Confirm the review before saving."
                )

            elif not note.strip():

                st.warning(
                    "An investigation note is required."
                )

            else:

                try:

                    # Re-check the current alert identity.

                    latest_report = get_attack_report(

                        database=DEFAULT_DATABASE,

                        correlation_database=(
                            DEFAULT_CORRELATION
                        ),

                        hours=hours,

                        limit=200,

                        kind=selected["kind"],

                        device=selected["device"]

                    )

                    verified_alert = select_alert(

                        latest_report,

                        selected["kind"],

                        selected["alert_id"]

                    )

                    path = validate_review_path(

                        DEFAULT_REVIEWS,

                        DEFAULT_DATABASE,

                        DEFAULT_CORRELATION

                    )

                    path.parent.mkdir(

                        parents=True,

                        exist_ok=True,

                        mode=0o700

                    )

                    # Create a private local review file.

                    try:

                        fd = os.open(

                            path,

                            os.O_CREAT |
                            os.O_EXCL |
                            os.O_WRONLY,

                            0o600

                        )

                        os.close(fd)

                    except FileExistsError:

                        pass

                    with closing(

                        sqlite3.connect(
                            path,
                            timeout=10
                        )

                    ) as db:

                        initialize_store(db)

                        review_id = record_review(

                            db,

                            verified_alert,

                            new_status,

                            note

                        )

                    st.session_state[
                        "advanced_review_message"
                    ] = (
                        f"Review #{review_id} saved: "
                        f"{new_status}"
                    )

                    st.rerun()

                except (
                    OSError,
                    ValueError,
                    sqlite3.Error
                ) as exc:

                    st.error(
                        f"Unable to save review: {exc}"
                    )


# ==========================================================
# TAB 4: DETECTION RULE REGISTRY
# ==========================================================

with rules_tab:

    st.subheader("📋 Advanced Detection Rules")

    enabled = sum(
        rule.enabled for rule in rules
    )

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Total Rules",
        len(rules)
    )

    c2.metric(
        "Enabled Rules",
        enabled
    )

    c3.metric(
        "Disabled Rules",
        len(rules) - enabled
    )

    st.dataframe(

        pd.DataFrame([

            asdict(rule)

            for rule in rules

        ]),

        use_container_width=True,

        hide_index=True

    )

    for rule in rules:

        with st.expander(
            f"{rule.rule_id} — {rule.title}"
        ):

            st.write(
                "Description:",
                rule.description
            )

            st.write(
                "Category:",
                rule.category
            )

            st.write(
                "Severity:",
                rule.severity
            )

            st.write(
                "Status:",
                "ENABLED"
                if rule.enabled
                else "DISABLED"
            )

    st.caption(
        "Registry is read-only on this dashboard. "
        "Rules are managed through config.detection.json."
    )


# ==========================================================
# TAB 5: REVIEW HISTORY
# ==========================================================

with history_tab:

    st.subheader("📝 Analyst Review History")

    st.caption(
        "Local review records across all devices "
        "and time windows, newest first."
    )

    try:

        if review_path.exists():

            with closing(

                open_readonly(review_path)

            ) as db:

                db.execute("BEGIN")

                history = get_history(
                    db,
                    limit=200
                )

        else:

            history = []

        st.metric(
            "Displayed Review Records",
            len(history)
        )

        if history:

            frame = pd.DataFrame(history)

            st.dataframe(

                frame,

                use_container_width=True,

                hide_index=True

            )

        else:

            st.info(
                "No real analyst reviews "
                "have been recorded yet."
            )

    except (OSError, sqlite3.Error, ValueError) as exc:

        st.error(
            f"Unable to load review history: {exc}"
        )


# ==========================================================
# FOOTER
# ==========================================================

st.divider()

st.caption(
    "Mini SOC | Advanced Detection Engine | "
    "Phase 8.8"
)

st.caption(
    "Authorized local telemetry only. "
    "Original event and alert databases are read-only. "
    "Manual reviews are stored separately."
)
