"""
dashboard/app.py

Production-quality Streamlit SOC dashboard for the Auth Anomaly Detector.

Features:
    - KPI cards: Total alerts, Critical, High, Average risk score
    - Severity distribution bar chart
    - Detection frequency chart
    - MITRE ATT&CK technique breakdown
    - Risk score histogram
    - Filterable, sortable alert table with colour-coded severity
    - Per-alert detail expander with full remediation guidance

Run with:
    streamlit run dashboard/app.py
"""

import json
from pathlib import Path

import pandas as pd
import streamlit as st

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Auth Anomaly Detection — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Resolve paths absolutely (works from any working directory) ───────────────
ALERTS_PATH = Path(__file__).parent.parent / "alerts.json"

# ── Severity colour map ───────────────────────────────────────────────────────
SEVERITY_COLOR = {
    "Critical": "🔴",
    "High":     "🟠",
    "Medium":   "🟡",
    "Low":      "🟢",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]


# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main-header {
        font-size: 2rem;
        font-weight: 700;
        color: #E8F4F8;
        margin-bottom: 0;
    }
    .sub-header {
        font-size: 0.9rem;
        color: #8BA3B0;
        margin-top: 0;
        margin-bottom: 1.5rem;
    }
    .metric-card {
        background: linear-gradient(135deg, #1a2332 0%, #243447 100%);
        border: 1px solid #2d4057;
        border-radius: 8px;
        padding: 1rem;
        text-align: center;
    }
    .severity-critical { color: #FF4B4B; font-weight: 700; }
    .severity-high     { color: #FF8C00; font-weight: 700; }
    .severity-medium   { color: #FFD700; font-weight: 700; }
    .severity-low      { color: #00CC66; font-weight: 700; }
    div[data-testid="stExpander"] {
        border: 1px solid #2d4057;
        border-radius: 8px;
        margin-bottom: 0.5rem;
    }
</style>
""", unsafe_allow_html=True)


# ── Load data ─────────────────────────────────────────────────────────────────
def load_alerts() -> list:
    if not ALERTS_PATH.exists():
        st.error(
            "⚠️ **No alerts.json found.** "
            "Run the pipeline first:\n\n"
            "```bash\npython data/generate_logs.py\npython main.py\n```"
        )
        st.stop()
    with open(ALERTS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


alerts = load_alerts()

if not alerts:
    st.info("✅ No anomalies detected in the current dataset.")
    st.stop()

df = pd.DataFrame(alerts)


# ── Header ────────────────────────────────────────────────────────────────────
st.markdown('<p class="main-header">🛡️ Authentication Anomaly Detection</p>', unsafe_allow_html=True)
st.markdown(
    '<p class="sub-header">SOC Alert Triage View — Risk-Scored · MITRE ATT&CK Mapped · '
    f'{len(df)} alerts</p>',
    unsafe_allow_html=True,
)

# ── Sidebar filters ───────────────────────────────────────────────────────────
with st.sidebar:
    st.header("🔽 Filters")
    severity_filter = st.multiselect(
        "Severity",
        options=SEVERITY_ORDER,
        default=SEVERITY_ORDER,
    )

    min_score, max_score = st.slider(
        "Risk Score Range",
        min_value=0, max_value=100,
        value=(0, 100),
    )

    all_detections = sorted({d for row in df["detections"] for d in row})
    detection_filter = st.multiselect(
        "Detection Type",
        options=all_detections,
        default=[],
        placeholder="All detection types",
    )

    st.divider()
    st.caption("Auth Anomaly Detector v1.0.0")
    st.caption("11 Detection Modules | MITRE ATT&CK")


# ── Apply filters ─────────────────────────────────────────────────────────────
filtered = df[
    df["severity"].isin(severity_filter)
    & (df["risk_score"] >= min_score)
    & (df["risk_score"] <= max_score)
]

if detection_filter:
    filtered = filtered[
        filtered["detections"].apply(
            lambda dets: any(d in dets for d in detection_filter)
        )
    ]

filtered = filtered.sort_values("risk_score", ascending=False)


# ── KPI row ───────────────────────────────────────────────────────────────────
st.subheader("📊 Alert Overview")
k1, k2, k3, k4, k5 = st.columns(5)

k1.metric("Total Alerts",   len(df))
k2.metric("🔴 Critical",    int((df["severity"] == "Critical").sum()))
k3.metric("🟠 High",        int((df["severity"] == "High").sum()))
k4.metric("🟡 Medium",      int((df["severity"] == "Medium").sum()))
k5.metric("Avg Risk Score", f"{df['risk_score'].mean():.0f}/100")

st.divider()


# ── Charts row ────────────────────────────────────────────────────────────────
col_left, col_mid, col_right = st.columns(3)

with col_left:
    st.subheader("Alerts by Severity")
    severity_counts = (
        df["severity"]
        .value_counts()
        .reindex(SEVERITY_ORDER)
        .fillna(0)
        .astype(int)
    )
    st.bar_chart(severity_counts, color="#4A90D9")

with col_mid:
    st.subheader("Detection Type Frequency")
    all_dets = df["detections"].explode()
    det_counts = all_dets.value_counts()
    st.bar_chart(det_counts, color="#E8614B")

with col_right:
    st.subheader("Risk Score Distribution")
    score_ranges = pd.cut(
        df["risk_score"],
        bins=[0, 20, 50, 80, 100],
        labels=["Low (0-20)", "Medium (20-50)", "High (50-80)", "Critical (80-100)"],
        include_lowest=True,
    )
    st.bar_chart(score_ranges.value_counts().sort_index(), color="#7BC67E")

st.divider()


# ── MITRE ATT&CK breakdown ───────────────────────────────────────────────────
st.subheader("🗺️ MITRE ATT&CK Technique Coverage")
all_mitre = df["mitre_attack"].explode().dropna()
if not all_mitre.empty:
    mitre_counts = all_mitre.value_counts().head(10)
    st.bar_chart(mitre_counts, color="#9B59B6")
else:
    st.info("No MITRE data available.")

st.divider()


# ── Alert table ───────────────────────────────────────────────────────────────
st.subheader(f"🚨 Alert Details ({len(filtered)} matching filters)")

if filtered.empty:
    st.warning("No alerts match the current filters.")
else:
    # Colour-coded severity display
    display_df = filtered.copy()
    display_df["severity"] = display_df["severity"].apply(
        lambda s: f"{SEVERITY_COLOR.get(s, '')} {s}"
    )
    display_df["detections"] = display_df["detections"].apply(lambda d: ", ".join(d))
    display_df["mitre_attack"] = display_df["mitre_attack"].apply(
        lambda m: " | ".join(m) if isinstance(m, list) else str(m)
    )

    st.dataframe(
        display_df[[
            "alert_id", "username", "severity", "risk_score",
            "detection_count", "detections", "mitre_attack",
        ]].rename(columns={
            "alert_id":       "Alert ID",
            "username":       "Username",
            "severity":       "Severity",
            "risk_score":     "Risk Score",
            "detection_count":"# Detections",
            "detections":     "Fired Detectors",
            "mitre_attack":   "MITRE ATT&CK",
        }),
        use_container_width=True,
        hide_index=True,
        height=350,
    )

    st.divider()

    # ── Per-alert detail expanders ────────────────────────────────────────────
    st.subheader("🔎 Alert Detail View")
    for _, alert in filtered.head(10).iterrows():
        sev_icon = SEVERITY_COLOR.get(alert["severity"], "⚪")
        with st.expander(
            f"{sev_icon} {alert['alert_id']} — {alert['username']} "
            f"(Risk: {alert['risk_score']}/100 · {alert['severity']})"
        ):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown(f"**Username:** `{alert['username']}`")
                st.markdown(f"**Risk Score:** `{alert['risk_score']}/100`")
                st.markdown(f"**Severity:** {sev_icon} `{alert['severity']}`")
                st.markdown(f"**Generated:** `{alert.get('generated_at', 'N/A')}`")
            with c2:
                st.markdown("**Fired Detectors:**")
                for det in alert["detections"]:
                    st.markdown(f"  - `{det}`")

            st.markdown("**MITRE ATT&CK Techniques:**")
            for technique in alert.get("mitre_attack", []):
                st.markdown(f"  - [{technique}](https://attack.mitre.org/)")

            st.markdown("**Recommended Actions:**")
            actions = alert.get("recommended_action", "")
            for action in actions.split(" | "):
                if action.strip():
                    st.markdown(f"  - {action.strip()}")

# ── Footer ────────────────────────────────────────────────────────────────────
st.divider()
st.caption(
    "🛡️ Auth Anomaly Detector v1.0.0 | "
    "Built to simulate SOC analyst triage workflows | "
    "In production, this connects to a live SIEM feed rather than a static alerts.json"
)
