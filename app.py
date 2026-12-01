"""
app.py — CloudLure: Hybrid Cloud Honeypot for Attack Detection (SOC Dashboard)
=============================================================================
Run:  streamlit run app.py
Requires: streamlit, pandas, boto3
"""

from __future__ import annotations

import html
import ipaddress
import json
import time
import urllib.request
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from parsers import (
    LOCAL_PATHS,
    build_unified_df,
    generate_sample_data,
    parse_cloudtrail,
    parse_cowrie_log,
    parse_portscan_log,
    parse_web_log,
    sync_ec2_logs,
)

# ─────────────────────────────────────────────────────────────────────────────
# Page Config — must be FIRST Streamlit call
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="CloudLure — Hybrid Cloud Honeypot SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────────────────────
# Dark SOC Theme — Custom CSS
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
:root {
    --bg-dark:       #0d1117;
    --bg-card:       #161b22;
    --bg-card2:      #1c2230;
    --border-dim:    #30363d;
    --accent-blue:   #58a6ff;
    --accent-green:  #3fb950;
    --accent-red:    #f85149;
    --accent-orange: #d29922;
    --accent-purple: #bc8cff;
    --text-primary:  #e6edf3;
    --text-muted:    #8b949e;
}

.stApp { background-color: var(--bg-dark); color: var(--text-primary); }
section[data-testid="stSidebar"] {
    background-color: #0d1117 !important;
    border-right: 1px solid var(--border-dim);
}

#MainMenu, footer { visibility: hidden; }

.soc-header {
    background: linear-gradient(135deg, #0d1117 0%, #161b22 50%, #1a1f2e 100%);
    border: 1px solid var(--border-dim);
    border-radius: 12px;
    padding: 24px 32px 18px;
    margin-bottom: 20px;
    position: relative;
    overflow: hidden;
}
.soc-header::before {
    content: "";
    position: absolute; top: 0; left: 0; right: 0; height: 3px;
    background: linear-gradient(90deg, #f85149, #d29922, #58a6ff, #3fb950);
}
.soc-title {
    font-size: 1.75rem; font-weight: 700; color: var(--text-primary);
    letter-spacing: 0.5px; margin: 0 0 4px;
}
.soc-subtitle {
    font-size: 0.82rem; color: var(--text-muted); margin: 0 0 14px;
    font-family: 'Courier New', monospace;
}
.soc-subtitle span { color: var(--accent-blue); }

.pill-row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
.pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 12px; border-radius: 20px; font-size: 0.75rem;
    font-weight: 600; border: 1px solid;
}
.pill-green  { background: #0d2818; border-color: #2ea043; color: #3fb950; }
.pill-red    { background: #2d1116; border-color: #8b1a1a; color: #f85149; }
.pill-orange { background: #2d1b00; border-color: #9e6a03; color: #d29922; }
.pill-blue   { background: #031d2e; border-color: #1f6feb; color: #58a6ff; }
.pill-gray   { background: #1c2230; border-color: var(--border-dim); color: var(--text-muted); }
.dot {
    width: 7px; height: 7px; border-radius: 50%; background: currentColor;
    animation: pulse 2s infinite; display: inline-block;
}
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.4} }

.kpi-card {
    background: var(--bg-card); border: 1px solid var(--border-dim);
    border-radius: 10px; padding: 18px 20px; text-align: center;
    transition: border-color .2s;
}
.kpi-card:hover { border-color: var(--accent-blue); }
.kpi-label {
    font-size: 0.72rem; color: var(--text-muted); text-transform: uppercase;
    letter-spacing: 1px; margin-bottom: 6px;
}
.kpi-value {
    font-size: 2.2rem; font-weight: 800; color: var(--text-primary);
    line-height: 1.1; margin-bottom: 4px;
}
.kpi-delta-green { font-size: 0.72rem; color: var(--accent-green); font-weight: 600; }
.kpi-delta-red   {
    font-size: 0.72rem; color: var(--accent-red); font-weight: 600;
    animation: pulse 2s infinite;
}

[data-testid="stMetric"] {
    background-color: var(--bg-card);
    border: 1px solid var(--border-dim);
    border-radius: 10px;
    padding: 14px 18px;
}

.compromise-banner {
    background: linear-gradient(135deg, #2d1116, #1a0d10);
    border: 2px solid var(--accent-red);
    border-radius: 10px; padding: 16px 22px; margin: 16px 0;
    box-shadow: 0 0 20px rgba(248,81,73,0.25);
}
.compromise-banner h3 { color: var(--accent-red); margin: 0 0 6px; font-size: 1rem; }
.compromise-banner p  { color: var(--text-primary); margin: 0; font-size: 0.88rem; line-height: 1.6; }
.compromise-banner code {
    background: #3d1a1a; color: #ff9e9e; padding: 1px 5px;
    border-radius: 3px; font-size: 0.82rem;
}

.chart-header {
    font-size: 0.8rem; color: var(--text-muted); text-transform: uppercase;
    letter-spacing: 1.2px; border-bottom: 1px solid var(--border-dim);
    padding-bottom: 6px; margin-bottom: 10px;
}

.stDataFrame { background: var(--bg-card) !important; }
[data-testid="stDataFrameResizable"] {
    border: 1px solid var(--border-dim) !important;
    border-radius: 8px !important;
}

.stTabs [data-baseweb="tab-list"] {
    background-color: var(--bg-card); border-radius: 8px 8px 0 0;
    border-bottom: 1px solid var(--border-dim); gap: 0;
}
.stTabs [data-baseweb="tab"] { color: var(--text-muted); padding: 10px 20px; }
.stTabs [aria-selected="true"] {
    color: var(--accent-blue) !important;
    border-bottom: 2px solid var(--accent-blue) !important;
}

.sidebar-section {
    font-size: 0.72rem; text-transform: uppercase; letter-spacing: 1.2px;
    color: var(--text-muted); border-bottom: 1px solid var(--border-dim);
    padding-bottom: 5px; margin: 16px 0 10px;
}
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Session State Initialisation
# ─────────────────────────────────────────────────────────────────────────────
if "sync_status"       not in st.session_state: st.session_state.sync_status       = None
if "cloudtrail_status" not in st.session_state: st.session_state.cloudtrail_status = None
if "last_refresh"      not in st.session_state: st.session_state.last_refresh      = None
if "last_poll_epoch"   not in st.session_state: st.session_state.last_poll_epoch   = time.time()
if "cache_buster"      not in st.session_state: st.session_state.cache_buster      = "init"


# ─────────────────────────────────────────────────────────────────────────────
# Sidebar Controls
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown('<div class="sidebar-section">☁️ Cloud IAM Honey-Token Config</div>',
                unsafe_allow_html=True)
    decoy_user   = st.text_input(
        "Decoy IAM Username",
        value="Decoy-Honeypot-user",
        help="CloudTrail will be queried for API calls made by this IAM user.",
    )
    aws_region   = st.text_input("AWS Region", value="us-east-1")
    refresh_btn  = st.button("🔄 Refresh All Telemetry", type="primary", width="stretch")
    auto_refresh = st.checkbox(
        "⚡ Live Auto-Refresh (every 30s)",
        value=True,
        help="Automatically syncs EC2 logs via SSH and queries CloudTrail every 30 seconds.",
    )

    st.markdown('<div class="sidebar-section">🔎 Telemetry Filters</div>',
                unsafe_allow_html=True)
    layer_filter = st.selectbox(
        "Architecture Layer",
        options=[
            "All",
            "1. Network Layer (TCP SYN)",
            "2. Web Layer (Port 80)",
            "3. SSH Layer / Cowrie (Port 2222)",
            "4. Cloud IAM & S3 Layer (CloudTrail)",
        ],
    )
    ip_filter  = st.text_input(
        "Filter by Attacker IP",
        placeholder="e.g. 185.220",
        help="Substring match against source IP.",
    )
    use_sample = st.checkbox(
        "Enable Sample Kill-Chain Data when logs are empty",
        value=True,
        help="Renders realistic demo data when EC2 is offline or logs are empty.",
    )

    st.markdown("---")
    st.markdown(
        "<small style='color:#8b949e'>🛡️ CloudLure SOC Dashboard<br>"
        "Hybrid Cloud Honeypot<br>"
        "EC2: ubuntu@98.95.139.13</small>",
        unsafe_allow_html=True,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Data Loading Helper (Cached for 120s — Instant Filtering & Tab Switching)
# ─────────────────────────────────────────────────────────────────────────────
@st.cache_data(ttl=120, show_spinner="🔄 Syncing telemetry from all layers…")
def load_all_data(decoy_user: str, aws_region: str, _cache_buster: str):
    """Load & parse all 4 layers. Cached for 120s unless manually refreshed."""
    sync_status = sync_ec2_logs()

    l1 = parse_portscan_log(LOCAL_PATHS["portscan"])
    l2 = parse_web_log(LOCAL_PATHS["web"])
    l3 = parse_cowrie_log(LOCAL_PATHS["cowrie"])
    l4, ct_status = parse_cloudtrail(decoy_user, aws_region)

    return l1, l2, l3, l4, sync_status, ct_status


def _all_empty(*dfs: pd.DataFrame) -> bool:
    return all(df is None or df.empty for df in dfs)


# ─────────────────────────────────────────────────────────────────────────────
# Trigger Manual Refresh
# ─────────────────────────────────────────────────────────────────────────────
if refresh_btn:
    st.session_state["cache_buster"] = datetime.now(tz=timezone.utc).isoformat()
    st.session_state.last_poll_epoch = time.time()
    load_all_data.clear()
    st.session_state.last_refresh = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    st.rerun()

if st.session_state.last_refresh is None:
    st.session_state.last_refresh = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ─────────────────────────────────────────────────────────────────────────────
# Load Data (Instant on cache hit; shows spinner only on actual network sync)
# ─────────────────────────────────────────────────────────────────────────────
l1_df, l2_df, l3_df, l4_df, sync_status, ct_status = load_all_data(
    decoy_user, aws_region, st.session_state["cache_buster"]
)
st.session_state.sync_status       = sync_status
st.session_state.cloudtrail_status = ct_status

if use_sample and _all_empty(l1_df, l2_df, l3_df, l4_df):
    sample = generate_sample_data()
    l1_df, l2_df, l3_df, l4_df = (
        sample["layer1"], sample["layer2"],
        sample["layer3"], sample["layer4"],
    )
    st.session_state.sync_status = "Demo Sample Data"


# ─────────────────────────────────────────────────────────────────────────────
# Apply Layer & IP Filters
# ─────────────────────────────────────────────────────────────────────────────
def _apply_filters(df: pd.DataFrame) -> pd.DataFrame:
    if df is None or df.empty:
        return df
    result = df.copy()
    if layer_filter != "All" and "layer" in result.columns:
        result = result[result["layer"] == layer_filter]
    if ip_filter.strip() and "src_ip" in result.columns:
        result = result[result["src_ip"].astype(str).str.contains(ip_filter.strip(), na=False)]
    return result

l1_f = _apply_filters(l1_df)
l2_f = _apply_filters(l2_df)
l3_f = _apply_filters(l3_df)
l4_f = _apply_filters(l4_df)

unified_df = build_unified_df(l1_f, l2_f, l3_f, l4_f)


# ─────────────────────────────────────────────────────────────────────────────
# Geo-IP Enrichment Helper (Cached 1 Hour — Prioritizes Top 100 Active IPs)
# ─────────────────────────────────────────────────────────────────────────────
def _is_public_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str.strip()).is_global
    except ValueError:
        return False


@st.cache_data(ttl=3600, show_spinner=False)
def enrich_ips_geo(ips_by_freq: tuple[str, ...]) -> pd.DataFrame:
    """Batch-resolves top 100 most active public IPs to Country, Region, City, and ISP/ASN."""
    rows = []
    public_ips = []

    for ip in ips_by_freq:
        clean = str(ip).strip()
        if not clean or clean == "unknown":
            continue
        if not _is_public_ip(clean):
            rows.append({
                "src_ip": clean,
                "country": "Private / Local",
                "region": "Internal Network",
                "city": "Local",
                "isp": "RFC1918 / Reserved Range",
                "org": "Private Network",
            })
        elif len(public_ips) < 100:
            public_ips.append(clean)

    if public_ips:
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,status,country,regionName,city,isp,org",
                data=json.dumps(public_ips).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                results = json.loads(resp.read().decode("utf-8"))
            for item in results:
                if item.get("status") == "success":
                    rows.append({
                        "src_ip": item.get("query", ""),
                        "country": item.get("country", "Unknown"),
                        "region": item.get("regionName", "Unknown"),
                        "city": item.get("city", "Unknown"),
                        "isp": item.get("isp", "Unknown"),
                        "org": item.get("org", "Unknown"),
                    })
        except Exception:
            pass

    if not rows:
        return pd.DataFrame(columns=["src_ip", "country", "region", "city", "isp", "org"])
    return pd.DataFrame(rows).drop_duplicates(subset=["src_ip"])


# ─────────────────────────────────────────────────────────────────────────────
# KPI Calculations
# ─────────────────────────────────────────────────────────────────────────────
total_events   = len(unified_df)
unique_ips     = unified_df["src_ip"].nunique() if not unified_df.empty else 0
net_events     = len(l1_f) if l1_f is not None else 0
web_ssh_events = (len(l2_f) if l2_f is not None else 0) + \
                 (len(l3_f) if l3_f is not None else 0)
cloud_events   = len(l4_f) if l4_f is not None else 0

cloud_ips = (
    l4_f["src_ip"].dropna().unique().tolist()
    if l4_f is not None and not l4_f.empty and "src_ip" in l4_f.columns
    else []
)


# ─────────────────────────────────────────────────────────────────────────────
# Header
# ─────────────────────────────────────────────────────────────────────────────
def _pill(css_class: str, label: str, dot: bool = True) -> str:
    dot_html = '<span class="dot"></span>' if dot else ""
    return f'<span class="pill {css_class}">{dot_html}{label}</span>'

_sync_cls = {
    "Live EC2 Sync":     ("pill-green",  "🌐 Live EC2 Sync"),
    "Cached Local Logs": ("pill-orange", "💾 Cached Local Logs"),
    "Demo Sample Data":  ("pill-blue",   "🎲 Demo Sample Data"),
}.get(st.session_state.sync_status, ("pill-gray", f"⚙️ {st.session_state.sync_status}"))

_ct_cls = {
    "Connected":        ("pill-green",  "☁️ CloudTrail: Connected"),
    "No Events":        ("pill-orange", "☁️ CloudTrail: No Events"),
    "No Credentials":   ("pill-orange", "☁️ CloudTrail: No AWS Creds"),
    "Demo Sample Data": ("pill-blue",   "☁️ CloudTrail: Demo Data"),
}.get(st.session_state.cloudtrail_status, ("pill-red", f"☁️ CloudTrail: {st.session_state.cloudtrail_status}"))

auto_pill = (
    _pill("pill-green", "⚡ Auto-Sync: 30s")
    if auto_refresh
    else _pill("pill-gray", "⏸️ Auto-Sync: Off", dot=False)
)

pills_html = (
    _pill(*_sync_cls) + " " +
    _pill(*_ct_cls)   + " " +
    auto_pill         + " " +
    _pill("pill-gray", f"🕐 {st.session_state.last_refresh}", dot=False)
)

st.markdown(f"""
<div class="soc-header">
  <div class="soc-title">🛡️ CloudLure: Hybrid Cloud Honeypot for Attack Detection</div>
  <div class="soc-subtitle">
    Unified Telemetry: &nbsp;
    <span>Network TCP SYN</span> &nbsp;→&nbsp;
    <span>Web Honeypot (80)</span> &nbsp;→&nbsp;
    <span>Cowrie SSH (2222)</span> &nbsp;→&nbsp;
    <span>AWS IAM &amp; S3 CloudTrail</span>
  </div>
  <div class="pill-row">{pills_html}</div>
</div>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Cloud Compromise Alert Banner
# ─────────────────────────────────────────────────────────────────────────────
if cloud_events > 0:
    cloud_ip_str = ", ".join(f"<code>{ip}</code>" for ip in cloud_ips) if cloud_ips else "<code>unknown</code>"
    st.markdown(f"""
<div class="compromise-banner">
  <h3>🚨 CRITICAL — CLOUD IAM HONEY-TOKEN COMPROMISE DETECTED</h3>
  <p>
    Decoy IAM user <code>{decoy_user}</code> credentials — planted inside Cowrie's fake filesystem
    at <code>~/.aws/credentials</code> — have been <strong>exfiltrated and actively used</strong>
    to make <strong>{cloud_events} external AWS API call(s)</strong> against your cloud environment.<br><br>
    <strong>Attacker source IP(s):</strong> {cloud_ip_str}<br>
    This confirms a <strong>complete 4-layer kill-chain compromise</strong>:
    network recon → web probing → SSH intrusion → cloud credential theft &amp; lateral movement.
  </p>
</div>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# KPI Cards Row
# ─────────────────────────────────────────────────────────────────────────────
kc1, kc2, kc3, kc4, kc5 = st.columns(5)

def kpi_card(col, label: str, value: int, delta_html: str = "") -> None:
    col.markdown(f"""
<div class="kpi-card">
  <div class="kpi-label">{label}</div>
  <div class="kpi-value">{value:,}</div>
  {delta_html}
</div>
""", unsafe_allow_html=True)

kpi_card(kc1, "Total Recorded Events", total_events,
         '<div class="kpi-delta-green">All 4 layers unified</div>')
kpi_card(kc2, "Unique Attacker IPs",   unique_ips,
         '<div class="kpi-delta-green">↑ Threat actors tracked</div>')
kpi_card(kc3, "Network SYN Probes",    net_events,
         '<div class="kpi-delta-green">Layer 1 — iptables</div>')
kpi_card(kc4, "Web + Cowrie Events",   web_ssh_events,
         '<div class="kpi-delta-green">Layers 2 &amp; 3 combined</div>')

cloud_delta = (
    '<div class="kpi-delta-red">⚠️ COMPROMISE DETECTED</div>'
    if cloud_events > 0
    else '<div class="kpi-delta-green">✓ No Key Activity</div>'
)
kpi_card(kc5, "IAM / S3 API Calls", cloud_events, cloud_delta)

st.markdown("<br>", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Charts Row
# ─────────────────────────────────────────────────────────────────────────────
ch_left, ch_right = st.columns(2)

with ch_left:
    st.markdown('<div class="chart-header">📊 Events Across All 4 Kill-Chain Layers</div>',
                unsafe_allow_html=True)
    layer_counts = pd.DataFrame({
        "Layer": [
            "1. Network\n(TCP SYN)",
            "2. Web\n(Port 80)",
            "3. SSH / Cowrie\n(Port 2222)",
            "4. Cloud IAM\n& S3",
        ],
        "Events": [
            net_events,
            len(l2_f) if l2_f is not None else 0,
            len(l3_f) if l3_f is not None else 0,
            cloud_events,
        ],
    })
    st.bar_chart(layer_counts.set_index("Layer"), height=280, width="stretch")

with ch_right:
    st.markdown('<div class="chart-header">🌐 Top 10 Attacker Source IPs</div>',
                unsafe_allow_html=True)
    if not unified_df.empty and "src_ip" in unified_df.columns:
        top_ips = (
            unified_df[unified_df["src_ip"].astype(str).str.strip() != ""]
            .groupby("src_ip")
            .size()
            .nlargest(10)
            .reset_index(name="Events")
            .rename(columns={"src_ip": "IP Address"})
        )
        st.bar_chart(top_ips.set_index("IP Address"), height=280, width="stretch")
    else:
        st.info("No IP data available.")

st.markdown("<br>", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Tabbed Investigation Workspace
# ─────────────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "🔗 Kill-Chain Correlation",
    "☁️ Cloud IAM / S3 Audit",
    "🎯 Top Targets & Breakdown",
    "📋 Unified Timeline & Export",
    "🧠 Behavior & Geo Analysis",
])


# ═══════════════════════════════════════════════════════════════════════════
# Tab 1 — End-to-End Kill-Chain Correlation
# ═══════════════════════════════════════════════════════════════════════════
with tab1:
    st.markdown("### 🔗 End-to-End Kill-Chain Correlation by Attacker IP")
    st.caption("Each row represents one attacker IP and the kill-chain stages it traversed.")

    if unified_df.empty:
        st.info("No events loaded. Enable sample data or check log paths.")
    else:
        LAYER_LABELS = {
            "1. Network Layer (TCP SYN)":           "1. Network",
            "2. Web Layer (Port 80)":               "2. Web",
            "3. SSH Layer / Cowrie (Port 2222)":    "3. Cowrie SSH",
            "4. Cloud IAM & S3 Layer (CloudTrail)": "4. Cloud IAM",
        }
        LAYER_ORDER = list(LAYER_LABELS.keys())

        corr_rows = []
        for ip, grp in unified_df.groupby("src_ip"):
            if not ip or str(ip).strip() == "":
                continue
            layers_hit_set = set(grp["layer"].dropna().unique())
            layers_hit_count = sum(1 for l in LAYER_ORDER if l in layers_hit_set)

            progression_parts = [
                LAYER_LABELS[lk] for lk in LAYER_ORDER if lk in layers_hit_set
            ]
            progression = " → ".join(progression_parts) if progression_parts else "—"

            compromised = "✅ YES" if "4. Cloud IAM & S3 Layer (CloudTrail)" in layers_hit_set else "No"
            last_seen_ts = grp["timestamp"].dropna().max()
            last_seen = str(last_seen_ts)[:19] + " UTC" if pd.notna(last_seen_ts) else "—"

            corr_rows.append({
                "src_ip":                 ip,
                "total_events":           len(grp),
                "layers_hit":             layers_hit_count,
                "kill_chain_progression": progression,
                "compromised_cloud":      compromised,
                "last_seen (UTC)":        last_seen,
            })

        corr_df = pd.DataFrame(corr_rows)
        if not corr_df.empty:
            corr_df = corr_df.sort_values(
                ["layers_hit", "total_events"], ascending=[False, False]
            ).reset_index(drop=True)

            def _highlight_compromise(row):
                if row["compromised_cloud"] == "✅ YES":
                    return ["background-color: #2d1116; color: #f85149"] * len(row)
                if row["layers_hit"] >= 3:
                    return ["background-color: #2d1b00; color: #d29922"] * len(row)
                return [""] * len(row)

            st.dataframe(
                corr_df.style.apply(_highlight_compromise, axis=1),
                width="stretch",
                height=400,
            )
        else:
            st.info("No correlation data available.")


# ═══════════════════════════════════════════════════════════════════════════
# Tab 2 — Cloud IAM & S3 Honey-Token Audit
# ═══════════════════════════════════════════════════════════════════════════
with tab2:
    st.markdown("### ☁️ Cloud IAM & S3 Honey-Token Forensic Audit (CloudTrail)")
    st.caption(
        f"All AWS API calls attributed to decoy IAM user **`{decoy_user}`** "
        f"over the last 7 days. Region: **`{aws_region}`**"
    )

    ct_status_display = st.session_state.cloudtrail_status or "—"
    if ct_status_display == "Connected":
        st.success(f"✅ CloudTrail API: Connected | Region: {aws_region}")
    elif ct_status_display == "No Credentials":
        st.warning("⚠️ AWS credentials not found in ~/.aws/credentials — showing demo data if available.")
    elif "Error" in str(ct_status_display):
        st.error(f"❌ CloudTrail API Error: {ct_status_display}")
    elif ct_status_display == "No Events":
        st.info(f"ℹ️ No CloudTrail events found for '{decoy_user}' in the last 7 days.")
    else:
        st.info(f"ℹ️ Status: {ct_status_display}")

    if l4_f is not None and not l4_f.empty:
        audit_cols = ["timestamp", "src_ip", "identity", "event_type",
                      "target", "status", "detail"]
        audit_df = l4_f[[c for c in audit_cols if c in l4_f.columns]].copy()
        audit_df["timestamp"] = audit_df["timestamp"].astype(str).str[:19]

        def _style_audit(row):
            if row.get("status") == "DENIED":
                return ["background-color: #2d1b00; color: #d29922"] * len(row)
            if row.get("status") == "SUCCESS":
                return ["background-color: #2d1116; color: #f85149"] * len(row)
            return [""] * len(row)

        st.dataframe(
            audit_df.style.apply(_style_audit, axis=1),
            width="stretch",
            height=420,
        )

        st.markdown("#### API Call Breakdown")
        bc1, bc2 = st.columns(2)
        with bc1:
            evt_counts = l4_f["event_type"].value_counts().reset_index()
            evt_counts.columns = ["API Call", "Count"]
            st.markdown("**By Event Type**")
            st.dataframe(evt_counts, width="stretch", hide_index=True)
        with bc2:
            status_counts = l4_f["status"].value_counts().reset_index()
            status_counts.columns = ["Status", "Count"]
            st.markdown("**By Status**")
            st.dataframe(status_counts, width="stretch", hide_index=True)
    else:
        st.info("No Cloud IAM / CloudTrail events in current view. "
                "Enable sample data or ensure AWS credentials are configured.")


# ═══════════════════════════════════════════════════════════════════════════
# Tab 3 — Top Targets & Breakdown Summaries (Individual + Combined Views)
# ═══════════════════════════════════════════════════════════════════════════
def _t3_html_table(df: pd.DataFrame, widths: list[str], max_height: int = 380) -> None:
    if df is None or df.empty:
        st.info("No data available.")
        return
    cols = list(df.columns)
    ths = "".join(f'<th style="width:{w};">{html.escape(str(c))}</th>' for c, w in zip(cols, widths))
    trs = []
    for _, row in df.iterrows():
        tds = "".join(f"<td>{html.escape(str(row[c]))}</td>" for c in cols)
        trs.append(f"<tr>{tds}</tr>")
    st.markdown(
        f"""
        <div class="t3-wrap" style="width:100%; max-height:{max_height}px; overflow-y:auto; overflow-x:hidden;
                    border:1px solid #30363d; border-radius:8px; background:#161b22;">
          <table style="width:100%; border-collapse:collapse; table-layout:fixed; font-size:0.84rem; color:#e6edf3;">
            <thead>
              <tr style="background:#1c2230; color:#8b949e; text-align:left; font-size:0.72rem;
                         text-transform:uppercase; letter-spacing:0.6px; border-bottom:1px solid #30363d;">
                {ths}
              </tr>
            </thead>
            <tbody>
              {''.join(trs)}
            </tbody>
          </table>
        </div>
        <style>
          .t3-wrap th, .t3-wrap td {{
              padding: 10px 14px;
              border-bottom: 1px solid #21262d;
              word-break: break-word;
              overflow-wrap: break-word;
              vertical-align: top;
          }}
          .t3-wrap tr:hover td {{ background-color: rgba(88,166,255,0.07); }}
        </style>
        """,
        unsafe_allow_html=True,
    )

with tab3:
    st.markdown("### 🎯 Top Targets & Breakdown Summaries")

    t3_view = st.radio(
        "Select Breakdown View",
        options=[
            "📊 All Breakdowns (Overview)",
            "🌐 Targeted Web Paths & S3 Buckets",
            "👤 Attempted Usernames & IAM Identities",
            "🔌 Probed Network Destination Ports",
        ],
        horizontal=True,
        label_visibility="collapsed",
    )
    st.markdown("<br>", unsafe_allow_html=True)

    targets_dfs = []
    if l2_f is not None and not l2_f.empty and "path" in l2_f.columns:
        w_paths = l2_f["path"].value_counts().reset_index()
        w_paths.columns = ["Target", "Hits"]
        w_paths["Source"] = "Web (Nginx)"
        targets_dfs.append(w_paths)
    if l4_f is not None and not l4_f.empty and "target" in l4_f.columns:
        s3_targets = l4_f[l4_f["target"].astype(str).str.strip() != ""]["target"].value_counts().reset_index()
        s3_targets.columns = ["Target", "Hits"]
        s3_targets["Source"] = "S3 / Cloud"
        targets_dfs.append(s3_targets)
    combined_targets = (
        pd.concat(targets_dfs, ignore_index=True).sort_values("Hits", ascending=False)
        if targets_dfs else pd.DataFrame()
    )

    uname_dfs = []
    for df, source in [(l2_f, "Web"), (l3_f, "Cowrie SSH"), (l4_f, "CloudTrail")]:
        if df is not None and not df.empty and "username" in df.columns:
            u = df[df["username"].astype(str).str.strip() != ""]["username"].value_counts().reset_index()
            u.columns = ["Username", "Count"]
            u["Source"] = source
            uname_dfs.append(u)
    all_users = (
        pd.concat(uname_dfs, ignore_index=True).sort_values("Count", ascending=False)
        if uname_dfs else pd.DataFrame()
    )

    port_counts = pd.DataFrame()
    if l1_f is not None and not l1_f.empty and "dst_port" in l1_f.columns:
        port_counts = l1_f["dst_port"].dropna().value_counts().reset_index()
        port_counts.columns = ["Port", "Probes"]
        COMMON_PORTS = {
            22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "RDP",
            8080: "HTTP-Alt", 3306: "MySQL", 5432: "PostgreSQL",
            6379: "Redis", 2222: "Cowrie SSH", 8888: "Jupyter",
            9200: "Elasticsearch", 27017: "MongoDB", 21: "FTP",
            25: "SMTP", 110: "POP3", 143: "IMAP", 445: "SMB",
            1433: "MSSQL", 23: "Telnet", 53: "DNS",
        }
        def _port_to_service(val) -> str:
            try:
                return COMMON_PORTS.get(int(float(val)), "Unknown")
            except (ValueError, TypeError):
                return "Unknown"
        port_counts["Service"] = port_counts["Port"].map(_port_to_service)

    if t3_view == "🌐 Targeted Web Paths & S3 Buckets":
        st.markdown('<div class="chart-header">🌐 Full Breakdown: Targeted Web Paths &amp; S3 Buckets</div>',
                    unsafe_allow_html=True)
        if not combined_targets.empty:
            _t3_html_table(combined_targets.head(50), widths=["65%", "12%", "23%"], max_height=520)
        else:
            st.info("No web path or S3 target data.")

    elif t3_view == "👤 Attempted Usernames & IAM Identities":
        st.markdown('<div class="chart-header">👤 Full Breakdown: Attempted Usernames &amp; IAM Identities</div>',
                    unsafe_allow_html=True)
        if not all_users.empty:
            _t3_html_table(all_users.head(50), widths=["55%", "15%", "30%"], max_height=520)
        else:
            st.info("No username data.")

    elif t3_view == "🔌 Probed Network Destination Ports":
        st.markdown('<div class="chart-header">🔌 Full Breakdown: Probed Network Destination Ports (Layer 1)</div>',
                    unsafe_allow_html=True)
        if not port_counts.empty:
            p_left, p_right = st.columns([1, 1.4], gap="large")
            with p_left:
                _t3_html_table(port_counts.head(50), widths=["25%", "25%", "50%"], max_height=460)
            with p_right:
                st.bar_chart(
                    port_counts.set_index("Port")["Probes"].head(15),
                    height=460,
                    width="stretch",
                )
        else:
            st.info("No network port-scan data.")

    else:
        t3_left, t3_right = st.columns([1.45, 1], gap="large")

        with t3_left:
            st.markdown('<div class="chart-header">🌐 Top Targeted Web Paths &amp; S3 Buckets</div>',
                        unsafe_allow_html=True)
            if not combined_targets.empty:
                _t3_html_table(combined_targets.head(15), widths=["64%", "13%", "23%"], max_height=340)
            else:
                st.info("No web path or S3 target data.")

        with t3_right:
            st.markdown('<div class="chart-header">👤 Attempted Usernames &amp; IAM Identities</div>',
                        unsafe_allow_html=True)
            if not all_users.empty:
                _t3_html_table(all_users.head(15), widths=["52%", "18%", "30%"], max_height=340)
            else:
                st.info("No username data.")

        st.markdown("<br>", unsafe_allow_html=True)

        st.markdown('<div class="chart-header">🔌 Top Probed Network Destination Ports (Layer 1)</div>',
                    unsafe_allow_html=True)
        if not port_counts.empty:
            p_left, p_right = st.columns([1, 1.4], gap="large")
            with p_left:
                _t3_html_table(port_counts.head(15), widths=["25%", "25%", "50%"], max_height=260)
            with p_right:
                st.bar_chart(
                    port_counts.set_index("Port")["Probes"].head(10),
                    height=260,
                    width="stretch",
                )
        else:
            st.info("No network port-scan data.")


# ═══════════════════════════════════════════════════════════════════════════
# Tab 4 — Unified Chronological Timeline & CSV Export
# ═══════════════════════════════════════════════════════════════════════════
with tab4:
    st.markdown("### 📋 Unified Chronological Event Timeline")
    st.caption("All 4 layers merged, newest events first. Use the search box to filter.")

    if unified_df.empty:
        st.info("No events to display. Enable sample data or check EC2 / log connectivity.")
    else:
        search_term = st.text_input(
            "🔍 Search timeline",
            placeholder="Filter by IP, event type, command, path…",
            key="timeline_search",
        )

        timeline_df = unified_df.copy()
        timeline_df["timestamp"] = timeline_df["timestamp"].apply(
            lambda ts: str(ts)[:19] + " UTC" if pd.notna(ts) else "—"
        )

        if search_term.strip():
            mask = timeline_df.apply(
                lambda row: row.astype(str).str.contains(
                    search_term.strip(), case=False, na=False
                ).any(),
                axis=1,
            )
            timeline_df = timeline_df[mask]

        LAYER_COLOURS = {
            "1. Network Layer (TCP SYN)":          "background-color:#031d2e",
            "2. Web Layer (Port 80)":               "background-color:#0d2818",
            "3. SSH Layer / Cowrie (Port 2222)":    "background-color:#2d1b00",
            "4. Cloud IAM & S3 Layer (CloudTrail)": "background-color:#2d1116",
        }

        def _style_timeline(row):
            colour = LAYER_COLOURS.get(row.get("layer", ""), "")
            return [colour] * len(row)

        st.markdown(f"**{len(timeline_df):,} events** in current view")
        st.dataframe(
            timeline_df.style.apply(_style_timeline, axis=1),
            width="stretch",
            height=500,
        )

        st.markdown("---")
        csv_bytes = timeline_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="⬇️ Download Unified CSV Report",
            data=csv_bytes,
            file_name=f"cloudlure_soc_report_{datetime.now(tz=timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            help="Downloads the current filtered event log as a CSV file for your university report.",
            type="primary",
        )
        st.caption(
            "💡 CSV includes the active filtered kill-chain layers with timestamps (UTC), "
            "source IPs, event types, and forensic detail fields."
        )

        st.markdown("---")
        st.markdown("#### Layer Distribution in Current View")
        if "layer" in timeline_df.columns:
            lc1, lc2, lc3, lc4 = st.columns(4)
            layer_summary = timeline_df["layer"].value_counts()
            for col, layer_key, icon in [
                (lc1, "1. Network Layer (TCP SYN)",          "🔵"),
                (lc2, "2. Web Layer (Port 80)",              "🟢"),
                (lc3, "3. SSH Layer / Cowrie (Port 2222)",   "🟡"),
                (lc4, "4. Cloud IAM & S3 Layer (CloudTrail)","🔴"),
            ]:
                count = layer_summary.get(layer_key, 0)
                col.metric(icon + " " + layer_key.split("(")[0].strip(), f"{count:,} events")


# ═══════════════════════════════════════════════════════════════════════════
# Tab 5 — Attacker Behavior Profiling & Geographic Attribution
# ═══════════════════════════════════════════════════════════════════════════
with tab5:
    st.markdown("### 🧠 Attacker Behavior Profiling & Geographic Attribution")
    st.caption("Identifies source countries, regions, hosting ASNs, behavioral personas, and temporal attack patterns.")

    if unified_df.empty:
        st.info("No telemetry available for behavioral analysis.")
    else:
        unique_ip_tuple = tuple(unified_df["src_ip"].dropna().value_counts().index.tolist())
        geo_df = enrich_ips_geo(unique_ip_tuple)

        beh_rows = []
        for ip, grp in unified_df.groupby("src_ip"):
            if not ip or str(ip).strip() == "":
                continue
            layers_set = set(grp["layer"].dropna().unique())
            details_blob = " ".join(grp["detail"].astype(str).tolist()).lower()
            events_blob = " ".join(grp["event_type"].astype(str).tolist()).lower()

            if "4. Cloud IAM & S3 Layer (CloudTrail)" in layers_set or len(layers_set) >= 3:
                persona = "🔴 APT / Multi-Layer Intruder"
            elif "login" in events_blob or "credential probe" in details_blob:
                persona = "🟠 Credential Harvester / Brute-Forcer"
            elif "2. Web Layer (Port 80)" in layers_set:
                persona = "🟡 Web Vulnerability Crawler"
            else:
                persona = "🔵 Automated Port Scanner"

            beh_rows.append({
                "src_ip": ip,
                "persona": persona,
                "events": len(grp),
                "layers_count": len(layers_set),
                "top_target": grp["target"].mode().iloc[0] if not grp["target"].dropna().empty else "—",
            })

        beh_df = pd.DataFrame(beh_rows)
        if not geo_df.empty:
            beh_df = beh_df.merge(geo_df, on="src_ip", how="left")
            for col in ("country", "region", "city", "isp"):
                beh_df[col] = beh_df[col].fillna("Unknown")
        else:
            beh_df["country"] = "Unknown"
            beh_df["region"] = "Unknown"
            beh_df["city"] = "Unknown"
            beh_df["isp"] = "Unknown"

        g_left, g_right = st.columns(2, gap="large")
        with g_left:
            st.markdown('<div class="chart-header">🌍 Attack Events by Source Country</div>', unsafe_allow_html=True)
            country_chart = (
                beh_df.groupby("country")["events"]
                .sum()
                .nlargest(10)
                .reset_index()
                .rename(columns={"country": "Country", "events": "Events"})
            )
            st.bar_chart(country_chart.set_index("Country"), height=280, width="stretch")

        with g_right:
            st.markdown('<div class="chart-header">🎭 Attacker Behavioral Personas (Unique IPs)</div>', unsafe_allow_html=True)
            persona_chart = (
                beh_df["persona"]
                .value_counts()
                .reset_index()
            )
            persona_chart.columns = ["Behavior Type", "Unique IPs"]
            st.bar_chart(persona_chart.set_index("Behavior Type"), height=280, width="stretch")

        st.markdown("<br>", unsafe_allow_html=True)

        st.markdown('<div class="chart-header">⏱️ Attack Volume by Hour of Day (UTC)</div>', unsafe_allow_html=True)
        ts_valid = unified_df["timestamp"].dropna()
        if not ts_valid.empty:
            hourly = ts_valid.dt.hour.value_counts().reindex(range(24), fill_value=0)
            hourly_df = pd.DataFrame({"Hour (UTC)": [f"{h:02d}:00" for h in range(24)], "Events": hourly.values})
            st.bar_chart(hourly_df.set_index("Hour (UTC)"), height=220, width="stretch")

        st.markdown("<br>", unsafe_allow_html=True)

        st.markdown('<div class="chart-header">🗺️ Regional & ISP/ASN Threat Attribution Breakdown</div>', unsafe_allow_html=True)
        display_beh = (
            beh_df[["src_ip", "country", "region", "isp", "persona", "events", "top_target"]]
            .sort_values("events", ascending=False)
            .head(50)
            .rename(columns={
                "src_ip": "Source IP",
                "country": "Country",
                "region": "Region / State",
                "isp": "ISP / Cloud ASN",
                "persona": "Behavior Profile",
                "events": "Events",
                "top_target": "Primary Target",
            })
        )
        _t3_html_table(
            display_beh,
            widths=["14%", "12%", "13%", "20%", "21%", "8%", "12%"],
            max_height=420,
        )


# ─────────────────────────────────────────────────────────────────────────────
# Background Auto-Refresh Poller (Every 30 Seconds — Loop-Safe)
# ─────────────────────────────────────────────────────────────────────────────
@st.fragment(run_every="30s" if auto_refresh else None)
def _auto_telemetry_poller():
    if not auto_refresh:
        return
    now_epoch = time.time()
    if now_epoch - st.session_state.last_poll_epoch < 30:
        return
    st.session_state.last_poll_epoch = now_epoch
    st.session_state["cache_buster"] = datetime.now(tz=timezone.utc).isoformat()
    load_all_data.clear()
    st.session_state.last_refresh = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    st.rerun()

_auto_telemetry_poller()