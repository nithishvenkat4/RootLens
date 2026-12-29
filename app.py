"""RootLens AI — Streamlit Operations Console (Level 1 + Level 2, READ-ONLY).

Hard Safety Boundary:
- EXECUTION_ENABLED is permanently False.
- No UI control triggers remediation, restarts, deployments, SQL, or rollbacks.
- Human approval records a decision ONLY.
"""

import html
import json
import os
import time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from rootlens.approval import (
    EXECUTION_ENABLED,
    ApprovalStore,
    export_package_json,
    export_package_markdown,
    export_package_pdf,
)
from rootlens.core import (
    Audit,
    RootLens,
    SCENARIOS,
    SERVICES,
    SERVICE_DEPENDENCIES,
    Simulator,
)
from rootlens.gemini_agents import GeminiTeam
from rootlens.live import DEFAULT_PROBE_URL, LiveTelemetry
from rootlens.prometheus import PrometheusSource
from rootlens.remediation import AGENT_PIPELINE, RemediationOrchestrator
from rootlens.storage import RootLensStore

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:
    pass

st.set_page_config(
    page_title="RootLens | Incident Intelligence",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---- Visual system (preserved dark operations console) ----------------------
st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=DM+Sans:wght@400;500;600;700;800&display=swap');
:root{
 --canvas:#0a0f18; --sidebar:#0d1420; --surface:#111b29; --surface2:#152235;
 --line:#223248; --line2:#2c4059; --text:#edf3fa; --muted:#8fa2b9;
 --blue:#6ea8fe; --cyan:#67d5dc; --green:#59d6a2; --amber:#f0bd68; --red:#f07878;
}
html,body,[class*="css"]{font-family:'DM Sans',sans-serif}
.stApp{background:var(--canvas);color:var(--text)}
[data-testid="stHeader"]{background:rgba(10,15,24,.94)}
[data-testid="stToolbar"],#MainMenu,footer{visibility:hidden}
.block-container{max-width:1500px;padding:1.25rem 2.3rem 3rem}
[data-testid="stSidebar"]{background:var(--sidebar);border-right:1px solid var(--line)}
[data-testid="stSidebar"]>div:first-child{padding:1.3rem 1rem}
[data-testid="stSidebar"] [data-testid="stRadio"] label{padding:.48rem .7rem;border-radius:9px;color:#b8c6d7;font-weight:600;font-size:13px}
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover{background:#17263a;color:#fff}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-checked="true"]{background:#1a2d46;color:#fff}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p{color:var(--muted)}
.brand{display:flex;align-items:center;gap:10px;padding:4px 6px 16px;border-bottom:1px solid var(--line);margin-bottom:16px}
.brand-mark{width:34px;height:34px;border-radius:10px;background:linear-gradient(145deg,#78b6ff,#4e7fe0);display:flex;align-items:center;justify-content:center;color:#081321;font-size:20px;font-weight:900}
.brand-name{font-weight:800;letter-spacing:.04em;color:#f4f7fb;font-size:15px}
.brand-sub{font-size:10px;letter-spacing:.13em;color:#7890aa;text-transform:uppercase;margin-top:2px}
.section-kicker{font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:#7890aa;font-weight:800;margin:6px 0 8px}
.topline{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding:2px 0 15px;margin-bottom:18px;gap:16px;flex-wrap:wrap}
.eyebrow{font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:var(--cyan);font-weight:800}
.page-title{font-size:28px;font-weight:800;letter-spacing:-.04em;color:#f3f7fc;margin:4px 0 3px}
.page-sub{font-size:13px;color:var(--muted)}
.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line2);background:#111e2e;color:#b9c9da;padding:6px 11px;border-radius:30px;font-size:11px;font-weight:700}
.pill-amber{border-color:#855f23;background:#261d0f;color:#f4cb7e}
.pill-red{border-color:#7d3333;background:#261214;color:#f49797}
.pill-green{border-color:#26694e;background:#10251d;color:#7ce2b6}
.pill-cyan{border-color:#24636b;background:#0e2329;color:#82dde3}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;background:var(--green);box-shadow:0 0 10px #59d6a277}
.safety-strip{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;background:linear-gradient(90deg,#181f2e,#1c2130);border:1px solid #6b5324;border-left:4px solid var(--amber);border-radius:10px;padding:10px 14px;margin-bottom:18px;font-size:11px;font-weight:700;color:#f4cb7e;letter-spacing:.04em}
.kpi{background:linear-gradient(145deg,#142236,#101a28);border:1px solid var(--line);border-radius:13px;padding:16px 17px;min-height:105px}
.kpi-label{color:#91a5bd;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.kpi-value{font-size:25px;line-height:1.2;font-weight:800;color:#f2f6fb;margin-top:9px;letter-spacing:-.04em}
.kpi-foot{font-size:10px;color:#70869f;margin-top:5px}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:17px 18px}
.panel-title{font-size:14px;font-weight:750;color:#eaf1f8;margin-bottom:3px}
.panel-sub{font-size:11px;color:var(--muted)}
.service-card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;min-height:130px}
.service-name{font-weight:750;font-size:12px;color:#e7eef7}
.service-status{font-size:11px;margin:11px 0 8px;font-weight:700}
.service-meta{font-family:'DM Mono',monospace;font-size:10px;color:#8ea2b9;line-height:1.8}
.status-good{color:var(--green)} .status-bad{color:var(--red)} .status-warn{color:var(--amber)} .status-info{color:var(--blue)}
.agent-row{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-bottom:1px solid var(--line);font-size:12px;gap:12px}
.agent-name{color:#dce6f1;font-weight:650}
.agent-state{font-family:'DM Mono',monospace;font-size:10px;font-weight:600}
.evidence{border-left:2px solid #4d8ee8;background:#132238;padding:10px 12px;margin:7px 0;border-radius:0 8px 8px 0;color:#d6e1ed;font-size:12px}
.evidence-warn{border-left:2px solid var(--amber);background:#1f1c16;padding:10px 12px;margin:7px 0;border-radius:0 8px 8px 0;color:#f3ddb1;font-size:12px}
.evidence-bad{border-left:2px solid var(--red);background:#231619;padding:10px 12px;margin:7px 0;border-radius:0 8px 8px 0;color:#f4c7c7;font-size:12px}
.evidence-good{border-left:2px solid var(--green);background:#11231d;padding:10px 12px;margin:7px 0;border-radius:0 8px 8px 0;color:#c7f1df;font-size:12px}
.label-chip{display:inline-block;font-family:'DM Mono',monospace;font-size:9.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:2px 7px;border-radius:5px;background:#172a42;color:var(--cyan);border:1px solid var(--line2);margin-bottom:6px}
.mono{font-family:'DM Mono',monospace}
.stButton>button,.stDownloadButton>button{border-radius:9px;border:1px solid #304762;background:#17273b;color:#eaf2fb;font-weight:700;min-height:2.55rem}
.stButton>button:hover,.stDownloadButton>button:hover{border-color:#6ea8fe;color:white;background:#203957}
.stButton>button[kind="primary"]{background:#3679c9;border-color:#3679c9;color:white}
.stTextInput input,.stSelectbox div[data-baseweb="select"]>div,.stTextArea textarea{border-radius:8px;background:#111d2c}
div[data-testid="stMetric"]{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:12px}
div[data-testid="stMetricLabel"]{color:#9aadc2}
div[data-testid="stMetricValue"]{color:#f1f6fb}
div[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:10px;overflow:hidden}
div[data-testid="stAlert"]{border-radius:10px}
hr{border-color:var(--line)}
h1,h2,h3{letter-spacing:-.025em}
small{color:var(--muted)}
</style>
""",
    unsafe_allow_html=True,
)

# ---- Session state initialization ------------------------------------------
NAV_PAGES = [
    "Command Center",
    "Live Telemetry",
    "AI Investigation",
    "Incident Lab",
    "Remediation Center",
    "Risk & Impact",
    "Validation & Rollback",
    "Approval Center",
    "Audit Trail",
    "System Notes",
]

if "sim" not in st.session_state:
    st.session_state.storage = RootLensStore(os.getenv("DATABASE_PATH", "rootlens.db"))
    st.session_state.sim = Simulator()
    st.session_state.live_sim = LiveTelemetry(probe_url=DEFAULT_PROBE_URL)
    st.session_state.prom_sim = PrometheusSource()
    st.session_state.data_source = "Live (psutil + HTTP Probe)"
    st.session_state.last_data_source = "Live (psutil + HTTP Probe)"
    st.session_state.probe_url = DEFAULT_PROBE_URL
    st.session_state.audit = Audit(storage=st.session_state.storage)
    st.session_state.approval_store = ApprovalStore(storage=st.session_state.storage)
    st.session_state.report = None
    st.session_state.approval_package = None
    st.session_state.agent_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}
    st.session_state.nav_page = "Command Center"
if "storage" not in st.session_state:
    st.session_state.storage = RootLensStore(os.getenv("DATABASE_PATH", "rootlens.db"))
if "prom_sim" not in st.session_state:
    st.session_state.prom_sim = PrometheusSource()
if "live_sim" not in st.session_state:
    st.session_state.live_sim = LiveTelemetry(probe_url=DEFAULT_PROBE_URL)
if "data_source" not in st.session_state:
    st.session_state.data_source = "Live (psutil + HTTP Probe)"
if "last_data_source" not in st.session_state:
    st.session_state.last_data_source = st.session_state.data_source
if "probe_url" not in st.session_state:
    st.session_state.probe_url = DEFAULT_PROBE_URL
if "approval_store" not in st.session_state:
    st.session_state.approval_store = ApprovalStore(storage=st.session_state.storage)
if "approval_package" not in st.session_state:
    st.session_state.approval_package = None
if "agent_statuses" not in st.session_state:
    st.session_state.agent_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}
if "nav_page" not in st.session_state:
    st.session_state.nav_page = "Command Center"

# Safe programmatic navigation before radio widget instantiates
if st.session_state.get("pending_nav") in NAV_PAGES:
    st.session_state.nav_page = st.session_state.pop("pending_nav")
elif st.session_state.pop("nav_to_investigation", False):
    st.session_state.nav_page = "AI Investigation"

storage: RootLensStore = st.session_state.storage
synth_sim: Simulator = st.session_state.sim
live_sim: LiveTelemetry = st.session_state.live_sim
prom_sim: PrometheusSource = st.session_state.prom_sim
audit: Audit = st.session_state.audit
approval_store: ApprovalStore = st.session_state.approval_store

# ---- Sidebar ----------------------------------------------------------------
with st.sidebar:
    st.markdown(
        """
    <div class="brand">
      <div class="brand-mark">◈</div>
      <div><div class="brand-name">ROOTLENS</div><div class="brand-sub">Level 1 + 2 Intelligence</div></div>
    </div>
    <div class="section-kicker">Workspace</div>
    """,
        unsafe_allow_html=True,
    )
    page = st.radio(
        "Navigation",
        NAV_PAGES,
        key="nav_page",
        label_visibility="collapsed",
    )
    st.markdown("---")
    st.markdown('<div class="section-kicker">AI connection</div>', unsafe_allow_html=True)
    env_key = os.getenv("GEMINI_API_KEY", "")
    session_key = st.text_input(
        "Gemini API key",
        type="password",
        value="",
        placeholder="Paste API key",
        help="Session-only input. Never logged, exported, or committed.",
    )
    api_key = session_key or env_key
    model = st.text_input("Model", value=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"))
    if api_key:
        st.markdown('<span class="pill pill-green"><span class="dot"></span> Gemini key supplied</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="pill pill-amber">○ LOCAL FALLBACK MODE</span>', unsafe_allow_html=True)
    st.markdown("---")
    st.markdown('<div class="section-kicker">Data source</div>', unsafe_allow_html=True)
    data_source = st.radio(
        "Telemetry source",
        [
            "Live (psutil + HTTP Probe)",
            "Prometheus (Read-Only HTTP GET)",
            "Simulator (Fault Scenarios)",
        ],
        key="data_source",
        label_visibility="collapsed",
    )
    is_live = data_source == "Live (psutil + HTTP Probe)"
    is_prom = data_source == "Prometheus (Read-Only HTTP GET)"

    # Invalidate stale incident/package context whenever data source changes
    if data_source != st.session_state.get("last_data_source"):
        st.session_state.last_data_source = data_source
        st.session_state.report = None
        st.session_state.approval_package = None
        st.session_state.agent_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}
        audit.add(
            "Dashboard",
            "data_source_selected",
            "sidebar",
            f"Switched active data source to {data_source}; invalidated prior session report/package.",
            category="governance",
            data_source="live" if is_live else ("prometheus" if is_prom else "simulator"),
        )

    if is_live:
        probe_input = st.text_input(
            "Probe URL",
            value=st.session_state.probe_url,
            placeholder="https://www.githubstatus.com/api/v2/status.json",
            help="SSRF-hardened read-only HTTP GET probe target (public hosts only).",
        )
        if probe_input.strip() and probe_input.strip() != live_sim.probe_url:
            try:
                live_sim.set_probe_url(probe_input)
                st.session_state.probe_url = live_sim.probe_url
                st.session_state.report = None
                st.session_state.approval_package = None
            except ValueError as exc:
                st.error(str(exc))
        st.markdown('<span class="pill pill-green"><span class="dot"></span> Live psutil + HTTP</span>', unsafe_allow_html=True)
    elif is_prom:
        prom_url = st.text_input(
            "Prometheus URL",
            value=prom_sim.url,
            placeholder="https://prometheus.example.com",
            help="Read-only Prometheus HTTP API endpoint (GET only). Never silently falls back to simulator.",
        )
        if prom_url.strip().rstrip("/") != prom_sim.url:
            prom_sim.configure(prom_url.strip())
            st.session_state.report = None
            st.session_state.approval_package = None
        if prom_sim.connection_state == "connected":
            st.markdown('<span class="pill pill-green"><span class="dot"></span> Prometheus connected</span>', unsafe_allow_html=True)
        elif prom_sim.connection_state == "partial":
            st.markdown('<span class="pill pill-amber">◐ Prometheus partial</span>', unsafe_allow_html=True)
        elif not prom_sim.url:
            st.markdown('<span class="pill pill-amber">○ Prometheus not configured</span>', unsafe_allow_html=True)
        else:
            st.markdown('<span class="pill pill-red">○ Prometheus unavailable</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="pill pill-cyan">○ Simulator active</span>', unsafe_allow_html=True)
    sim = live_sim if is_live else (prom_sim if is_prom else synth_sim)
    st.markdown("---")
    st.markdown('<div class="section-kicker">Safety boundary</div>', unsafe_allow_html=True)
    st.markdown(
        '<span class="pill pill-amber" style="width:100%;justify-content:center">READ-ONLY MODE</span>',
        unsafe_allow_html=True,
    )
    st.caption(f"Execution enabled: `{EXECUTION_ENABLED}`")
    st.caption("No production changes allowed.")
    st.caption(
        "Live psutil + HTTP probe."
        if is_live
        else ("Prometheus HTTP GET." if is_prom else "Synthetic observability stream.")
    )
    auto = st.toggle("Auto-refresh telemetry", value=False)


# ---- Helpers ----------------------------------------------------------------
def run_investigation() -> None:
    team = GeminiTeam(api_key=api_key, model=model)
    st.session_state.report = RootLens(sim, audit, gemini=team, storage=storage).investigate()
    # Invalidate active displayed approval package when a brand-new Level 1 diagnosis runs
    st.session_state.approval_package = None
    st.session_state.agent_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}


def refresh_active_package():
    pkg = st.session_state.approval_package
    if pkg:
        latest_saved = approval_store.get(pkg["approval_package_id"])
        if latest_saved:
            st.session_state.approval_package = latest_saved
            return latest_saved
    return pkg


def header(kicker: str, title: str, subtitle: str, right: str | None = None, right_cls: str = "") -> None:
    right_html = f'<span class="pill {right_cls}">{html.escape(right)}</span>' if right else ""
    st.markdown(
        f"""
    <div class="topline">
      <div><div class="eyebrow">{html.escape(kicker)}</div><div class="page-title">{html.escape(title)}</div><div class="page-sub">{html.escape(subtitle)}</div></div>
      <div>{right_html}</div>
    </div>""",
        unsafe_allow_html=True,
    )


def safety_strip(status_label: str = "WAITING FOR HUMAN APPROVAL") -> None:
    st.markdown(
        f"""
    <div class="safety-strip">
      <span>⚠ RECOMMENDATION ONLY &nbsp;·&nbsp; READ-ONLY MODE &nbsp;·&nbsp; NO PRODUCTION CHANGES</span>
      <span>execution_enabled = False &nbsp;|&nbsp; {html.escape(status_label)}</span>
    </div>""",
        unsafe_allow_html=True,
    )


def kpi(label: str, value: str, foot: str) -> None:
    st.markdown(
        f'<div class="kpi"><div class="kpi-label">{html.escape(label)}</div>'
        f'<div class="kpi-value">{html.escape(str(value))}</div>'
        f'<div class="kpi-foot">{html.escape(foot)}</div></div>',
        unsafe_allow_html=True,
    )


def chart(data: pd.DataFrame, metric: str, height: int = 310):
    if data.empty or metric not in data.columns or data[metric].dropna().empty:
        fig = go.Figure()
        fig.add_annotation(
            text="No live data available for this metric yet.",
            showarrow=False,
            font=dict(color="#8fa2b9", size=12),
        )
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            height=height,
            xaxis=dict(visible=False),
            yaxis=dict(visible=False),
        )
        return fig
    fig = px.line(data.tail(240), x="timestamp", y=metric, color="service", template="plotly_dark")
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=height,
        margin=dict(l=8, r=8, t=12, b=8),
        font=dict(family="DM Sans", color="#9eb0c5", size=10),
        legend=dict(orientation="h", y=1.12, x=0),
        xaxis_title=None,
        yaxis_title=None,
        hoverlabel=dict(bgcolor="#142236", font_color="#eef4fb"),
    )
    fig.update_xaxes(showgrid=False, zeroline=False)
    fig.update_yaxes(gridcolor="#223248", zeroline=False)
    return fig


def state_badge_html(state: str) -> str:
    colors_map = {
        "Completed": "#59d6a2",
        "Fallback": "#f0bd68",
        "Running": "#6ea8fe",
        "Failed": "#f07878",
        "Waiting": "#7890aa",
    }
    col = colors_map.get(state, "#8fa2b9")
    return f"<span class='agent-state' style='color:{col}'>● {html.escape(state.upper())}</span>"


def render_agent_status_rows(statuses: dict[str, str], details: dict[str, str] | None = None) -> str:
    rows = []
    for key, label in AGENT_PIPELINE:
        st_name = statuses.get(key, "Waiting")
        det = (details or {}).get(key, "")
        det_html = f"<div style='font-size:10.5px;color:#7f95ae;margin-top:2px'>{html.escape(det)}</div>" if det else ""
        rows.append(
            f"<div class='agent-row'><div><div class='agent-name'>{html.escape(label)}</div>{det_html}</div>"
            f"{state_badge_html(st_name)}</div>"
        )
    return "<div class='panel' style='padding:6px 14px'>" + "".join(rows) + "</div>"


def risk_pill_class(level: str) -> str:
    lv = str(level).lower()
    if lv in ("critical", "high"):
        return "pill-red"
    if lv == "medium":
        return "pill-amber"
    return "pill-green"


def approval_pill_class(status_val: str) -> str:
    if status_val == "APPROVED_FOR_EXTERNAL_REVIEW":
        return "pill-green"
    if status_val == "REJECTED":
        return "pill-red"
    if status_val == "REQUIRES_REVIEW":
        return "pill-cyan"
    return "pill-amber"


def human_status_label(status_val: str) -> str:
    return status_val.replace("_", " ")


sim.generate()
latest = pd.DataFrame(sim.latest())
hist = pd.DataFrame(sim.history_list())
status = sim.status()
degraded = int((~latest["healthy"]).sum()) if not latest.empty else 0
report = st.session_state.report
pkg = refresh_active_package()

# ============================================================================
# LEVEL 1 PAGES (preserved)
# ============================================================================

if page == "Command Center":
    if is_live:
        cc_badge, cc_cls = "● LIVE READ-ONLY TELEMETRY", "pill-green"
    elif is_prom:
        p_state = status.get("connection_state", "unavailable")
        if p_state == "connected":
            cc_badge, cc_cls = "● PROMETHEUS CONNECTED", "pill-green"
        elif p_state == "partial":
            cc_badge, cc_cls = "◐ PROMETHEUS PARTIAL", "pill-amber"
        elif not status.get("configured"):
            cc_badge, cc_cls = "○ PROMETHEUS NOT CONFIGURED", "pill-amber"
        else:
            cc_badge, cc_cls = "○ PROMETHEUS UNAVAILABLE", "pill-red"
    else:
        cc_badge, cc_cls = "● READ-ONLY SIMULATION", "pill-cyan"
    header(
        "Operations overview",
        "Command Center",
        "Live view of service health, Level 1 root cause diagnosis, and Level 2 approval gate status.",
        cc_badge,
        cc_cls,
    )
    if is_prom and status.get("connection_state") == "unavailable":
        if not status.get("configured"):
            st.info(
                "Prometheus is optional and not configured yet. Enter a read-only `PROMETHEUS_URL` in the sidebar "
                "(or `.env`) to query live Prometheus metrics. RootLens will NOT silently substitute simulated telemetry."
            )
        else:
            st.error(
                f"Prometheus live monitoring unavailable: {status.get('last_error') or 'Server unreachable.'} "
                "RootLens will NOT silently substitute simulated telemetry."
            )
    elif is_prom and status.get("connection_state") == "partial":
        st.warning(
            f"Prometheus partially available — missing/errored metric(s): {', '.join(status.get('missing_metrics', []))}. "
            "Missing metrics are shown as N/A (never treated as zero)."
        )
    c = st.columns(5, gap="small")
    with c[0]:
        kpi("Services monitored", str(len(latest)), "Live host & probe" if is_live else ("Prometheus targets" if is_prom else "Across the application stack"))
    with c[1]:
        kpi("Degraded services", str(degraded), "Current service health")
    with c[2]:
        if is_live:
            lp = status.get("last_probe", {})
            sc = lp.get("status_code")
            probe_label = f"HTTP {sc}" if sc is not None else ("ERR" if lp else "Pending")
            kpi("Probe status", probe_label, f"{lp.get('latency_ms', 0):.0f} ms live GET" if lp else "Live HTTP probe")
        elif is_prom:
            kpi("Prometheus state", status.get("connection_state", "unavailable").title(), "Read-only HTTP GET")
        else:
            kpi("Active scenario", status["scenario"].replace("_", " ").title(), "Synthetic incident state")
    with c[3]:
        kpi("Telemetry points", f"{len(hist):,}", "Collected in this session")
    with c[4]:
        ap_label = human_status_label(pkg["approval_status"]) if pkg else "None yet"
        kpi("Approval gate", ap_label, "execution_enabled = False")

    st.markdown("<div style='height:18px'></div>", unsafe_allow_html=True)
    left, right = st.columns([1.55, 1], gap="large")
    with left:
        st.markdown(
            '<div class="panel-title">Service topology</div>'
            '<div class="panel-sub">Current health across monitored components</div>'
            '<div style="height:12px"></div>',
            unsafe_allow_html=True,
        )
        if latest.empty:
            st.warning("No telemetry snapshots available from the active data source.")
        else:
            svc_names = latest["service"].tolist()
            cols = st.columns(max(len(svc_names), 1), gap="small")
            for i, svc in enumerate(svc_names):
                row = latest[latest.service == svc].iloc[0]
                good = bool(row.healthy)
                cpu_s = f"{row.cpu_pct:.1f}%" if pd.notna(row.cpu_pct) else "N/A"
                mem_s = f"{row.memory_pct:.1f}%" if pd.notna(row.memory_pct) else "N/A"
                lat_s = f"{row.latency_ms:.0f} ms" if pd.notna(row.latency_ms) else "N/A"
                err_s = f"{row.error_rate_pct:.0f}%" if pd.notna(row.error_rate_pct) else "N/A"
                if is_live and svc == "Local Host":
                    meta_html = f"CPU&nbsp; {cpu_s}<br>MEM&nbsp; {mem_s}<br>SRC&nbsp; psutil"
                elif is_live and svc == "HTTP Endpoint":
                    sc = status.get("last_probe", {}).get("status_code")
                    sc_str = str(sc) if sc is not None else "ERR"
                    meta_html = f"LAT&nbsp; {lat_s}<br>ERR&nbsp; {err_s}<br>CODE&nbsp; {sc_str}"
                else:
                    meta_html = f"CPU&nbsp; {cpu_s}<br>MEM&nbsp; {mem_s}<br>LAT&nbsp; {lat_s}"
                with cols[i]:
                    st.markdown(
                        f"""
                    <div class="service-card">
                      <div class="service-name">{html.escape(svc)}</div>
                      <div class="service-status {'status-good' if good else 'status-bad'}">{'● Operational' if good else '● Degraded'}</div>
                      <div class="service-meta">{meta_html}</div>
                    </div>""",
                        unsafe_allow_html=True,
                    )
        if is_live:
            st.caption(f"Live probe target: `{live_sim.probe_url}` · DB pool & remote host CPU/RAM are not exposed by HTTP probes.")
    with right:
        st.markdown(
            '<div class="panel"><div class="panel-title">Investigation &amp; approval status</div>'
            '<div class="panel-sub">Level 1 diagnosis → Level 2 human approval gate</div>',
            unsafe_allow_html=True,
        )
        if report:
            st.markdown(
                f"<div style='font-size:20px;font-weight:800;margin-top:12px'>{html.escape(report['incident_id'])}</div>",
                unsafe_allow_html=True,
            )
            st.markdown(
                f"<div class='service-status status-bad'>{html.escape(report['severity'])} · {html.escape(report['root_cause'])}</div>",
                unsafe_allow_html=True,
            )
            st.caption(f"Evidence score: {report['confidence_score']}% · {report.get('ai_mode','Unknown mode')}")
            if pkg:
                st.markdown(
                    f"<span class='pill {approval_pill_class(pkg['approval_status'])}'>{html.escape(human_status_label(pkg['approval_status']))}</span>",
                    unsafe_allow_html=True,
                )
        else:
            st.markdown(
                "<div style='padding:14px 0;color:#8fa2b9;font-size:12px'>No investigation has been run yet.<br>Inject a fault in Incident Lab or launch an investigation directly.</div>",
                unsafe_allow_html=True,
            )
        st.markdown("</div>", unsafe_allow_html=True)
        b1, b2 = st.columns(2)
        with b1:
            if st.button("Run investigation", type="primary", width="stretch"):
                with st.spinner("Investigating telemetry, logs and events..."):
                    run_investigation()
                st.rerun()
        with b2:
            if st.button("Open Remediation Center", width="stretch"):
                st.session_state["pending_nav"] = "Remediation Center"
                st.rerun()

    st.markdown("<div style='height:20px'></div>", unsafe_allow_html=True)
    a, b = st.columns([1.55, 1], gap="large")
    with a:
        st.markdown(
            '<div class="panel-title">Telemetry trend</div>'
            '<div class="panel-sub">Latency across services · latest samples</div>',
            unsafe_allow_html=True,
        )
        st.plotly_chart(chart(hist, "latency_ms", 300), width="stretch", config={"displayModeBar": False})
    with b:
        events_sub = "Live probe &amp; host events" if is_live else ("Prometheus source events" if is_prom else "Recorded simulator events")
        st.markdown(
            '<div class="panel-title">Recent platform events</div>'
            f'<div class="panel-sub">{events_sub}</div>',
            unsafe_allow_html=True,
        )
        events = sim.event_list()[-6:][::-1]
        if events:
            for ev in events:
                st.markdown(
                    f"<div class='evidence'><b>{html.escape(ev['service'])}</b> · {html.escape(ev['message'])}<br>"
                    f"<span class='mono' style='color:#8196ad'>{html.escape(ev['timestamp'])}</span></div>",
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No platform events recorded.")


elif page == "Live Telemetry":
    header("Observability", "Live Telemetry", "Inspect the metric stream across services.", "● STREAMING", "pill-green")
    selected = st.selectbox(
        "Metric",
        ["latency_ms", "cpu_pct", "memory_pct", "error_rate_pct", "db_connections_pct", "requests_per_sec"],
        format_func=lambda x: {
            "latency_ms": "Request latency (ms)",
            "cpu_pct": "CPU utilization (%)",
            "memory_pct": "Memory utilization (%)",
            "error_rate_pct": "Error rate (%)",
            "db_connections_pct": "Database connections (%)",
            "requests_per_sec": "Requests / second",
        }[x],
    )
    st.plotly_chart(chart(hist, selected, 390), width="stretch", config={"displayModeBar": False})
    st.markdown(
        '<div class="panel-title">Latest service snapshot</div>'
        '<div class="panel-sub">Most recent observation per service</div>'
        '<div style="height:8px"></div>',
        unsafe_allow_html=True,
    )
    st.dataframe(latest, width="stretch", hide_index=True)
    st.markdown('<div class="panel-title" style="margin-top:20px">Recent telemetry samples</div>', unsafe_allow_html=True)
    st.dataframe(hist.tail(25).sort_values("timestamp", ascending=False), width="stretch", hide_index=True)


elif page == "AI Investigation":
    header(
        "Level 1 · Diagnosis workspace",
        "AI Investigation",
        "Evidence-led root cause diagnosis from metrics, logs and platform events.",
        "GEMINI CONFIGURED" if api_key else "LOCAL FALLBACK MODE",
        "pill-green" if api_key else "pill-amber",
    )
    top1, top2, top3 = st.columns([1, 1, 2])
    with top1:
        if st.button("Start investigation", type="primary", width="stretch"):
            with st.spinner("Level 1 specialist agents are investigating..."):
                run_investigation()
            st.rerun()
    with top2:
        if report and st.button("Proceed to Remediation →", width="stretch"):
            st.session_state["pending_nav"] = "Remediation Center"
            st.rerun()
    with top3:
        st.caption("READ-ONLY MODE: Agents inspect evidence only. No remediation or production writes are performed.")

    r = st.session_state.report
    if not r:
        st.markdown(
            """
        <div class="panel" style="padding:30px;text-align:center;margin-top:12px">
          <div style="font-size:34px;color:#6ea8fe">⌕</div>
          <div style="font-size:18px;font-weight:800;margin:8px">No diagnosis generated</div>
          <div class="panel-sub">Run an investigation to inspect service metrics, search logs and correlate platform events.</div>
        </div>""",
            unsafe_allow_html=True,
        )
    else:
        st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)
        a, b, c = st.columns([1.4, 1, 1])
        with a:
            kpi("Incident", r["incident_id"], r["severity"] + " severity")
        with b:
            kpi("Evidence score", str(r["confidence_score"]) + "%", "Heuristic, not probability")
        with c:
            kpi("Anomalies", str(len(r["anomalies"])), "Threshold observations")
        st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
        st.markdown(
            f"""
        <div class="panel">
          <div class="eyebrow">Leading hypothesis</div>
          <div style="font-size:21px;font-weight:800;margin:7px 0 5px">{html.escape(r['root_cause'])}</div>
          <div class="panel-sub">{html.escape(r.get('confidence_note',''))}</div>
        </div>""",
            unsafe_allow_html=True,
        )
        st.markdown("<div style='height:15px'></div>", unsafe_allow_html=True)
        if r.get("ai_mode") == "Gemini live agents":
            st.success("Gemini-powered specialist agents contributed to this report.")
        else:
            st.warning("LOCAL FALLBACK MODE: Gemini was not available for one or more agent calls.")

        t1, t2, t3, t4 = st.tabs(["Evidence", "Agent reasoning", "Anomalies", "Next steps"])
        with t1:
            ev1, ev2 = st.columns(2)
            with ev1:
                st.markdown("**Supporting evidence**")
                for e in r["supporting_evidence"]:
                    st.markdown(f"<div class='evidence'>{html.escape(str(e))}</div>", unsafe_allow_html=True)
            with ev2:
                st.markdown("**Uncertainty / contradictions**")
                if r["contradicting_evidence"]:
                    for e in r["contradicting_evidence"]:
                        st.warning(e)
                else:
                    st.caption("No explicit contradiction identified.")
                st.markdown("**Affected components**")
                st.write(", ".join(r.get("affected_components", [])) or "Not established")
        with t2:
            for step in r["investigation_steps"]:
                st.markdown(
                    f"<div class='agent-row'><span class='agent-name'>{html.escape(step['agent'])}</span>"
                    "<span class='agent-state' style='color:#59d6a2'>● COMPLETE</span></div>",
                    unsafe_allow_html=True,
                )
            for key, result in r.get("ai_agent_analyses", {}).items():
                with st.expander(f"{result.get('_agent', key)} · {result.get('_mode', 'unknown').upper()}"):
                    st.json({k: v for k, v in result.items() if not k.startswith("_")})
                    if result.get("_reason"):
                        st.caption(result["_reason"])
        with t3:
            st.dataframe(pd.DataFrame(r["anomalies"]), width="stretch", hide_index=True)
            st.markdown("**Candidate causes**")
            st.dataframe(pd.DataFrame(r["candidate_causes"]), width="stretch", hide_index=True)
        with t4:
            for i, item in enumerate(r["recommended_actions"], 1):
                st.markdown(f"<div class='evidence'><b>0{i}</b> &nbsp; {html.escape(item)}</div>", unsafe_allow_html=True)
            report_json = json.dumps(r, indent=2)
            st.download_button(
                "Download incident report (JSON)",
                report_json,
                file_name=r["incident_id"] + ".json",
                mime="application/json",
            )


elif page == "Incident Lab":
    if is_live:
        header("Live probe controls", "Incident Lab", "Configure and sample real local host metrics + HTTP probe telemetry.", "LIVE READ-ONLY", "pill-green")
        st.info("Live mode performs read-only psutil reads and HTTP GET probes only. No external state is modified.")
        left, right = st.columns([1, 1], gap="large")
        with left:
            st.markdown(
                '<div class="panel-title">HTTP probe target</div>'
                '<div class="panel-sub">Enter any http:// or https:// URL you want RootLens to monitor live.</div>'
                '<div style="height:12px"></div>',
                unsafe_allow_html=True,
            )
            url_val = st.text_input("Target URL", value=live_sim.probe_url, key="lab_probe_url")
            burst_count = st.slider("Samples to collect", min_value=1, max_value=10, value=5)
            x, y = st.columns(2)
            with x:
                if st.button("Apply URL & probe now", type="primary", width="stretch"):
                    try:
                        live_sim.set_probe_url(url_val)
                        st.session_state.probe_url = live_sim.probe_url
                        with st.spinner(f"Collecting {burst_count} live probe sample(s)..."):
                            for _ in range(burst_count):
                                live_sim.generate()
                        st.session_state.report = None
                        st.session_state.approval_package = None
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))
            with y:
                if st.button("Clear live history", width="stretch"):
                    live_sim.reset()
                    st.session_state.report = None
                    st.session_state.approval_package = None
                    st.rerun()
            st.caption("Tip: switch **Data source** in the sidebar to **Simulator (Fault Scenarios)** anytime to demo repeatable database, memory, or deployment faults.")
        with right:
            st.markdown('<div class="panel-title">Live probe state</div><div class="panel-sub">Most recent host &amp; HTTP probe status</div>', unsafe_allow_html=True)
            st.json(status)
            if st.button("Investigate current live state", width="stretch"):
                with st.spinner("Running Level 1 agent workflow on live telemetry..."):
                    run_investigation()
                st.session_state["pending_nav"] = "AI Investigation"
                st.rerun()
    else:
        header("Simulation controls", "Incident Lab", "Inject controlled faults into synthetic telemetry only.", "SANDBOX", "pill-cyan")
        st.warning("Simulator actions change local generated data only. They do not affect external systems.")
        left, right = st.columns([1, 1], gap="large")
        with left:
            st.markdown(
                '<div class="panel-title">Choose a fault scenario</div>'
                '<div class="panel-sub">Each scenario creates a recognizable signal for Level 1 &amp; Level 2 agents.</div>'
                '<div style="height:12px"></div>',
                unsafe_allow_html=True,
            )
            selected = st.selectbox("Scenario", list(SCENARIOS), format_func=lambda x: SCENARIOS[x])
            descriptions = {
                "database": "Connection pool saturation, acquisition timeouts and downstream latency across Database, Checkout, and API Gateway.",
                "memory": "Gradually rising memory utilization and garbage-collection warnings affecting Checkout latency and errors.",
                "deployment": "A release event followed by unhandled checkout validation exceptions and elevated API Gateway errors.",
            }
            st.markdown(f"<div class='evidence'>{html.escape(descriptions.get(selected,''))}</div>", unsafe_allow_html=True)
            x, y = st.columns(2)
            with x:
                if st.button("Inject scenario", type="primary", width="stretch"):
                    sim.trigger(selected)
                    for _ in range(8):
                        sim.generate()
                    st.session_state.report = None
                    st.session_state.approval_package = None
                    st.session_state.agent_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}
                    st.rerun()
            with y:
                if st.button("Reset environment", width="stretch"):
                    sim.reset()
                    st.session_state.report = None
                    st.session_state.approval_package = None
                    st.session_state.agent_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}
                    st.rerun()
        with right:
            st.markdown('<div class="panel-title">Environment state</div><div class="panel-sub">Current simulator configuration</div>', unsafe_allow_html=True)
            st.json(status)
            if st.button("Investigate current state", width="stretch"):
                with st.spinner("Running Level 1 agent workflow..."):
                    run_investigation()
                st.session_state["pending_nav"] = "AI Investigation"
                st.rerun()


# ============================================================================
# LEVEL 2 PAGES
# ============================================================================

elif page == "Remediation Center":
    header(
        "Level 2 · Safe Remediation Planning",
        "Remediation Center",
        "Generate evidence-grounded remediation recommendations, risks, impact, validation, rollback, and approval package.",
        "GEMINI CONFIGURED" if api_key else "LOCAL FALLBACK MODE",
        "pill-green" if api_key else "pill-amber",
    )
    safety_strip(
        human_status_label(pkg["approval_status"]) if pkg else "WAITING FOR HUMAN APPROVAL"
    )

    if not report:
        st.markdown(
            """
        <div class="panel" style="padding:30px;text-align:center;margin-top:8px">
          <div style="font-size:32px;color:#f0bd68">◈</div>
          <div style="font-size:18px;font-weight:800;margin:8px">No Level 1 incident report available</div>
          <div class="panel-sub">Run a Level 1 diagnosis first so Level 2 agents can analyse grounded evidence and root cause findings.</div>
        </div>""",
            unsafe_allow_html=True,
        )
        if st.button("Go to AI Investigation", type="primary"):
            st.session_state["pending_nav"] = "AI Investigation"
            st.rerun()
    else:
        # Incident Summary Strip
        c1, c2, c3, c4 = st.columns([1.1, 1.8, 0.9, 1.1])
        with c1:
            kpi("Incident ID", report["incident_id"], report["severity"] + " severity")
        with c2:
            kpi("Root cause", report["root_cause"][:32] + ("…" if len(report["root_cause"]) > 32 else ""), report["root_cause"])
        with c3:
            kpi("Confidence", f"{report['confidence_score']}%", "Heuristic score")
        with c4:
            kpi("Affected", str(len(report.get("affected_components", []))), ", ".join(report.get("affected_components", [])) or "None established")

        st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
        left, right = st.columns([1.35, 1], gap="large")

        with left:
            st.markdown(
                "<div class='panel'><div class='panel-title'>Level 1 evidence bundle</div>"
                "<div class='panel-sub'>Source evidence passed to the six Level 2 specialist agents (read-only)</div>",
                unsafe_allow_html=True,
            )
            ev_count = len(report.get("evidence_register", []))
            st.caption(
                f"Evidence register IDs: **{ev_count}** · Supporting items: **{len(report.get('supporting_evidence', []))}** · "
                f"Contradictions: **{len(report.get('contradicting_evidence', []))}** · Level 1 mode: **{report.get('ai_mode', 'Local fallback')}**"
            )
            for item in report.get("supporting_evidence", [])[:5]:
                st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
            gen_btn = st.button("Generate Remediation Plan", type="primary", width="stretch")

        with right:
            st.markdown('<div class="panel-title">Six Level 2 specialist agents</div><div class="panel-sub">Real execution status · stops at human approval gate</div><div style="height:8px"></div>', unsafe_allow_html=True)
            agent_status_placeholder = st.empty()
            live_details: dict[str, str] = {}
            if pkg:
                saved_modes = pkg.get("package_completeness", {}).get("agent_modes", {})
                for k, _ in AGENT_PIPELINE:
                    mode_str = saved_modes.get(k, "")
                    if mode_str:
                        live_details[k] = f"Mode: {mode_str}"
            agent_status_placeholder.markdown(
                render_agent_status_rows(st.session_state.agent_statuses, live_details),
                unsafe_allow_html=True,
            )

        if gen_btn:
            run_statuses = {k: "Waiting" for k, _ in AGENT_PIPELINE}
            run_details: dict[str, str] = {}

            def on_progress(key: str, label: str, state: str, detail: str) -> None:
                run_statuses[key] = state
                run_details[key] = detail
                st.session_state.agent_statuses = dict(run_statuses)
                agent_status_placeholder.markdown(
                    render_agent_status_rows(run_statuses, run_details),
                    unsafe_allow_html=True,
                )

            team = GeminiTeam(api_key=api_key, model=model)
            orchestrator = RemediationOrchestrator(
                audit=audit,
                gemini=team,
                approval_store=approval_store,
            )
            with st.spinner("Running 6 Level 2 specialist agents (read-only recommendation mode)..."):
                new_pkg = orchestrator.run(report, progress_callback=on_progress)
            st.session_state.approval_package = new_pkg
            st.rerun()

        # Display generated remediation recommendation
        pkg = refresh_active_package()
        if pkg:
            rem = pkg["recommended_remediation"]
            comp = pkg.get("package_completeness", {})
            ver = pkg.get("verification_report", {})
            if ver:
                if ver.get("verified"):
                    st.success(f"Cross-agent verification PASSED ({ver.get('checks_passed')}/{ver.get('total_checks')} checks). Reviewer identity is self-declared/unauthenticated in local demo mode.")
                else:
                    st.error(f"Cross-agent verification FAILED: {'; '.join(ver.get('critical_failures', []))}")
            st.markdown("<div style='height:18px'></div>", unsafe_allow_html=True)
            if comp.get("ai_mode") == "Gemini live agents":
                st.success("Gemini-powered Level 2 specialist agents contributed to this approval package. Stopping at human approval gate.")
            else:
                st.warning("LOCAL FALLBACK MODE: Deterministic local specialist reasoning generated this plan. Stopping at human approval gate.")

            if not comp.get("complete", False):
                st.error(f"Package marked incomplete. Missing section(s): {', '.join(comp.get('missing_sections', []))}")

            st.markdown(
                f"""
            <div class="panel">
              <div class="label-chip">AI-GENERATED RECOMMENDATION ONLY · NOT EXECUTED</div>
              <div class="panel-title" style="font-size:18px;margin-top:4px">Primary Remediation Recommendation</div>
              <div style="font-size:14.5px;line-height:1.55;margin:10px 0;color:#edf3fa">{html.escape(rem.get('primary_recommendation',''))}</div>
              <div class="panel-sub" style="line-height:1.55">{html.escape(rem.get('technical_explanation',''))}</div>
              <div style="margin-top:10px;font-size:11.5px;color:#82dde3"><b>Expected outcome:</b> {html.escape(rem.get('expected_outcome',''))}</div>
            </div>""",
                unsafe_allow_html=True,
            )

            st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
            t1, t2, t3, t4 = st.tabs(["Alternatives", "Prerequisites & Side Effects", "Assumptions & Gaps", "Agent JSON Outputs"])
            with t1:
                for alt in rem.get("alternative_recommendations", []):
                    st.markdown(
                        f"<div class='evidence'><b>#{html.escape(str(alt.get('suitability_rank','-')))} &nbsp; {html.escape(str(alt.get('title','')))}</b>"
                        f"<br>{html.escape(str(alt.get('description','')))}"
                        f"<br><span style='color:#93a8c1;font-size:11px'>Trade-offs: {html.escape(str(alt.get('trade_offs','')))}</span></div>",
                        unsafe_allow_html=True,
                    )
            with t2:
                pc, sc = st.columns(2)
                with pc:
                    st.markdown("**Operational prerequisites**")
                    for item in rem.get("prerequisites", []):
                        st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                with sc:
                    st.markdown("**Potential side effects**")
                    for item in rem.get("potential_side_effects", []):
                        st.markdown(f"<div class='evidence-warn'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.caption(f"Evidence references grounded to register IDs: {', '.join(rem.get('evidence_references', [])) or 'None available'}")
            with t3:
                ac, mc = st.columns(2)
                with ac:
                    st.markdown("**Assumptions**")
                    for item in rem.get("assumptions", []):
                        st.markdown(f"<div class='evidence-warn'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                with mc:
                    st.markdown("**Missing information disclosed**")
                    for item in rem.get("missing_information", []):
                        st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
            with t4:
                for label_key, title_txt in (
                    ("recommended_remediation", "Remediation Intelligence Agent"),
                    ("risk_assessment", "Risk Assessment Agent"),
                    ("impact_assessment", "Business Impact Analysis Agent"),
                    ("validation_plan", "Validation Agent"),
                    ("rollback_plan", "Rollback Planning Agent"),
                ):
                    data_obj = pkg.get(label_key, {})
                    mode_tag = data_obj.get("_mode", "local_fallback").upper()
                    with st.expander(f"{title_txt} · {mode_tag}"):
                        st.json({k: v for k, v in data_obj.items() if not k.startswith("_")})
                        if data_obj.get("_reason"):
                            st.caption(data_obj["_reason"])

            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
            n1, n2, n3 = st.columns(3)
            with n1:
                if st.button("View Risk & Impact →", width="stretch"):
                    st.session_state["pending_nav"] = "Risk & Impact"
                    st.rerun()
            with n2:
                if st.button("View Validation & Rollback →", width="stretch"):
                    st.session_state["pending_nav"] = "Validation & Rollback"
                    st.rerun()
            with n3:
                if st.button("Open Approval Center →", type="primary", width="stretch"):
                    st.session_state["pending_nav"] = "Approval Center"
                    st.rerun()


elif page == "Risk & Impact":
    header(
        "Level 2 · Evaluation",
        "Risk & Impact",
        "Heuristic risk assessment across 8 categories and observed vs estimated downstream business impact.",
        "HEURISTIC ASSESSMENT",
        "pill-amber",
    )
    safety_strip(human_status_label(pkg["approval_status"]) if pkg else "WAITING FOR HUMAN APPROVAL")

    if not pkg:
        st.info("No Level 2 remediation plan generated yet. Open **Remediation Center** and click **Generate Remediation Plan**.")
        if st.button("Go to Remediation Center", type="primary"):
            st.session_state["pending_nav"] = "Remediation Center"
            st.rerun()
    else:
        risk = pkg["risk_assessment"]
        imp = pkg["impact_assessment"]

        k1, k2, k3, k4 = st.columns(4)
        with k1:
            kpi("Overall risk level", str(risk.get("risk_level", "Medium")), f"Residual risk: {risk.get('residual_risk')}")
        with k2:
            kpi("Heuristic risk score", f"{risk.get('risk_score', 0)}/100", "Not a measured probability")
        with k3:
            kpi("Impact severity", str(imp.get("severity", "Medium")), "Business exposure")
        with k4:
            kpi("Affected services", str(len(imp.get("affected_services", []))), ", ".join(imp.get("affected_services", [])) or "None")

        st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
        left, right = st.columns([1.05, 1.35], gap="large")
        with left:
            st.markdown('<div class="panel-title">Heuristic risk score</div><div class="panel-sub">Based on failure domain, dependency coupling &amp; change complexity</div>', unsafe_allow_html=True)
            score = int(risk.get("risk_score", 0))
            gauge_color = "#f07878" if score >= 70 else ("#f0bd68" if score >= 45 else "#59d6a2")
            fig_g = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=score,
                    number={"suffix": "/100", "font": {"color": "#edf3fa", "family": "DM Sans", "size": 36}},
                    gauge={
                        "axis": {"range": [0, 100], "tickcolor": "#7f95ae"},
                        "bar": {"color": gauge_color},
                        "bgcolor": "#152235",
                        "bordercolor": "#2c4059",
                        "steps": [
                            {"range": [0, 35], "color": "#112822"},
                            {"range": [35, 65], "color": "#2b2313"},
                            {"range": [65, 100], "color": "#2d1619"},
                        ],
                    },
                )
            )
            fig_g.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#9eb0c5", family="DM Sans"),
                height=250,
                margin=dict(l=34, r=34, t=24, b=10),
            )
            st.plotly_chart(fig_g, width="stretch", config={"displayModeBar": False})
            st.markdown(f"<div class='evidence-warn'><b>Mitigation strategy:</b> {html.escape(risk.get('mitigation_strategy',''))}</div>", unsafe_allow_html=True)

        with right:
            st.markdown('<div class="panel-title">Risk severity by category</div><div class="panel-sub">Likelihood &amp; severity across the 8 required risk dimensions</div>', unsafe_allow_html=True)
            sev_map = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
            risk_rows = risk.get("identified_risks", [])
            if risk_rows:
                df_risk = pd.DataFrame(risk_rows)
                df_risk["sev_num"] = df_risk["severity"].map(sev_map).fillna(2)
                fig_r = px.bar(
                    df_risk,
                    x="sev_num",
                    y="category",
                    orientation="h",
                    color="severity",
                    color_discrete_map={"Low": "#59d6a2", "Medium": "#f0bd68", "High": "#f07878", "Critical": "#d94646"},
                    template="plotly_dark",
                )
                fig_r.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    height=265,
                    margin=dict(l=8, r=12, t=10, b=10),
                    xaxis=dict(tickvals=[1, 2, 3, 4], ticktext=["Low", "Medium", "High", "Critical"], title=None, gridcolor="#223248"),
                    yaxis=dict(title=None),
                    legend_title=None,
                )
                st.plotly_chart(fig_r, width="stretch", config={"displayModeBar": False})
            st.caption(risk.get("risk_score_note", "Heuristic assessment, not a measured probability."))

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        st.markdown('<div class="panel-title">Detailed risk register</div>', unsafe_allow_html=True)
        if risk.get("identified_risks"):
            st.dataframe(pd.DataFrame(risk["identified_risks"]), width="stretch", hide_index=True)

        st.markdown("---")
        st.markdown('<div class="panel-title" style="font-size:18px">Business impact &amp; blast radius</div>', unsafe_allow_html=True)
        st.caption(imp.get("observed_vs_estimated_note", "No fabricated financial losses or customer counts."))

        b1, b2 = st.columns([1.2, 1], gap="large")
        with b1:
            st.markdown(f"<div class='panel'><div class='label-chip'>BLAST RADIUS</div><div style='font-size:16px;font-weight:800;margin-bottom:6px'>{html.escape(imp.get('blast_radius',''))}</div><div style='font-size:13px;color:#d6e1ed;line-height:1.5'>{html.escape(imp.get('user_impact',''))}</div><div style='font-size:12px;color:#8fa2b9;margin-top:8px'>{html.escape(imp.get('impact_explanation',''))}</div></div>", unsafe_allow_html=True)
            st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)
            dc1, dc2 = st.columns(2)
            with dc1:
                st.markdown("**Direct impact (OBSERVED)**")
                for d in imp.get("direct_impact", []):
                    st.markdown(f"<div class='evidence-bad'>{html.escape(str(d))}</div>", unsafe_allow_html=True)
            with dc2:
                st.markdown("**Downstream impact (ESTIMATED)**")
                for d in imp.get("downstream_impact", []):
                    st.markdown(f"<div class='evidence-warn'>{html.escape(str(d))}</div>", unsafe_allow_html=True)
        with b2:
            st.markdown("**Service dependency exposure map**")
            affected_set = set(imp.get("affected_services", []))
            topo_rows = []
            for svc in SERVICES:
                deps = SERVICE_DEPENDENCIES.get(svc, [])
                if svc in affected_set:
                    state = "Directly Affected (Observed)"
                    score_v = 3
                elif any(d in affected_set for d in deps):
                    state = "Downstream Dependency (Estimated)"
                    score_v = 2
                else:
                    state = "Unimpacted in Snapshot"
                    score_v = 1
                topo_rows.append({"Service": svc, "Exposure": state, "Level": score_v, "Depends On": ", ".join(deps) or "None"})
            df_topo = pd.DataFrame(topo_rows)
            fig_t = px.bar(
                df_topo,
                x="Level",
                y="Service",
                orientation="h",
                color="Exposure",
                color_discrete_map={
                    "Directly Affected (Observed)": "#f07878",
                    "Downstream Dependency (Estimated)": "#f0bd68",
                    "Unimpacted in Snapshot": "#59d6a2",
                },
                template="plotly_dark",
            )
            fig_t.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                height=240,
                margin=dict(l=8, r=10, t=10, b=10),
                xaxis=dict(tickvals=[1, 2, 3], ticktext=["Normal", "Downstream", "Direct"], title=None, gridcolor="#223248"),
                yaxis=dict(title=None),
                legend=dict(orientation="h", y=1.22, x=0),
                legend_title=None,
            )
            st.plotly_chart(fig_t, width="stretch", config={"displayModeBar": False})
            st.markdown("**Affected business functions**")
            for bf in imp.get("affected_business_functions", []):
                st.markdown(f"<div class='evidence'>{html.escape(str(bf))}</div>", unsafe_allow_html=True)


elif page == "Validation & Rollback":
    header(
        "Level 2 · Verification & Recovery",
        "Validation & Rollback",
        "Measurable post-change verification plan and safe rollback instructions — proposed only, never executed.",
        "PROPOSED PLAN ONLY",
        "pill-cyan",
    )
    safety_strip(human_status_label(pkg["approval_status"]) if pkg else "WAITING FOR HUMAN APPROVAL")

    if not pkg:
        st.info("No Level 2 remediation plan generated yet. Open **Remediation Center** and click **Generate Remediation Plan**.")
        if st.button("Go to Remediation Center", type="primary"):
            st.session_state["pending_nav"] = "Remediation Center"
            st.rerun()
    else:
        val = pkg["validation_plan"]
        rb = pkg["rollback_plan"]
        st.warning("IMPORTANT: All validation checks and rollback steps below are PROPOSED PLANS ONLY. No validation or rollback has been executed by RootLens AI.")

        tab_v, tab_r = st.tabs(["Validation Plan (Proposed)", "Rollback Plan (Proposed)"])
        with tab_v:
            st.markdown(
                f"<div class='panel'><div class='label-chip'>PROPOSED VALIDATION · NOT EXECUTED</div>"
                f"<div class='panel-title' style='font-size:16px'>Validation strategy</div>"
                f"<div style='font-size:13.5px;color:#edf3fa;margin:6px 0'>{html.escape(val.get('validation_strategy',''))}</div>"
                f"<div style='font-size:11.5px;color:#67d5dc'><b>Observation window:</b> {html.escape(val.get('observation_window',''))}</div></div>",
                unsafe_allow_html=True,
            )
            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
            v1, v2 = st.columns(2, gap="large")
            with v1:
                st.markdown("**Pre-remediation baseline checks**")
                for item in val.get("pre_checks", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Metrics to monitor**")
                for item in val.get("metrics_to_monitor", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Dependency checks**")
                for item in val.get("dependency_checks", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
            with v2:
                st.markdown("**Post-remediation verification checks**")
                for item in val.get("post_checks", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Expected results**")
                for item in val.get("expected_results", []):
                    st.markdown(f"<div class='evidence-good'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Regression checks**")
                for item in val.get("regression_checks", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)

            sc1, sc2 = st.columns(2, gap="large")
            with sc1:
                st.markdown("**Success criteria**")
                for item in val.get("success_criteria", []):
                    st.markdown(f"<div class='evidence-good'>✓ {html.escape(str(item))}</div>", unsafe_allow_html=True)
            with sc2:
                st.markdown("**Failure criteria (escalate / evaluate rollback)**")
                for item in val.get("failure_criteria", []):
                    st.markdown(f"<div class='evidence-bad'>✕ {html.escape(str(item))}</div>", unsafe_allow_html=True)
            st.caption(val.get("validation_notes", "Proposed validation plan only — NOT executed."))

        with tab_r:
            st.markdown(
                f"<div class='panel'><div class='label-chip'>PROPOSED ROLLBACK · NOT EXECUTED</div>"
                f"<div class='panel-title' style='font-size:16px'>Rollback strategy</div>"
                f"<div style='font-size:13.5px;color:#edf3fa;margin:6px 0'>{html.escape(rb.get('rollback_strategy',''))}</div>"
                f"<div style='font-size:11.5px;color:#f0bd68'><b>Responsible human role:</b> {html.escape(rb.get('responsible_role',''))}</div></div>",
                unsafe_allow_html=True,
            )
            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
            r1, r2 = st.columns(2, gap="large")
            with r1:
                st.markdown("**Rollback trigger conditions**")
                for item in rb.get("rollback_triggers", []):
                    st.markdown(f"<div class='evidence-bad'>⚑ {html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Recovery steps (for human operators)**")
                for idx, item in enumerate(rb.get("recovery_steps", []), 1):
                    st.markdown(f"<div class='evidence'><b>0{idx}</b> &nbsp; {html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Previous-state prerequisites**")
                for item in rb.get("prerequisites", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
            with r2:
                st.markdown("**Data safety considerations**")
                for item in rb.get("data_safety_considerations", []):
                    st.markdown(f"<div class='evidence-warn'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Dependency considerations**")
                for item in rb.get("dependency_considerations", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Recovery verification steps**")
                for item in rb.get("verification_steps", []):
                    st.markdown(f"<div class='evidence-good'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
                st.markdown("**Rollback risks**")
                for item in rb.get("rollback_risks", []):
                    st.markdown(f"<div class='evidence-warn'>{html.escape(str(item))}</div>", unsafe_allow_html=True)
            st.caption(rb.get("rollback_note", "Proposed rollback instructions only — NOT executed."))


elif page == "Approval Center":
    header(
        "Level 2 · Final Human Control Gate",
        "Approval Center",
        "Review the complete remediation approval package and record a human decision. Autonomous workflow stops here.",
        human_status_label(pkg["approval_status"]) if pkg else "WAITING FOR PACKAGE",
        approval_pill_class(pkg["approval_status"]) if pkg else "pill-amber",
    )
    st.markdown(
        """
    <div class="safety-strip" style="border-color:#b44141;border-left-color:#f07878;background:linear-gradient(90deg,#2a1417,#1e151f);color:#f9c4c4">
      <span>🛑 NO PRODUCTION CHANGES WILL BE APPLIED BY ROOTLENS AI.</span>
      <span>READ-ONLY MODE &nbsp;|&nbsp; RECOMMENDATION ONLY &nbsp;|&nbsp; execution_enabled = False</span>
    </div>""",
        unsafe_allow_html=True,
    )

    if not pkg:
        st.info("No approval package is ready yet. Run Level 1 investigation and generate a Level 2 remediation plan first.")
        if st.button("Go to Remediation Center", type="primary"):
            st.session_state["pending_nav"] = "Remediation Center"
            st.rerun()
    else:
        inc_sum = pkg["incident_summary"]
        rem = pkg["recommended_remediation"]
        risk = pkg["risk_assessment"]
        imp = pkg["impact_assessment"]
        val = pkg["validation_plan"]
        rb = pkg["rollback_plan"]
        ev = pkg["evidence_summary"]
        conf = pkg["diagnosis_confidence"]
        comp = pkg.get("package_completeness", {})
        ver = pkg.get("verification_report", {})
        if ver:
            if ver.get("verified"):
                st.success(f"Cross-agent verification PASSED ({ver.get('checks_passed')}/{ver.get('total_checks')} checks). Reviewer identity is self-declared/unauthenticated in local demo mode.")
            else:
                st.error(f"Cross-agent verification FAILED: {'; '.join(ver.get('critical_failures', []))}")

        # Top KPIs
        k1, k2, k3, k4 = st.columns(4)
        with k1:
            kpi("Approval package", pkg["approval_package_id"][-14:], pkg["approval_package_id"])
        with k2:
            kpi("Status", human_status_label(pkg["approval_status"]), pkg["approval_status"])
        with k3:
            kpi("Risk level", str(risk.get("risk_level")), f"Score: {risk.get('risk_score')}/100 (heuristic)")
        with k4:
            kpi("Execution enabled", str(pkg["execution_enabled"]), "Hard safety boundary")

        # Export Downloads Bar
        st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
        e1, e2, e3 = st.columns(3)
        with e1:
            st.download_button(
                "Download Approval Package (PDF)",
                data=export_package_pdf(pkg),
                file_name=f"{pkg['approval_package_id']}.pdf",
                mime="application/pdf",
                width="stretch",
                type="primary",
            )
        with e2:
            st.download_button(
                "Download Approval Package (JSON)",
                data=export_package_json(pkg),
                file_name=f"{pkg['approval_package_id']}.json",
                mime="application/json",
                width="stretch",
            )
        with e3:
            st.download_button(
                "Download Approval Package (Markdown)",
                data=export_package_markdown(pkg),
                file_name=f"{pkg['approval_package_id']}.md",
                mime="text/markdown",
                width="stretch",
            )

        st.markdown("---")
        # 10 Organized Sections
        with st.expander("1. Incident overview", expanded=True):
            st.markdown(f"**Incident ID:** `{pkg['incident_id']}` · **Severity:** `{inc_sum.get('severity')}` · **Created:** `{pkg['created_at']}` · **AI Mode:** `{comp.get('ai_mode')}` · **Complete:** `{comp.get('complete')}`")
            st.write(inc_sum.get("executive_brief", ""))
            st.write("**Affected components:**", ", ".join(inc_sum.get("affected_components", [])) or "Not established")

        with st.expander("2. Root cause and evidence", expanded=True):
            st.markdown(f"**Diagnosed Root Cause:** {pkg['root_cause']}")
            st.markdown(f"**Heuristic Confidence Score:** {conf.get('score')}% — *{conf.get('note')}*")
            ec1, ec2 = st.columns(2)
            with ec1:
                st.markdown("**Observed Supporting Evidence**")
                for s in ev.get("supporting_evidence", [])[:12]:
                    st.markdown(f"<div class='evidence'>{html.escape(str(s))}</div>", unsafe_allow_html=True)
            with ec2:
                st.markdown("**Contradictions & Disclosed Gaps**")
                for s in ev.get("contradicting_evidence", []):
                    st.markdown(f"<div class='evidence-warn'>{html.escape(str(s))}</div>", unsafe_allow_html=True)
                for s in ev.get("missing_evidence_disclosed", []):
                    st.markdown(f"<div class='evidence'>{html.escape(str(s))}</div>", unsafe_allow_html=True)

        with st.expander("3. Proposed remediation (AI Recommendation Only)", expanded=True):
            st.markdown("<div class='label-chip'>RECOMMENDATION ONLY · NOT EXECUTED</div>", unsafe_allow_html=True)
            st.write("**Primary recommendation:**", rem.get("primary_recommendation", ""))
            st.write("**Technical explanation:**", rem.get("technical_explanation", ""))
            st.write("**Expected outcome:**", rem.get("expected_outcome", ""))
            st.markdown("**Prerequisites:** " + "; ".join(rem.get("prerequisites", [])))

        with st.expander("4. Alternative recommendations", expanded=False):
            for alt in pkg.get("alternative_remediations", []):
                st.markdown(
                    f"<div class='evidence'><b>#{html.escape(str(alt.get('suitability_rank','-')))} {html.escape(str(alt.get('title','')))}</b>: "
                    f"{html.escape(str(alt.get('description','')))} <i>(Trade-offs: {html.escape(str(alt.get('trade_offs','')))})</i></div>",
                    unsafe_allow_html=True,
                )

        with st.expander("5. Risk assessment (Heuristic)", expanded=False):
            st.markdown(f"**Overall Risk:** `{risk.get('risk_level')}` · **Score:** `{risk.get('risk_score')}/100` · **Residual Risk:** `{risk.get('residual_risk')}`")
            st.write(risk.get("risk_explanation", ""))
            st.dataframe(pd.DataFrame(risk.get("identified_risks", [])), width="stretch", hide_index=True)

        with st.expander("6. Business impact", expanded=False):
            st.markdown(f"**Severity:** `{imp.get('severity')}` · **Blast Radius:** {imp.get('blast_radius')}")
            st.write("**User Impact:**", imp.get("user_impact"))
            st.caption(imp.get("observed_vs_estimated_note", ""))
            st.markdown("**Direct (Observed):** " + " | ".join(imp.get("direct_impact", [])))
            st.markdown("**Downstream (Estimated):** " + " | ".join(imp.get("downstream_impact", [])))

        with st.expander("7. Validation approach (Proposed — NOT Executed)", expanded=False):
            st.write("**Strategy:**", val.get("validation_strategy"))
            st.write("**Observation Window:**", val.get("observation_window"))
            st.markdown("**Success Criteria:** " + "; ".join(val.get("success_criteria", [])))
            st.markdown("**Failure Criteria:** " + "; ".join(val.get("failure_criteria", [])))

        with st.expander("8. Rollback considerations (Proposed — NOT Executed)", expanded=False):
            st.write("**Strategy:**", rb.get("rollback_strategy"))
            st.write("**Responsible Role:**", rb.get("responsible_role"))
            st.markdown("**Triggers:** " + "; ".join(rb.get("rollback_triggers", [])))
            st.markdown("**Recovery Steps:** " + "; ".join(rb.get("recovery_steps", [])))

        with st.expander("9. Outstanding assumptions", expanded=False):
            for a_item in pkg.get("outstanding_assumptions", []):
                st.markdown(f"<div class='evidence-warn'>{html.escape(str(a_item))}</div>", unsafe_allow_html=True)

        # Section 10: Human Approval Decision Gate
        st.markdown("---")
        st.markdown(
            "<div class='panel-title' style='font-size:18px'>10. Human approval decision</div>"
            "<div class='panel-sub'>Recording a decision updates the approval package status and audit trail ONLY. "
            "No infrastructure, deployment, configuration, or database action is executed.</div>",
            unsafe_allow_html=True,
        )
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        for req in pkg.get("human_decision_requirements", []):
            st.markdown(f"<div class='evidence'>{html.escape(str(req))}</div>", unsafe_allow_html=True)

        d_left, d_right = st.columns([1.2, 1], gap="large")
        with d_left:
            reviewer = st.text_input("Reviewer name / role", value="On-Call SRE Lead")
            decision_notes = st.text_area(
                "Decision notes (optional)",
                placeholder="Document reasoning, conditions for external change review, or required follow-ups...",
                height=100,
            )
            btn_a, btn_b, btn_c = st.columns(3)
            with btn_a:
                if st.button("Approve for External Review", type="primary", width="stretch"):
                    updated = approval_store.record_decision(
                        pkg["approval_package_id"],
                        "APPROVED_FOR_EXTERNAL_REVIEW",
                        reviewer=reviewer,
                        notes=decision_notes,
                        audit=audit,
                    )
                    st.session_state.approval_package = updated
                    st.rerun()
            with btn_b:
                if st.button("Request Further Review", width="stretch"):
                    updated = approval_store.record_decision(
                        pkg["approval_package_id"],
                        "REQUIRES_REVIEW",
                        reviewer=reviewer,
                        notes=decision_notes,
                        audit=audit,
                    )
                    st.session_state.approval_package = updated
                    st.rerun()
            with btn_c:
                if st.button("Reject Recommendation", width="stretch"):
                    updated = approval_store.record_decision(
                        pkg["approval_package_id"],
                        "REJECTED",
                        reviewer=reviewer,
                        notes=decision_notes,
                        audit=audit,
                    )
                    st.session_state.approval_package = updated
                    st.rerun()

        with d_right:
            st.markdown("**Recorded decision history**")
            history = pkg.get("decision_history", [])
            if history:
                for entry in reversed(history):
                    st.markdown(
                        f"<div class='evidence-good'><b>{html.escape(entry['decision'])}</b>"
                        f"<br>Reviewer: {html.escape(entry['reviewer'])} · <span class='mono'>{html.escape(entry['timestamp'])}</span>"
                        f"<br>Execution triggered: <b>{entry['execution_triggered']}</b> (no production changes)"
                        + (f"<br>Notes: {html.escape(entry['notes'])}" if entry.get("notes") else "")
                        + "</div>",
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown(
                    "<div class='evidence-warn'><b>WAITING FOR HUMAN APPROVAL</b><br>"
                    "No human decision has been recorded yet. Workflow is halted at the approval gate.</div>",
                    unsafe_allow_html=True,
                )


# ============================================================================
# GOVERNANCE & DOCUMENTATION PAGES (preserved & upgraded)
# ============================================================================

elif page == "Audit Trail":
    header(
        "Governance",
        "Audit Trail",
        "Transparent read-only record of Level 1 investigation, Level 2 reasoning, and human approval decisions.",
        "READ-ONLY AUDIT",
        "pill-green",
    )
    st.caption("All entries verify read_only=True. SHA-256 hash-chained locally in SQLite (tamper-evident, NOT externally immutable).")
    chain_status = audit.verify_chain()
    if chain_status.get("valid"):
        st.success(f"Audit hash chain verified ({chain_status.get('checked', 0)} event(s)).")
    else:
        st.error(f"Audit hash chain integrity issue: {chain_status.get('reason')} at index {chain_status.get('broken_at_index')}")
    rows = audit.list()
    if rows:
        flt = st.selectbox(
            "Filter entries",
            ["All", "Level 1 (Read & Investigation)", "Level 2 (Recommendations & Governance)", "Human Decisions"],
        )
        filtered = rows
        if flt == "Level 1 (Read & Investigation)":
            filtered = [r for r in rows if r.get("category") in ("read", "investigation")]
        elif flt == "Level 2 (Recommendations & Governance)":
            filtered = [r for r in rows if r.get("category") in ("recommendation", "governance")]
        elif flt == "Human Decisions":
            filtered = [r for r in rows if r.get("category") == "decision"]

        st.dataframe(pd.DataFrame(filtered[::-1]), width="stretch", hide_index=True)
        st.download_button(
            "Export audit log (JSON)",
            json.dumps(rows, indent=2),
            "rootlens_audit.json",
            "application/json",
        )
    else:
        st.markdown(
            '<div class="panel"><div class="panel-title">No audit activity yet</div>'
            '<div class="panel-sub">Run an investigation or remediation workflow to populate the read-only audit log.</div></div>',
            unsafe_allow_html=True,
        )


else:
    header("Documentation", "System Notes", "Level 1 + Level 2 architecture, safety boundaries, and prototype limitations.")
    left, right = st.columns(2, gap="large")
    with left:
        st.markdown('<div class="panel-title">What RootLens AI does (Level 1 + Level 2)</div>', unsafe_allow_html=True)
        st.markdown(
            """
- **Level 1 (Detection & Diagnosis):** Observes synthetic telemetry across five services, detects threshold breaches and trends, investigates metrics/logs/events, correlates evidence, ranks candidate root causes, and scores heuristic confidence.
- **Level 2 (Safe Remediation Planning):** Runs six specialist agents:
  1. Remediation Intelligence Agent
  2. Risk Assessment Agent (8 risk categories)
  3. Business Impact Analysis Agent (observed vs estimated)
  4. Validation Agent (proposed measurable plan)
  5. Rollback Planning Agent (proposed recovery instructions)
  6. Human Approval Package Agent
- **Human Approval Gate:** Records human decisions (`APPROVED_FOR_EXTERNAL_REVIEW`, `REQUIRES_REVIEW`, `REJECTED`) and exports complete PDF, JSON, and Markdown packages.
- **Audit Governance:** Logs every agent read, reasoning mode, package creation, and human decision.
"""
        )
    with right:
        st.markdown('<div class="panel-title">Safety boundaries &amp; limitations</div>', unsafe_allow_html=True)
        st.markdown(
            f"""
- **Hard Execution Boundary:** `execution_enabled = {EXECUTION_ENABLED}` permanently across all layers.
- **No Production Changes:** Zero shell execution, deployment, restart, SQL update, or infrastructure mutation tools exist.
- **Approval Does Not Execute:** Approving a package records a human decision for external review only.
- **No Fabricated Facts:** Risk scores and confidence are heuristics; no financial losses, customer counts, or unverified configs are invented.
- **Shared SQLite Persistence:** Incidents, evidence, approval packages, decisions, and SHA-256 hash-chained audit logs persist in `rootlens.db` (shared with FastAPI).
- **Local Fallback:** Full Level 1 + Level 2 workflow runs deterministically even without a Gemini API key.
"""
        )
    st.markdown("---")
    st.code("streamlit run app.py\nuvicorn api:app --reload\npython -m pytest -v", language="bash")

if auto:
    time.sleep(3)
    st.rerun()
