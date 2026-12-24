
import json, time, os, html
import pandas as pd
import plotly.express as px
import streamlit as st
from rootlens.core import Simulator, Audit, RootLens, SERVICES, SCENARIOS
from rootlens.gemini_agents import GeminiTeam

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

st.set_page_config(page_title="RootLens | Incident Intelligence", page_icon="◈", layout="wide", initial_sidebar_state="expanded")

# ---- Visual system ---------------------------------------------------------
st.markdown("""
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
[data-testid="stSidebar"]>div:first-child{padding:1.5rem 1rem}
[data-testid="stSidebar"] [data-testid="stRadio"] label{padding:.55rem .7rem;border-radius:9px;color:#b8c6d7;font-weight:600}
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover{background:#17263a;color:#fff}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-checked="true"]{background:#1a2d46;color:#fff}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p{color:var(--muted)}
.brand{display:flex;align-items:center;gap:10px;padding:4px 6px 18px;border-bottom:1px solid var(--line);margin-bottom:18px}
.brand-mark{width:34px;height:34px;border-radius:10px;background:linear-gradient(145deg,#78b6ff,#4e7fe0);display:flex;align-items:center;justify-content:center;color:#081321;font-size:20px;font-weight:900}
.brand-name{font-weight:800;letter-spacing:.04em;color:#f4f7fb;font-size:15px}
.brand-sub{font-size:10px;letter-spacing:.13em;color:#7890aa;text-transform:uppercase;margin-top:2px}
.section-kicker{font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:#7890aa;font-weight:800;margin:4px 0 10px}
.topline{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding:2px 0 15px;margin-bottom:22px}
.eyebrow{font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:var(--cyan);font-weight:800}
.page-title{font-size:28px;font-weight:800;letter-spacing:-.04em;color:#f3f7fc;margin:4px 0 3px}
.page-sub{font-size:13px;color:var(--muted)}
.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line2);background:#111e2e;color:#b9c9da;padding:7px 11px;border-radius:30px;font-size:11px;font-weight:700}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;background:var(--green);box-shadow:0 0 10px #59d6a277}
.kpi{background:linear-gradient(145deg,#142236,#101a28);border:1px solid var(--line);border-radius:13px;padding:16px 17px;min-height:105px}
.kpi-label{color:#91a5bd;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.kpi-value{font-size:27px;line-height:1.2;font-weight:800;color:#f2f6fb;margin-top:9px;letter-spacing:-.04em}
.kpi-foot{font-size:10px;color:#70869f;margin-top:5px}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:17px 18px}
.panel-title{font-size:14px;font-weight:750;color:#eaf1f8;margin-bottom:3px}
.panel-sub{font-size:11px;color:var(--muted)}
.service-card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;min-height:130px}
.service-name{font-weight:750;font-size:12px;color:#e7eef7}
.service-status{font-size:11px;margin:11px 0 8px;font-weight:700}
.service-meta{font-family:'DM Mono',monospace;font-size:10px;color:#8ea2b9;line-height:1.8}
.status-good{color:var(--green)} .status-bad{color:var(--red)}
.agent-row{display:flex;justify-content:space-between;align-items:center;padding:10px 0;border-bottom:1px solid var(--line);font-size:12px}
.agent-name{color:#dce6f1;font-weight:650}.agent-state{font-family:'DM Mono',monospace;font-size:10px;color:var(--green)}
.evidence{border-left:2px solid #4d8ee8;background:#132238;padding:10px 12px;margin:7px 0;border-radius:0 8px 8px 0;color:#d6e1ed;font-size:12px}
.mono{font-family:'DM Mono',monospace}
.stButton>button,.stDownloadButton>button{border-radius:9px;border:1px solid #304762;background:#17273b;color:#eaf2fb;font-weight:700;min-height:2.55rem}
.stButton>button:hover,.stDownloadButton>button:hover{border-color:#6ea8fe;color:white;background:#203957}
.stButton>button[kind="primary"]{background:#3679c9;border-color:#3679c9;color:white}
.stTextInput input,.stSelectbox div[data-baseweb="select"]>div{border-radius:8px;background:#111d2c}
div[data-testid="stMetric"]{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:12px}
div[data-testid="stMetricLabel"]{color:#9aadc2}
div[data-testid="stMetricValue"]{color:#f1f6fb}
div[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:10px;overflow:hidden}
div[data-testid="stAlert"]{border-radius:10px}
hr{border-color:var(--line)}
h1,h2,h3{letter-spacing:-.025em}
small{color:var(--muted)}
</style>
""", unsafe_allow_html=True)

# ---- Session state and configuration --------------------------------------
if "sim" not in st.session_state:
    st.session_state.sim=Simulator()
    st.session_state.audit=Audit()
    st.session_state.report=None
sim=st.session_state.sim
audit=st.session_state.audit

with st.sidebar:
    st.markdown("""
    <div class="brand">
      <div class="brand-mark">◈</div>
      <div><div class="brand-name">ROOTLENS</div><div class="brand-sub">Incident intelligence</div></div>
    </div>
    <div class="section-kicker">Workspace</div>
    """,unsafe_allow_html=True)
    page=st.radio("Navigation",["Command Center","Live Telemetry","AI Investigation","Incident Lab","Audit Trail","System Notes"],label_visibility="collapsed")
    st.markdown("---")
    st.markdown('<div class="section-kicker">AI connection</div>',unsafe_allow_html=True)
    env_key=os.getenv("GEMINI_API_KEY","")
    session_key=st.text_input("Gemini API key",type="password",value="",placeholder="Paste API key",help="Session-only input. Never commit your key.")
    api_key=session_key or env_key
    model=st.text_input("Model",value=os.getenv("GEMINI_MODEL","gemini-2.5-flash"))
    if api_key:
        st.markdown('<span class="pill"><span class="dot"></span> Key supplied</span>',unsafe_allow_html=True)
    else:
        st.markdown('<span class="pill">○ Local reasoning fallback</span>',unsafe_allow_html=True)
    st.markdown("---")
    st.markdown('<div class="section-kicker">Environment</div>',unsafe_allow_html=True)
    st.caption("Synthetic observability stream")
    st.caption("Investigation permissions: read-only")
    auto=st.toggle("Auto-refresh telemetry",value=False)

def run_investigation():
    team=GeminiTeam(api_key=api_key,model=model)
    st.session_state.report=RootLens(sim,audit,gemini=team).investigate()

sim.generate()
latest=pd.DataFrame(sim.latest())
hist=pd.DataFrame(sim.history_list())
status=sim.status()
degraded=int((~latest["healthy"]).sum()) if not latest.empty else 0
report=st.session_state.report

def header(kicker,title,subtitle,right=None):
    right_html=f'<span class="pill">{right}</span>' if right else ""
    st.markdown(f"""
    <div class="topline">
      <div><div class="eyebrow">{kicker}</div><div class="page-title">{title}</div><div class="page-sub">{subtitle}</div></div>
      <div>{right_html}</div>
    </div>""",unsafe_allow_html=True)

def kpi(label,value,foot):
    st.markdown(f'<div class="kpi"><div class="kpi-label">{label}</div><div class="kpi-value">{value}</div><div class="kpi-foot">{foot}</div></div>',unsafe_allow_html=True)

def chart(data,metric,height=310):
    fig=px.line(data.tail(240),x="timestamp",y=metric,color="service",template="plotly_dark")
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)",height=height,
        margin=dict(l=8,r=8,t=12,b=8),font=dict(family="DM Sans",color="#9eb0c5",size=10),
        legend=dict(orientation="h",y=1.12,x=0),xaxis_title=None,yaxis_title=None,
        hoverlabel=dict(bgcolor="#142236",font_color="#eef4fb")
    )
    fig.update_xaxes(showgrid=False,zeroline=False)
    fig.update_yaxes(gridcolor="#223248",zeroline=False)
    return fig

# ---- Command Center --------------------------------------------------------
if page=="Command Center":
    header("Operations overview","Command Center","A live view of service health, telemetry and incident activity.",
           "● LIVE SIMULATION")
    c=st.columns(4,gap="medium")
    with c[0]: kpi("Services monitored",str(len(SERVICES)),"Across the application stack")
    with c[1]: kpi("Degraded services",str(degraded),"Current service health")
    with c[2]: kpi("Active scenario",status["scenario"].replace("_"," ").title(),"Synthetic incident state")
    with c[3]: kpi("Telemetry points",f"{len(hist):,}","Collected in this session")
    st.markdown("<div style='height:18px'></div>",unsafe_allow_html=True)
    left,right=st.columns([1.55,1],gap="large")
    with left:
        st.markdown('<div class="panel-title">Service topology</div><div class="panel-sub">Current health across monitored components</div><div style="height:12px"></div>',unsafe_allow_html=True)
        cols=st.columns(5,gap="small")
        for i,svc in enumerate(SERVICES):
            row=latest[latest.service==svc].iloc[0]
            good=bool(row.healthy)
            with cols[i]:
                st.markdown(f"""
                <div class="service-card">
                  <div class="service-name">{html.escape(svc)}</div>
                  <div class="service-status {'status-good' if good else 'status-bad'}">{'● Operational' if good else '● Degraded'}</div>
                  <div class="service-meta">CPU&nbsp; {row.cpu_pct:.0f}%<br>MEM&nbsp; {row.memory_pct:.0f}%<br>LAT&nbsp; {row.latency_ms:.0f} ms</div>
                </div>""",unsafe_allow_html=True)
    with right:
        st.markdown('<div class="panel"><div class="panel-title">Investigation status</div><div class="panel-sub">Most recent diagnostic run</div>',unsafe_allow_html=True)
        if report:
            st.markdown(f"<div style='font-size:22px;font-weight:800;margin-top:15px'>{html.escape(report['incident_id'])}</div>",unsafe_allow_html=True)
            st.markdown(f"<div class='service-status status-bad'>{html.escape(report['severity'])} · {html.escape(report['root_cause'])}</div>",unsafe_allow_html=True)
            st.caption(f"Evidence score: {report['confidence_score']}% · {report.get('ai_mode','Unknown mode')}")
        else:
            st.markdown("<div style='padding:18px 0;color:#8fa2b9;font-size:12px'>No investigation has been run yet.<br>Launch an investigation to generate an evidence-backed diagnosis.</div>",unsafe_allow_html=True)
        st.markdown("</div>",unsafe_allow_html=True)
        if st.button("Run investigation",type="primary",use_container_width=True):
            with st.spinner("Investigating telemetry, logs and events..."):
                run_investigation()
            st.rerun()
    st.markdown("<div style='height:20px'></div>",unsafe_allow_html=True)
    a,b=st.columns([1.55,1],gap="large")
    with a:
        st.markdown('<div class="panel-title">Telemetry trend</div><div class="panel-sub">Latency across services · latest samples</div>',unsafe_allow_html=True)
        st.plotly_chart(chart(hist,"latency_ms",300),use_container_width=True,config={"displayModeBar":False})
    with b:
        st.markdown('<div class="panel-title">Recent platform events</div><div class="panel-sub">Recorded simulator events</div>',unsafe_allow_html=True)
        events=sim.event_list()[-6:][::-1]
        if events:
            for ev in events:
                st.markdown(f"<div class='evidence'><b>{html.escape(ev['service'])}</b> · {html.escape(ev['message'])}<br><span class='mono' style='color:#8196ad'>{html.escape(ev['timestamp'])}</span></div>",unsafe_allow_html=True)
        else:
            st.caption("No platform events recorded.")

# ---- Telemetry -------------------------------------------------------------
elif page=="Live Telemetry":
    header("Observability","Live Telemetry","Inspect the metric stream across services.","● STREAMING")
    selected=st.selectbox("Metric",["latency_ms","cpu_pct","memory_pct","error_rate_pct","db_connections_pct","requests_per_sec"],
                          format_func=lambda x:{"latency_ms":"Request latency (ms)","cpu_pct":"CPU utilization (%)","memory_pct":"Memory utilization (%)","error_rate_pct":"Error rate (%)","db_connections_pct":"Database connections (%)","requests_per_sec":"Requests / second"}[x])
    st.plotly_chart(chart(hist,selected,390),use_container_width=True,config={"displayModeBar":False})
    st.markdown('<div class="panel-title">Latest service snapshot</div><div class="panel-sub">Most recent observation per service</div><div style="height:8px"></div>',unsafe_allow_html=True)
    st.dataframe(latest,use_container_width=True,hide_index=True)
    st.markdown('<div class="panel-title" style="margin-top:20px">Recent telemetry samples</div>',unsafe_allow_html=True)
    st.dataframe(hist.tail(25).sort_values("timestamp",ascending=False),use_container_width=True,hide_index=True)

# ---- Investigation ---------------------------------------------------------
elif page=="AI Investigation":
    header("Diagnosis workspace","AI Investigation","Evidence-led diagnosis from metrics, logs and platform events.",
           "GEMINI" if api_key else "LOCAL FALLBACK")
    top1,top2=st.columns([1,2])
    with top1:
        if st.button("Start investigation",type="primary",use_container_width=True):
            with st.spinner("Specialist agents are investigating..."):
                run_investigation()
            st.rerun()
    with top2:
        st.caption("Agents inspect evidence only. No remediation or production writes are performed.")
    r=st.session_state.report
    if not r:
        st.markdown("""
        <div class="panel" style="padding:30px;text-align:center;margin-top:12px">
          <div style="font-size:34px;color:#6ea8fe">⌕</div>
          <div style="font-size:18px;font-weight:800;margin:8px">No diagnosis generated</div>
          <div class="panel-sub">Run an investigation to inspect service metrics, search logs and correlate platform events.</div>
        </div>""",unsafe_allow_html=True)
    else:
        st.markdown("<div style='height:10px'></div>",unsafe_allow_html=True)
        a,b,c=st.columns([1.4,1,1])
        with a: kpi("Incident",r["incident_id"],r["severity"]+" severity")
        with b: kpi("Evidence score",str(r["confidence_score"])+"%","Heuristic, not probability")
        with c: kpi("Anomalies",str(len(r["anomalies"])),"Threshold observations")
        st.markdown("<div style='height:14px'></div>",unsafe_allow_html=True)
        st.markdown(f"""
        <div class="panel">
          <div class="eyebrow">Leading hypothesis</div>
          <div style="font-size:21px;font-weight:800;margin:7px 0 5px">{html.escape(r['root_cause'])}</div>
          <div class="panel-sub">{html.escape(r.get('confidence_note',''))}</div>
        </div>""",unsafe_allow_html=True)
        st.markdown("<div style='height:15px'></div>",unsafe_allow_html=True)
        if r.get("ai_mode")=="Gemini live agents":
            st.success("Gemini-powered specialist agents contributed to this report.")
        else:
            st.warning("Local fallback mode: Gemini was not available for one or more agent calls.")
        t1,t2,t3,t4=st.tabs(["Evidence","Agent reasoning","Anomalies","Next steps"])
        with t1:
            ev1,ev2=st.columns(2)
            with ev1:
                st.markdown("**Supporting evidence**")
                for e in r["supporting_evidence"]:
                    st.markdown(f"<div class='evidence'>{html.escape(str(e))}</div>",unsafe_allow_html=True)
            with ev2:
                st.markdown("**Uncertainty / contradictions**")
                if r["contradicting_evidence"]:
                    for e in r["contradicting_evidence"]:
                        st.warning(e)
                else: st.caption("No explicit contradiction identified.")
                st.markdown("**Affected components**")
                st.write(", ".join(r.get("affected_components",[])) or "Not established")
        with t2:
            for step in r["investigation_steps"]:
                st.markdown(f"<div class='agent-row'><span class='agent-name'>{html.escape(step['agent'])}</span><span class='agent-state'>● COMPLETE</span></div>",unsafe_allow_html=True)
            for key,result in r.get("ai_agent_analyses",{}).items():
                with st.expander(f"{result.get('_agent',key)} · {result.get('_mode','unknown').upper()}"):
                    st.json({k:v for k,v in result.items() if not k.startswith("_")})
                    if result.get("_reason"): st.caption(result["_reason"])
        with t3:
            st.dataframe(pd.DataFrame(r["anomalies"]),use_container_width=True,hide_index=True)
            st.markdown("**Candidate causes**")
            st.dataframe(pd.DataFrame(r["candidate_causes"]),use_container_width=True,hide_index=True)
        with t4:
            for i,item in enumerate(r["recommended_actions"],1):
                st.markdown(f"<div class='evidence'><b>0{i}</b> &nbsp; {html.escape(item)}</div>",unsafe_allow_html=True)
            report_json=json.dumps(r,indent=2)
            st.download_button("Download incident report (JSON)",report_json,file_name=r["incident_id"]+".json",mime="application/json")

# ---- Incident Lab ----------------------------------------------------------
elif page=="Incident Lab":
    header("Simulation controls","Incident Lab","Inject controlled faults into synthetic telemetry only.","SANDBOX")
    st.warning("Simulator actions change local generated data only. They do not affect external systems.")
    left,right=st.columns([1,1],gap="large")
    with left:
        st.markdown('<div class="panel-title">Choose a fault scenario</div><div class="panel-sub">Each scenario creates a recognizable signal for the agents to investigate.</div><div style="height:12px"></div>',unsafe_allow_html=True)
        selected=st.selectbox("Scenario",list(SCENARIOS),format_func=lambda x:SCENARIOS[x])
        descriptions={
            "database":"Connection pool saturation, acquisition timeouts and downstream latency.",
            "memory":"Gradually rising memory utilization and garbage-collection warnings.",
            "deployment":"A release event followed by checkout exceptions and elevated errors."
        }
        st.markdown(f"<div class='evidence'>{html.escape(descriptions.get(selected,''))}</div>",unsafe_allow_html=True)
        x,y=st.columns(2)
        with x:
            if st.button("Inject scenario",type="primary",use_container_width=True):
                sim.trigger(selected)
                for _ in range(8): sim.generate()
                st.session_state.report=None
                st.rerun()
        with y:
            if st.button("Reset environment",use_container_width=True):
                sim.reset(); st.session_state.report=None; st.rerun()
    with right:
        st.markdown('<div class="panel-title">Environment state</div><div class="panel-sub">Current simulator configuration</div>',unsafe_allow_html=True)
        st.json(status)
        if st.button("Investigate current state",use_container_width=True):
            with st.spinner("Running agent workflow..."):
                run_investigation()
            st.session_state["nav_to_investigation"]=True
            st.rerun()

# ---- Audit -----------------------------------------------------------------
elif page=="Audit Trail":
    header("Governance","Audit Trail","A transparent record of investigation reads and reasoning stages.","READ-ONLY")
    st.caption("Simulator controls are isolated to local synthetic data. Agent investigation operations are read-only.")
    rows=audit.list()
    if rows:
        st.dataframe(pd.DataFrame(rows[::-1]),use_container_width=True,hide_index=True)
        st.download_button("Export audit log",json.dumps(rows,indent=2),"rootlens_audit.json","application/json")
    else:
        st.markdown('<div class="panel"><div class="panel-title">No audit activity yet</div><div class="panel-sub">Run an investigation to populate the read-only audit log.</div></div>',unsafe_allow_html=True)

# ---- System notes ----------------------------------------------------------
else:
    header("Documentation","System Notes","Architecture, operating boundaries and prototype limitations.")
    left,right=st.columns(2,gap="large")
    with left:
        st.markdown('<div class="panel-title">What RootLens does</div>',unsafe_allow_html=True)
        st.markdown("""
- Observes synthetic telemetry from five services.
- Detects threshold breaches and metric trends.
- Investigates metrics, application logs and platform events.
- Correlates evidence and ranks candidate root causes.
- Produces an explainable incident report with uncertainty.
- Records investigation steps in an audit trail.
""")
    with right:
        st.markdown('<div class="panel-title">Safety and limitations</div>',unsafe_allow_html=True)
        st.markdown("""
- Investigation agents are read-only.
- No remediation actions are available to agents.
- Simulator controls affect only local synthetic data.
- Gemini outputs are constrained to supplied evidence and candidate causes.
- Confidence is a heuristic evidence-strength score, not a calibrated probability.
- This prototype is not connected to a real production observability platform.
""")
    st.code("streamlit run app.py",language="bash")

if auto:
    time.sleep(3)
    st.rerun()
