import json, time, os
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

st.set_page_config(page_title="RootLens AI",page_icon="🔎",layout="wide")
st.markdown("""
<style>
.stApp{background:#0b1020;color:#e8eef9}
[data-testid="stSidebar"]{background:#111a2e}
.block-container{padding-top:1.4rem;max-width:1500px}
.hero{padding:20px;border:1px solid #293b5b;border-radius:15px;background:linear-gradient(120deg,#1b3152,#111a2e)}
div[data-testid="stMetric"]{background:#14223a;border:1px solid #2a3d5c;padding:12px;border-radius:12px}
</style>
""",unsafe_allow_html=True)

if "sim" not in st.session_state:
    st.session_state.sim=Simulator(); st.session_state.audit=Audit(); st.session_state.report=None
sim=st.session_state.sim; audit=st.session_state.audit
def run():
    gemini_team=GeminiTeam(api_key=api_key,model=model)
    st.session_state.report=RootLens(sim,audit,gemini=gemini_team).investigate()
with st.sidebar:
    st.markdown("## 🔎 ROOTLENS AI")
    page=st.radio("NAVIGATION",["Overview","Live Monitoring","AI Investigation","Incident Simulator","Audit Trail","About"])
    st.divider()
    st.markdown("### AI Agent Configuration")
    env_key=os.getenv("GEMINI_API_KEY","")
    session_key=st.text_input(
        "Gemini API key", type="password", value="",
        placeholder="Paste your Google AI Studio key",
        help="Kept in this Streamlit session; it is not saved to project files."
    )
    api_key=session_key or env_key
    model=st.text_input("Gemini model",value=os.getenv("GEMINI_MODEL","gemini-2.5-flash"))
    if api_key:
        st.success("Gemini key supplied")
    else:
        st.info("No key supplied — local fallback will be used.")
    st.divider()
    st.success("READ-ONLY INVESTIGATION")
    auto=st.toggle("Auto-refresh",value=False)
sim.generate()
latest=pd.DataFrame(sim.latest()); hist=pd.DataFrame(sim.history_list()); status=sim.status()
st.markdown('<div class="hero"><h1 style="margin:0">ROOTLENS AI</h1><p style="color:#aec1dc;margin:5px 0">Autonomous Incident Detection & Root Cause Intelligence</p><b style="color:#5ee0b5">● SYNTHETIC TELEMETRY · READ-ONLY INVESTIGATION</b></div>',unsafe_allow_html=True)

if page=="Overview":
    c=st.columns(4)
    c[0].metric("Services monitored",len(SERVICES))
    c[1].metric("Simulator mode",status["scenario"].upper())
    c[2].metric("Latest report anomalies",len((st.session_state.report or {}).get("anomalies",[])))
    c[3].metric("Telemetry samples",len(hist))
    st.subheader("Service health")
    cols=st.columns(5)
    for i,svc in enumerate(SERVICES):
        row=latest[latest.service==svc].iloc[0]
        with cols[i]:
            st.markdown("**"+svc+"**")
            st.markdown("🟢 Healthy" if row.healthy else "🔴 Degraded")
            st.caption(f"CPU {row.cpu_pct:.0f}% · MEM {row.memory_pct:.0f}%")
            st.caption(f"Latency {row.latency_ms:.0f} ms")
    metric=st.selectbox("Operational metric",["latency_ms","cpu_pct","memory_pct","error_rate_pct","db_connections_pct","requests_per_sec"])
    fig=px.line(hist.tail(220),x="timestamp",y=metric,color="service",title=metric.replace("_"," ").title())
    fig.update_layout(template="plotly_dark",paper_bgcolor="#0b1020",plot_bgcolor="#0b1020",height=380)
    st.plotly_chart(fig,use_container_width=True)
    if st.button("Run investigation now",type="primary"): run(); st.rerun()

elif page=="Live Monitoring":
    st.subheader("Live telemetry")
    for metric in ["cpu_pct","memory_pct","latency_ms","error_rate_pct","db_connections_pct"]:
        fig=px.line(hist.tail(200),x="timestamp",y=metric,color="service",title=metric.replace("_"," ").title())
        fig.update_layout(template="plotly_dark",paper_bgcolor="#0b1020",plot_bgcolor="#0b1020",height=270)
        st.plotly_chart(fig,use_container_width=True)
    st.dataframe(latest,use_container_width=True,hide_index=True)

elif page=="AI Investigation":
    st.subheader("Agentic investigation workflow")
    if st.button("🔍 Run investigation",type="primary"):
        with st.spinner("Agents are inspecting telemetry, logs and events..."): run()
    r=st.session_state.report
    if r:
        st.markdown("### "+r["incident_id"]+" · "+r["severity"])
        st.markdown("**Leading root cause:** "+r["root_cause"])
        a,b=st.columns(2); a.metric("Evidence confidence",str(r["confidence_score"])+"%"); b.metric("Anomaly observations",len(r["anomalies"]))
        st.caption(r["confidence_note"]); st.progress(r["confidence_score"]/100)
        if r.get("ai_mode")=="Gemini live agents":
            st.success("LIVE GEMINI AGENTS ACTIVE")
        else:
            st.warning("LOCAL FALLBACK MODE — add a Gemini API key in the sidebar to activate LLM-powered specialist agents.")
        st.markdown("#### Agent execution")
        for s in r["investigation_steps"]: st.success("✓ **"+s["agent"]+"** — "+s["detail"])
        st.markdown("#### Supporting evidence")
        for e in r["supporting_evidence"]: st.markdown("- "+e)
        st.markdown("#### Contradicting evidence / uncertainty")
        if r["contradicting_evidence"]:
            for e in r["contradicting_evidence"]: st.warning(e)
        else: st.caption("No explicit contradiction identified.")
        st.markdown("#### Live AI specialist analysis")
        analyses=r.get("ai_agent_analyses",{})
        if analyses:
            for agent_key, result in analyses.items():
                mode=result.get("_mode","unknown")
                with st.expander(f"{result.get('_agent',agent_key)} · {mode.upper()}"):
                    st.json({k:v for k,v in result.items() if not k.startswith("_")})
                    if result.get("_reason"): st.caption(result["_reason"])
        st.markdown("#### Candidate root causes")
        st.dataframe(pd.DataFrame(r["candidate_causes"]),use_container_width=True,hide_index=True)
        st.markdown("#### Recommended next steps — not executed")
        for x in r["recommended_actions"]: st.markdown("- "+x)
        st.markdown("#### Detected anomalies")
        st.dataframe(pd.DataFrame(r["anomalies"]),use_container_width=True,hide_index=True)
        st.download_button("Download incident JSON",json.dumps(r,indent=2),file_name=r["incident_id"]+".json",mime="application/json")
    else: st.info("Trigger a scenario, then run an investigation.")

elif page=="Incident Simulator":
    st.subheader("Controlled incident simulator")
    st.warning("These controls affect only local synthetic data. They do not modify external systems.")
    selected=st.selectbox("Scenario",list(SCENARIOS),format_func=lambda x:SCENARIOS[x])
    x,y=st.columns(2)
    if x.button("⚡ Trigger scenario",type="primary",use_container_width=True):
        sim.trigger(selected)
        for _ in range(8): sim.generate()
        st.session_state.report=None; st.success("Scenario activated."); st.rerun()
    if y.button("↺ Reset to normal",use_container_width=True):
        sim.reset(); st.session_state.report=None; st.success("Simulator reset."); st.rerun()
    st.json(sim.status())
    st.markdown("- **Database:** connection pool saturation, timeout logs and downstream latency.\n- **Memory:** increasing memory use and garbage-collection warnings.\n- **Deployment:** release event followed by checkout exceptions and HTTP errors.")
    if st.button("Run investigation for current scenario"): run(); st.rerun()

elif page=="Audit Trail":
    st.subheader("Read-only audit trail")
    st.success("Investigation operations are read-only. Simulator controls only affect local generated data.")
    rows=audit.list()
    if rows:
        st.dataframe(pd.DataFrame(rows[::-1]),use_container_width=True,hide_index=True)
        st.download_button("Download audit JSON",json.dumps(rows,indent=2),"rootlens_audit.json","application/json")
    else: st.info("Run an investigation to populate the audit trail.")

else:
    st.subheader("About RootLens AI")
    st.markdown("""
**Purpose:** turn disconnected operational alerts into an explainable root-cause investigation.

**Implemented capabilities**
- Live synthetic telemetry across five services.
- Statistical threshold and baseline anomaly detection.
- Separate metrics, logs and event investigation agents.
- Timestamp-aware evidence correlation.
- Ranked root-cause hypotheses and evidence-strength score.
- Supporting and contradictory evidence.
- Read-only audit trail and downloadable JSON report.

**Prototype limitation:** this is a local simulated platform, not connected to a real production observability provider. Confidence is a heuristic score, not calibrated probability.
""")
    st.code("streamlit run app.py",language="bash")

if auto:
    time.sleep(2)
    st.rerun()
