from fastapi import FastAPI, HTTPException
from rootlens.core import Simulator, Audit, RootLens, SCENARIOS
from rootlens.gemini_agents import GeminiTeam
app=FastAPI(title="RootLens AI API",version="1.0")
sim=Simulator(); audit=Audit(); latest_report=None
@app.get("/health")
def health(): return {"status":"ok","project":"RootLens AI"}
@app.get("/api/metrics/current")
def current(): return sim.latest()
@app.get("/api/metrics/history")
def history(): return sim.history_list()
@app.get("/api/services")
def services(): return ["API Gateway","Authentication","Checkout","Database","Payment"]
@app.get("/api/incidents")
def incidents(): return [{"id":"SIM-"+sim.status()["scenario"],**sim.status()}]
@app.get("/api/incidents/{incident_id}")
def incident(incident_id:str): return {"id":incident_id,"status":sim.status(),"metrics":sim.latest()}
@app.post("/api/incidents/{incident_id}/investigate")
def investigate(incident_id:str):
    global latest_report
    latest_report=RootLens(sim,audit,gemini=GeminiTeam()).investigate()
    return latest_report
@app.get("/api/investigations/latest")
def investigation():
    if latest_report is None: raise HTTPException(404,"No investigation yet")
    return latest_report
@app.get("/api/audit")
def get_audit(): return audit.list()
@app.get("/api/simulator/status")
def status(): return sim.status()
@app.post("/api/simulator/trigger/{scenario}")
def trigger(scenario:str):
    if scenario not in SCENARIOS: raise HTTPException(400,"Use database, memory or deployment")
    sim.trigger(scenario)
    for _ in range(8): sim.generate()
    return sim.status()
@app.post("/api/simulator/reset")
def reset(): sim.reset(); return sim.status()
@app.get("/api/reports/latest")
def report():
    if latest_report is None: raise HTTPException(404,"No report yet")
    return latest_report
