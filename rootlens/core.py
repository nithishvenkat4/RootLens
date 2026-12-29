from datetime import datetime, timezone
from collections import deque
import random, threading

SERVICES=["API Gateway","Authentication","Checkout","Database","Payment"]
SERVICE_DEPENDENCIES={
    "API Gateway":["Authentication","Checkout"],
    "Authentication":["Database"],
    "Checkout":["Database","Payment"],
    "Payment":["Database"],
    "Database":[],
}
SERVICE_BUSINESS_FUNCTIONS={
    "API Gateway":"External request routing, ingress traffic handling, and API access.",
    "Authentication":"User sign-in, session validation, and identity verification.",
    "Checkout":"Order validation, cart confirmation, and checkout transaction workflow.",
    "Database":"Primary persistent state storage and transactional query handling.",
    "Payment":"Payment authorization and transaction settlement integration.",
}
SCENARIOS={"database":"Database connection exhaustion","memory":"Memory pressure / possible leak","deployment":"Faulty application deployment"}
BASE={"cpu_pct":45,"memory_pct":65,"latency_ms":250,"error_rate_pct":2,"db_connections_pct":65}
LIMIT={"cpu_pct":85,"memory_pct":85,"latency_ms":700,"error_rate_pct":8,"db_connections_pct":90}

class Simulator:
    def __init__(self):
        self.history=deque(maxlen=1200); self.logs=deque(maxlen=1200); self.events=deque(maxlen=300)
        self.scenario="normal"; self.tick=0; self.lock=threading.RLock()
        for _ in range(30): self.generate()
    def now(self): return datetime.now(timezone.utc).isoformat(timespec="seconds")
    def trigger(self, scenario):
        if scenario not in SCENARIOS: raise ValueError("Unknown scenario")
        with self.lock:
            self.scenario=scenario; self.tick=0
            msg="Deployment release v2.4.1 started" if scenario=="deployment" else "Simulator injected: "+SCENARIOS[scenario]
            self.events.append({"timestamp":self.now(),"service":"Platform","type":scenario,"message":msg})
            self.logs.append({"timestamp":self.now(),"service":"Platform","level":"WARNING","message":msg})
    def reset(self):
        with self.lock:
            self.scenario="normal"; self.tick=0
            self.events.append({"timestamp":self.now(),"service":"Platform","type":"reset","message":"Simulator reset to normal"})
    def generate(self):
        with self.lock:
            self.tick+=1; t=self.now(); s=self.scenario
            for service in SERVICES:
                cpu=random.uniform(18,48); mem=random.uniform(35,62); lat=random.uniform(90,240)
                err=random.uniform(.1,1.1); db=random.uniform(20,55) if service=="Database" else random.uniform(5,30)
                rps=random.uniform(35,110); healthy=True
                if s=="database":
                    if service=="Database": db=random.uniform(94,100); cpu=random.uniform(72,96); lat=random.uniform(500,1200)
                    if service in ("Checkout","API Gateway"): lat=random.uniform(1200,3200); err=random.uniform(18,43); healthy=False
                    if self.tick%2==0 and service in ("Database","Checkout"):
                        self.logs.append({"timestamp":t,"service":service,"level":"ERROR","message":"Database connection pool exhausted; connection acquisition timeout"})
                elif s=="memory":
                    mem=min(99,55+self.tick*2.4+random.uniform(0,4))
                    if service=="Checkout": lat=random.uniform(700,1700); err=random.uniform(5,17); healthy=mem<92
                    if mem>82 and self.tick%2==0:
                        self.logs.append({"timestamp":t,"service":service,"level":"WARNING","message":"Memory pressure detected; garbage collection duration elevated"})
                elif s=="deployment":
                    if service=="Checkout":
                        err=random.uniform(22,48); lat=random.uniform(650,1800); healthy=False
                        if self.tick%2==0:
                            self.logs.append({"timestamp":t,"service":service,"level":"ERROR","message":"Unhandled application exception: checkout validation regression"})
                    elif service=="API Gateway": err=random.uniform(7,16); lat=random.uniform(300,650)
                self.history.append({"timestamp":t,"service":service,"cpu_pct":round(cpu,2),"memory_pct":round(mem,2),
                    "latency_ms":round(lat,2),"error_rate_pct":round(err,2),"db_connections_pct":round(db,2),
                    "requests_per_sec":round(rps,2),"healthy":healthy})
            if s=="normal" and self.tick%7==0:
                self.logs.append({"timestamp":t,"service":random.choice(SERVICES),"level":"INFO","message":"Health check completed"})
    def latest(self):
        out={}
        for x in reversed(self.history):
            if x["service"] not in out: out[x["service"]]=dict(x)
        return list(out.values())
    def status(self): return {"scenario":self.scenario,"scenario_name":SCENARIOS.get(self.scenario,"Normal operation"),"tick":self.tick}
    def history_list(self): return list(self.history)
    def log_list(self): return list(self.logs)
    def event_list(self): return list(self.events)

class Audit:
    def __init__(self): self.rows=deque(maxlen=2000)
    def add(self,agent,operation,source,detail="",incident_id="",category="investigation"):
        if category == "execution":
            raise ValueError("Execution operations are permanently disabled in RootLens AI.")
        self.rows.append({
          "timestamp":datetime.now(timezone.utc).isoformat(timespec="seconds"),
          "agent":agent,
          "operation":operation,
          "incident_id":incident_id,
          "source":source,
          "detail":detail,
          "category":category,
          "read_only":True
        })
    def list(self): return list(self.rows)
    def list_by_incident(self,incident_id):
        return [r for r in self.rows if r.get("incident_id")==incident_id]
    def list_remediation(self):
        return [r for r in self.rows if r.get("category") in ("recommendation","decision","governance")]

class RootLens:
    def __init__(self,sim,audit,gemini=None):
        self.sim=sim; self.audit=audit; self.gemini=gemini
    def investigate(self):
        incident_id="INC-"+datetime.now(timezone.utc).strftime("%H%M%S%f")[:10]
        detected_at=datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.audit.add("Investigation Orchestrator","level1_investigation_started","telemetry",
                       "Read-only Level 1 investigation started",incident_id=incident_id,category="investigation")
        latest=self.sim.latest()
        self.audit.add("Monitoring Agent","read_latest_snapshot","telemetry",f"{len(latest)} services",
                       incident_id=incident_id,category="read")
        anomalies=[]
        for r in latest:
            for m,limit in LIMIT.items():
                v=r[m]
                if v>=limit:
                    anomalies.append({"service":r["service"],"metric":m,"value":v,"baseline":BASE[m],
                      "deviation":round(v-BASE[m],2),"severity":"CRITICAL" if v>=limit*1.15 else "HIGH",
                      "timestamp":r["timestamp"]})
        self.audit.add("Detection Agent","analyze_thresholds","telemetry",f"{len(anomalies)} anomalies",
                       incident_id=incident_id,category="read")
        hist=self.sim.history_list(); logs=self.sim.log_list(); events=self.sim.event_list()
        self.audit.add("Metrics Agent","query_metric_history","telemetry","Read historical metric samples",
                       incident_id=incident_id,category="read")
        metric_findings=[f'{a["service"]}: {a["metric"]}={a["value"]} (baseline {a["baseline"]})' for a in anomalies]
        # Trend check for memory growth.
        for svc in ("Checkout","Database","API Gateway"):
            rows=[x for x in hist if x["service"]==svc]
            if len(rows)>8 and rows[-1]["memory_pct"]-rows[-8]["memory_pct"]>20:
                metric_findings.append(f"{svc}: sustained memory growth from {rows[-8]['memory_pct']}% to {rows[-1]['memory_pct']}%.")
        self.audit.add("Logs Agent","search_error_patterns","application_logs","Read recent warning/error logs",
                       incident_id=incident_id,category="read")
        relevant=[x for x in logs[-250:] if x["level"] in ("ERROR","CRITICAL","WARNING")]
        self.audit.add("Events Agent","inspect_event_history","platform_events","Read recorded events",
                       incident_id=incident_id,category="read")
        self.audit.add("Correlation Agent","correlate_observations","evidence_bundle","Timestamp and pattern correlation",
                       incident_id=incident_id,category="investigation")
        txt=" ".join(x["message"].lower() for x in relevant)
        evt=" ".join(x["message"].lower() for x in events)

        # Each specialist agent receives source-specific evidence and returns a structured analysis.
        # The raw telemetry/log/event records remain the source of truth; model output cannot add evidence.
        evidence_ids=[]
        for idx, finding in enumerate(metric_findings):
            evidence_ids.append({"id":f"M{idx+1}","source":"metrics","text":finding})
        for idx, finding in enumerate(relevant):
            evidence_ids.append({"id":f"L{idx+1}","source":"logs","text":finding["message"],
                                 "service":finding["service"],"timestamp":finding["timestamp"]})
        for idx, finding in enumerate(events):
            evidence_ids.append({"id":f"E{idx+1}","source":"events","text":finding["message"],
                                 "timestamp":finding["timestamp"]})
        ai_analyses={}
        if self.gemini is not None:
            ai_analyses["metrics"]=self.gemini.metrics_agent({"anomalies":anomalies,"metric_findings":metric_findings})
            ai_analyses["logs"]=self.gemini.logs_agent({"relevant_logs":relevant[-30:]})
            ai_analyses["events"]=self.gemini.events_agent({"events":events[-30:]})
            for key, label in (("metrics","Metrics Investigation Agent"),("logs","Log Investigation Agent"),("events","Event Investigation Agent")):
                self.audit.add(label,"llm_evidence_interpretation" if ai_analyses[key].get("_mode")=="gemini" else "local_fallback",
                               "bounded_evidence_bundle",ai_analyses[key].get("_mode","unknown"),
                               incident_id=incident_id,category="investigation")
        scores={"Database connection pool exhaustion":0,"Memory pressure / possible memory leak":0,"Application regression associated with recent deployment":0}
        names={a["metric"] for a in anomalies}
        if "db_connections_pct" in names: scores["Database connection pool exhaustion"]+=35
        if "timeout" in txt or "exhaust" in txt: scores["Database connection pool exhaustion"]+=35
        if "latency_ms" in names: scores["Database connection pool exhaustion"]+=15
        if "error_rate_pct" in names: scores["Database connection pool exhaustion"]+=10
        if "memory_pct" in names: scores["Memory pressure / possible memory leak"]+=45
        if "memory" in txt or "garbage" in txt: scores["Memory pressure / possible memory leak"]+=30
        if "latency_ms" in names: scores["Memory pressure / possible memory leak"]+=10
        if "deployment" in evt or "release" in evt: scores["Application regression associated with recent deployment"]+=40
        if "error_rate_pct" in names: scores["Application regression associated with recent deployment"]+=25
        if "exception" in txt or "regression" in txt: scores["Application regression associated with recent deployment"]+=35
        ranked=sorted(scores.items(),key=lambda z:z[1],reverse=True)
        candidate_payload=[{"cause":k,"evidence_score":v} for k,v in ranked]
        if self.gemini is not None:
            correlation_input={"anomalies":anomalies,"metric_findings":metric_findings,
                               "relevant_logs":relevant[-30:],"events":events[-30:]}
            ai_analyses["correlation"]=self.gemini.correlation_agent(correlation_input)
            self.audit.add("Cross-source Correlation Agent","llm_cross_source_reasoning" if ai_analyses["correlation"].get("_mode")=="gemini" else "local_fallback",
                           "bounded_evidence_bundle",ai_analyses["correlation"].get("_mode","unknown"),
                           incident_id=incident_id,category="investigation")
            diagnosis_input={"candidate_causes":candidate_payload,"evidence":evidence_ids,
                             "anomalies":anomalies,"correlation":ai_analyses["correlation"]}
            ai_analyses["diagnosis"]=self.gemini.diagnosis_agent(diagnosis_input)
            self.audit.add("Root Cause Diagnosis Agent","llm_hypothesis_selection" if ai_analyses["diagnosis"].get("_mode")=="gemini" else "local_fallback",
                           "bounded_evidence_bundle",ai_analyses["diagnosis"].get("_mode","unknown"),
                           incident_id=incident_id,category="investigation")
        cause,raw=ranked[0]
        if self.gemini is not None and ai_analyses.get("diagnosis",{}).get("_mode")=="gemini":
            proposed=ai_analyses["diagnosis"].get("selected_cause")
            allowed={k for k,v in ranked}
            if proposed in allowed:
                cause=proposed
        confidence=min(96,int(scores.get(cause,raw)*(.82 if (anomalies and relevant and events) else .65)))
        evidence=metric_findings+[f'{x["level"]} {x["service"]}: {x["message"]}' for x in relevant[-8:]]
        if cause.startswith("Application") and events: evidence += ["Platform event: "+events[-1]["message"]]
        if self.gemini is not None:
            ai_analyses["report"]=self.gemini.reporting_agent({
                "root_cause":cause,"confidence_score":confidence,"affected_components":
                ["Database","Checkout","API Gateway"] if cause.startswith("Database") else
                (["Checkout","API Gateway"] if raw>=25 else []),
                "supporting_evidence":evidence[:20],"anomalies":anomalies})
            self.audit.add("Incident Reporting Agent","llm_report_generation" if ai_analyses["report"].get("_mode")=="gemini" else "local_fallback",
                           "validated_incident_evidence",ai_analyses["report"].get("_mode","unknown"),
                           incident_id=incident_id,category="investigation")
        contradictions=[]
        if raw<35: contradictions.append("Evidence is weak; treat the leading hypothesis as uncertain.")
        if len(ranked)>1 and ranked[1][1]>raw-12: contradictions.append("A competing hypothesis has a similar evidence score.")
        if not evidence: contradictions.append("No strong supporting evidence was collected.")
        final_root_cause=cause if raw>=25 else "Insufficient evidence to determine root cause"
        self.audit.add("Diagnosis Agent","rank_root_cause_hypotheses","evidence_bundle",final_root_cause,
                       incident_id=incident_id,category="investigation")
        self.audit.add("Reporting Agent","generate_report","evidence_bundle","Generated structured report",
                       incident_id=incident_id,category="investigation")
        self.audit.add("Investigation Orchestrator","level1_diagnosis_completed","evidence_bundle",
                       f"{final_root_cause} (score={confidence if raw>=25 else min(confidence,35)}%)",
                       incident_id=incident_id,category="investigation")
        return {"incident_id":incident_id,
          "detected_at":detected_at,
          "severity":"CRITICAL" if any(a["severity"]=="CRITICAL" for a in anomalies) else ("HIGH" if anomalies else "INFO"),
          "root_cause":final_root_cause,
          "confidence_score":confidence if raw>=25 else min(confidence,35),
          "confidence_note":"Heuristic evidence-strength score, not a calibrated probability.",
          "affected_components":["Database","Checkout","API Gateway"] if cause.startswith("Database") else (["Checkout","API Gateway"] if raw>=25 else []),
          "anomalies":anomalies,"supporting_evidence":evidence[:25],"contradicting_evidence":contradictions,
          "evidence_register":evidence_ids,
          "ai_agent_analyses":ai_analyses,
          "ai_mode":"Gemini live agents" if self.gemini is not None and any(v.get("_mode")=="gemini" for v in ai_analyses.values()) else "Local fallback",
          "candidate_causes":[{"cause":k,"evidence_score":v} for k,v in ranked],
          "investigation_steps":[{"agent":a,"status":"completed","detail":d} for a,d in [
            ("Monitoring Agent",f"Read {len(latest)} service snapshots."),
            ("Detection Agent",f"Detected {len(anomalies)} abnormal metric observations."),
            ("Metrics Agent",f"Collected {len(metric_findings)} metric findings."),
            ("Logs Agent",f"Collected {len(relevant)} relevant log findings."),
            ("Events Agent",f"Inspected {len(events)} platform events."),
            ("Correlation Agent","Correlated timestamped metrics, logs and events."),
            ("Diagnosis Agent",f"Leading hypothesis: {cause}."),
            ("Reporting Agent","Generated evidence-backed incident report.")]],
          "recommended_actions":["Inspect the affected service's recent resource and request patterns.",
            "Review the supporting logs and timestamps with the service owner.",
            "Validate the leading hypothesis before taking any remediation action."],
          "read_only_verified":True}
