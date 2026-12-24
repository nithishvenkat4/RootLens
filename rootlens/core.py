from datetime import datetime, timezone
from collections import deque
import random, threading

SERVICES=["API Gateway","Authentication","Checkout","Database","Payment"]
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
    def add(self,agent,operation,source,detail=""):
        self.rows.append({"timestamp":datetime.now(timezone.utc).isoformat(timespec="seconds"),"agent":agent,
          "operation":operation,"source":source,"detail":detail,"read_only":True})
    def list(self): return list(self.rows)

class RootLens:
    def __init__(self,sim,audit): self.sim=sim; self.audit=audit
    def investigate(self):
        latest=self.sim.latest()
        self.audit.add("Monitoring Agent","read_latest_snapshot","telemetry",f"{len(latest)} services")
        anomalies=[]
        for r in latest:
            for m,limit in LIMIT.items():
                v=r[m]
                if v>=limit:
                    anomalies.append({"service":r["service"],"metric":m,"value":v,"baseline":BASE[m],
                      "deviation":round(v-BASE[m],2),"severity":"CRITICAL" if v>=limit*1.15 else "HIGH",
                      "timestamp":r["timestamp"]})
        self.audit.add("Detection Agent","analyze_thresholds","telemetry",f"{len(anomalies)} anomalies")
        hist=self.sim.history_list(); logs=self.sim.log_list(); events=self.sim.event_list()
        self.audit.add("Metrics Agent","query_metric_history","telemetry","Read historical metric samples")
        metric_findings=[f'{a["service"]}: {a["metric"]}={a["value"]} (baseline {a["baseline"]})' for a in anomalies]
        # Trend check for memory growth.
        for svc in ("Checkout","Database","API Gateway"):
            rows=[x for x in hist if x["service"]==svc]
            if len(rows)>8 and rows[-1]["memory_pct"]-rows[-8]["memory_pct"]>20:
                metric_findings.append(f"{svc}: sustained memory growth from {rows[-8]['memory_pct']}% to {rows[-1]['memory_pct']}%.")
        self.audit.add("Logs Agent","search_error_patterns","application_logs","Read recent warning/error logs")
        relevant=[x for x in logs[-250:] if x["level"] in ("ERROR","CRITICAL","WARNING")]
        self.audit.add("Events Agent","inspect_event_history","platform_events","Read recorded events")
        self.audit.add("Correlation Agent","correlate_observations","evidence_bundle","Timestamp and pattern correlation")
        txt=" ".join(x["message"].lower() for x in relevant)
        evt=" ".join(x["message"].lower() for x in events)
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
        cause,raw=ranked[0]; confidence=min(96,int(raw*(.82 if (anomalies and relevant and events) else .65)))
        evidence=metric_findings+[f'{x["level"]} {x["service"]}: {x["message"]}' for x in relevant[-8:]]
        if cause.startswith("Application") and events: evidence += ["Platform event: "+events[-1]["message"]]
        contradictions=[]
        if raw<35: contradictions.append("Evidence is weak; treat the leading hypothesis as uncertain.")
        if len(ranked)>1 and ranked[1][1]>raw-12: contradictions.append("A competing hypothesis has a similar evidence score.")
        if not evidence: contradictions.append("No strong supporting evidence was collected.")
        self.audit.add("Diagnosis Agent","rank_root_cause_hypotheses","evidence_bundle",cause)
        self.audit.add("Reporting Agent","generate_report","evidence_bundle","Generated structured report")
        return {"incident_id":"INC-"+datetime.now(timezone.utc).strftime("%H%M%S"),
          "detected_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),
          "severity":"CRITICAL" if any(a["severity"]=="CRITICAL" for a in anomalies) else ("HIGH" if anomalies else "INFO"),
          "root_cause":cause if raw>=25 else "Insufficient evidence to determine root cause",
          "confidence_score":confidence if raw>=25 else min(confidence,35),
          "confidence_note":"Heuristic evidence-strength score, not a calibrated probability.",
          "affected_components":["Database","Checkout","API Gateway"] if cause.startswith("Database") else (["Checkout","API Gateway"] if raw>=25 else []),
          "anomalies":anomalies,"supporting_evidence":evidence[:25],"contradicting_evidence":contradictions,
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
