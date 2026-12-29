"""RootLens AI FastAPI backend (Level 1 + Level 2, READ-ONLY).

Shared SQLite persistence with Streamlit via DATABASE_PATH (default: rootlens.db).

SAFETY BOUNDARY:
- EXECUTION_ENABLED is permanently False.
- No endpoints exist to apply fixes, restart services, deploy code, execute
  rollback, or update production infrastructure.
- The decision endpoint records a human decision ONLY (reviewer identity is
  self-declared and unauthenticated in local demo mode).
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field

from rootlens.approval import (
    DECISION_STATUSES,
    EXECUTION_ENABLED,
    ApprovalStore,
    export_package_json,
    export_package_markdown,
    export_package_pdf,
)
from rootlens.core import Audit, RootLens, SCENARIOS, SERVICES, Simulator
from rootlens.gemini_agents import GeminiTeam
from rootlens.live import DEFAULT_PROBE_URL, LiveTelemetry
from rootlens.prometheus import PrometheusSource
from rootlens.remediation import RemediationOrchestrator
from rootlens.storage import RootLensStore

app = FastAPI(
    title="RootLens AI API",
    version="2.1",
    description=(
        "Autonomous Incident Detection, Root Cause Intelligence and Safe Remediation Planning API. "
        "READ-ONLY MODE: execution_enabled is permanently False. "
        "Persistence uses shared SQLite storage (DATABASE_PATH); API keys are never stored."
    ),
)

_allowed_origins = [
    o.strip()
    for o in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:8501,http://127.0.0.1:8501",
    ).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

storage = RootLensStore(os.getenv("DATABASE_PATH", "rootlens.db"))
sim = Simulator()
prom = PrometheusSource()
audit = Audit(storage=storage)
approval_store = ApprovalStore(storage=storage)
incident_reports: dict[str, dict[str, Any]] = {}
latest_report: dict[str, Any] | None = None
latest_remediation_package: dict[str, Any] | None = None


class HumanDecisionRequest(BaseModel):
    decision: str = Field(
        ...,
        description=f"Human decision status. One of: {', '.join(DECISION_STATUSES)}",
    )
    reviewer: str = Field(default="Human Reviewer", min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)


class HealthResponse(BaseModel):
    status: str
    project: str
    version: str
    read_only: bool
    execution_enabled: bool
    persistence: str
    database_path: str
    auth_mode: str


# ---- Existing Level 1 Endpoints (preserved) --------------------------------

@app.get("/health", response_model=HealthResponse)
def health():
    return {
        "status": "ok",
        "project": "RootLens AI",
        "version": "2.1",
        "read_only": True,
        "execution_enabled": EXECUTION_ENABLED,
        "persistence": "sqlite",
        "database_path": storage.db_path,
        "auth_mode": "local_demo_unauthenticated",
    }


@app.get("/api/sources/status")
def sources_status():
    return {
        "simulator": sim.status(),
        "prometheus": prom.status(),
        "live_probe_default": DEFAULT_PROBE_URL,
    }


@app.get("/api/metrics/current")
def current():
    return sim.latest()


@app.get("/api/metrics/history")
def history():
    return sim.history_list()


@app.get("/api/services")
def services():
    return list(SERVICES)


@app.get("/api/incidents")
def incidents():
    persisted = storage.list_incidents(limit=50)
    if persisted:
        return persisted
    return [{"id": "SIM-" + sim.status()["scenario"], **sim.status()}]


@app.get("/api/incidents/{incident_id}")
def incident(incident_id: str):
    stored = storage.get_incident(incident_id)
    if stored is not None:
        return stored
    return {"id": incident_id, "status": sim.status(), "metrics": sim.latest()}


@app.post("/api/incidents/{incident_id}/investigate")
def investigate(incident_id: str):
    global latest_report
    active_scenario = sim.status()["scenario"]
    if incident_id.startswith("SIM-"):
        requested_scenario = incident_id[len("SIM-"):]
        if requested_scenario != active_scenario:
            raise HTTPException(
                409,
                f"Incident context mismatch: requested '{incident_id}', "
                f"but simulator is currently in scenario '{active_scenario}'. "
                "Trigger the matching scenario before investigating.",
            )
    existing = storage.get_incident(incident_id)
    if existing is not None and existing.get("data_source") != sim.data_source:
        raise HTTPException(
            409,
            f"Data source mismatch: incident '{incident_id}' belongs to "
            f"'{existing.get('data_source')}', not '{sim.data_source}'.",
        )
    report = RootLens(sim, audit, gemini=GeminiTeam(), storage=storage).investigate()
    report["requested_incident_id"] = incident_id
    latest_report = report
    incident_reports[report["incident_id"]] = report
    return report


@app.get("/api/investigations/latest")
def investigation():
    if latest_report is not None:
        return latest_report
    persisted = storage.latest_incident()
    if persisted is None:
        raise HTTPException(404, "No investigation yet")
    return persisted


@app.get("/api/audit")
def get_audit():
    return audit.list()


@app.get("/api/audit/verify")
def verify_audit():
    return audit.verify_chain()


@app.get("/api/simulator/status")
def status():
    return sim.status()


@app.post("/api/simulator/trigger/{scenario}")
def trigger(scenario: str):
    if scenario not in SCENARIOS:
        raise HTTPException(400, "Use database, memory or deployment")
    sim.trigger(scenario)
    for _ in range(8):
        sim.generate()
    return sim.status()


@app.post("/api/simulator/reset")
def reset():
    sim.reset()
    return sim.status()


@app.get("/api/reports/latest")
def report():
    if latest_report is not None:
        return latest_report
    persisted = storage.latest_incident()
    if persisted is None:
        raise HTTPException(404, "No report yet")
    return persisted


# ---- Level 2 Endpoints (READ-ONLY / RECOMMENDATION ONLY) -------------------

@app.post("/api/incidents/{incident_id}/remediation-plan")
def generate_remediation_plan(incident_id: str):
    """Run all 6 Level 2 specialist agents + verifier for a completed Level 1 report.

    Always stops at PENDING_HUMAN_APPROVAL with execution_enabled=False.
    """
    global latest_remediation_package
    target = incident_reports.get(incident_id) or storage.get_incident(incident_id)
    if target is None:
        if latest_report is not None and latest_report.get("incident_id") == incident_id:
            target = latest_report
        else:
            raise HTTPException(
                404,
                f"No completed Level 1 incident report found for incident_id '{incident_id}'. "
                "Run POST /api/incidents/{id}/investigate first.",
            )
    orchestrator = RemediationOrchestrator(
        audit=audit,
        gemini=GeminiTeam(),
        approval_store=approval_store,
    )
    try:
        pkg = orchestrator.run(target)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    latest_remediation_package = pkg
    return pkg


@app.get("/api/remediation/latest")
def remediation_latest(data_source: str | None = None):
    pkg = approval_store.latest(data_source=data_source)
    if pkg is None:
        raise HTTPException(404, "No remediation plan generated yet")
    return pkg


@app.get("/api/approval/latest")
def approval_latest(data_source: str | None = None):
    pkg = approval_store.latest(data_source=data_source)
    if pkg is None:
        raise HTTPException(404, "No approval package generated yet")
    return pkg


@app.get("/api/approval/{package_id}")
def approval_by_id(package_id: str):
    pkg = approval_store.get(package_id)
    if pkg is None:
        raise HTTPException(404, f"Approval package '{package_id}' not found")
    return pkg


@app.post("/api/approval/{package_id}/decision")
def record_approval_decision(package_id: str, payload: HumanDecisionRequest):
    """Record a human decision ONLY. Never executes any infrastructure or remediation action."""
    try:
        updated = approval_store.record_decision(
            package_id=package_id,
            decision=payload.decision,
            reviewer=payload.reviewer,
            notes=payload.notes,
            audit=audit,
        )
    except KeyError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return updated


@app.get("/api/approval/{package_id}/export/{fmt}")
def export_approval_package(package_id: str, fmt: str):
    pkg = approval_store.get(package_id)
    if pkg is None:
        raise HTTPException(404, f"Approval package '{package_id}' not found")
    norm_fmt = fmt.lower().strip()
    if norm_fmt == "json":
        return Response(
            content=export_package_json(pkg),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{package_id}.json"'},
        )
    if norm_fmt in ("md", "markdown"):
        return PlainTextResponse(
            content=export_package_markdown(pkg),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{package_id}.md"'},
        )
    if norm_fmt == "pdf":
        return Response(
            content=export_package_pdf(pkg),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{package_id}.pdf"'},
        )
    raise HTTPException(400, "Unsupported format. Use json, md, or pdf.")


@app.get("/api/remediation/audit")
def remediation_audit():
    return audit.list_remediation()
