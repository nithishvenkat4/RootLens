"""Comprehensive Level 2 tests, API tests, export tests, and safety guarantees."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import api as api_module
from rootlens.approval import (
    ApprovalStore,
    EXECUTION_ENABLED as APPROVAL_EXEC_ENABLED,
    export_package_json,
    export_package_markdown,
    export_package_pdf,
)
from rootlens.core import Audit, RootLens, Simulator
from rootlens.gemini_agents import GeminiTeam, redact_secret
from rootlens.remediation import EXECUTION_ENABLED as REM_EXEC_ENABLED, RemediationOrchestrator
from rootlens.remediation_agents import (
    EXECUTION_ENABLED as AGENT_EXEC_ENABLED,
    Level2SpecialistAgents,
)


def _run_scenario(scenario: str, ticks: int = 12):
    sim = Simulator()
    audit = Audit()
    sim.trigger(scenario)
    for _ in range(ticks):
        sim.generate()
    incident = RootLens(sim, audit).investigate()
    store = ApprovalStore()
    orch = RemediationOrchestrator(audit=audit, gemini=None, approval_store=store)
    pkg = orch.run(incident)
    return incident, pkg, audit, store


# ---- 1-3: Scenario-specific remediation recommendations --------------------

def test_database_scenario_remediation():
    incident, pkg, audit, _ = _run_scenario("database")
    rec = pkg["recommended_remediation"]
    assert "connection pool" in rec["primary_recommendation"].lower()
    assert rec["alternative_recommendations"]
    assert rec["prerequisites"]
    assert rec["affected_services"]
    assert rec["expected_outcome"]
    assert rec["assumptions"]
    assert rec["evidence_references"]
    assert pkg["incident_id"] == incident["incident_id"]
    assert pkg["execution_enabled"] is False
    assert all(r["read_only"] for r in audit.list())


def test_memory_scenario_remediation():
    incident, pkg, _, _ = _run_scenario("memory", ticks=14)
    rec = pkg["recommended_remediation"]
    assert "memory" in rec["primary_recommendation"].lower()
    assert "garbage" in rec["technical_explanation"].lower() or "gc" in rec["technical_explanation"].lower()
    assert pkg["incident_id"] == incident["incident_id"]
    assert pkg["execution_enabled"] is False


def test_deployment_scenario_remediation():
    incident, pkg, _, _ = _run_scenario("deployment")
    rec = pkg["recommended_remediation"]
    combined = (rec["primary_recommendation"] + " " + rec["technical_explanation"]).lower()
    assert "release" in combined or "deployment" in combined or "rollback" in combined
    assert "validation" in combined
    assert pkg["incident_id"] == incident["incident_id"]
    assert pkg["execution_enabled"] is False


# ---- 4-9: Required fields & incident traceability --------------------------

def test_risk_assessment_required_fields():
    _, pkg, _, _ = _run_scenario("database")
    risk = pkg["risk_assessment"]
    for key in (
        "risk_level",
        "risk_score",
        "identified_risks",
        "likelihood",
        "severity",
        "mitigation_strategy",
        "residual_risk",
        "risk_explanation",
    ):
        assert key in risk and risk[key] is not None
    assert risk["risk_level"] in ("Low", "Medium", "High", "Critical")
    assert 0 <= risk["risk_score"] <= 100
    assert len(risk["identified_risks"]) >= 8
    assert "heuristic" in risk["risk_score_note"].lower()


def test_impact_analysis_required_fields():
    _, pkg, _, _ = _run_scenario("database")
    imp = pkg["impact_assessment"]
    for key in (
        "affected_services",
        "affected_business_functions",
        "direct_impact",
        "downstream_impact",
        "user_impact",
        "severity",
        "blast_radius",
        "impact_explanation",
    ):
        assert key in imp and imp[key] is not None
    assert imp["affected_services"]
    assert "not fabricated" in imp["observed_vs_estimated_note"].lower()


def test_validation_plan_required_fields():
    _, pkg, _, _ = _run_scenario("database")
    val = pkg["validation_plan"]
    for key in (
        "validation_strategy",
        "pre_checks",
        "post_checks",
        "metrics_to_monitor",
        "expected_results",
        "success_criteria",
        "failure_criteria",
        "observation_window",
        "validation_notes",
    ):
        assert key in val and val[key]
    assert "not" in val["validation_notes"].lower() or "proposed" in val["validation_notes"].lower()


def test_rollback_plan_required_fields():
    _, pkg, _, _ = _run_scenario("deployment")
    rb = pkg["rollback_plan"]
    for key in (
        "rollback_strategy",
        "rollback_triggers",
        "recovery_steps",
        "prerequisites",
        "data_safety_considerations",
        "verification_steps",
        "rollback_risks",
        "responsible_role",
    ):
        assert key in rb and rb[key]
    assert "not" in rb["rollback_note"].lower() or "proposed" in rb["rollback_note"].lower()


def test_approval_package_complete_and_references_incident():
    incident, pkg, audit, _ = _run_scenario("database")
    for key in (
        "approval_package_id",
        "incident_id",
        "created_at",
        "incident_summary",
        "root_cause",
        "diagnosis_confidence",
        "evidence_summary",
        "recommended_remediation",
        "alternative_remediations",
        "risk_assessment",
        "impact_assessment",
        "validation_plan",
        "rollback_plan",
        "outstanding_assumptions",
        "approval_status",
        "execution_enabled",
    ):
        assert key in pkg
    assert pkg["incident_id"] == incident["incident_id"]
    assert pkg["approval_status"] == "PENDING_HUMAN_APPROVAL"
    assert pkg["execution_enabled"] is False
    assert pkg["package_completeness"]["complete"] is True
    ops = [r["operation"] for r in audit.list()]
    assert "level1_investigation_started" in ops
    assert "level1_diagnosis_completed" in ops
    assert "level2_workflow_started" in ops
    assert "approval_package_created" in ops
    assert "workflow_stopped_at_approval_gate" in ops


# ---- 10: Missing Level 1 report handling -----------------------------------

def test_missing_level1_report_raises_value_error():
    audit = Audit()
    orch = RemediationOrchestrator(audit=audit)
    with pytest.raises(ValueError, match="Missing Level 1"):
        orch.run(None)
    with pytest.raises(ValueError, match="Incomplete Level 1"):
        orch.run({"incident_id": "INC-1"})


# ---- 11-12: Gemini unavailable & invalid JSON fallbacks --------------------

def test_gemini_unavailable_fallback():
    team = GeminiTeam(api_key="")
    assert team.available is False
    sim = Simulator()
    audit = Audit()
    sim.trigger("database")
    for _ in range(10):
        sim.generate()
    incident = RootLens(sim, audit, gemini=team).investigate()
    pkg = RemediationOrchestrator(audit=audit, gemini=team).run(incident)
    assert pkg["package_completeness"]["ai_mode"] == "Local fallback"
    assert all(m == "local_fallback" for m in pkg["package_completeness"]["agent_modes"].values())
    assert pkg["execution_enabled"] is False


class _BrokenJsonClient:
    class _Models:
        @staticmethod
        def generate_content(**kwargs):
            return SimpleNamespace(text="NOT VALID JSON {{{")

    models = _Models()


def test_invalid_gemini_json_handled_safely():
    team = GeminiTeam(api_key="")
    team.api_key = "AIzaDummySecretKeyForTesting1234567890"
    team.client = _BrokenJsonClient()
    sim = Simulator()
    audit = Audit()
    sim.trigger("memory")
    for _ in range(14):
        sim.generate()
    incident = RootLens(sim, audit, gemini=team).investigate()
    pkg = RemediationOrchestrator(audit=audit, gemini=team).run(incident)
    assert pkg["package_completeness"]["complete"] is True
    assert pkg["recommended_remediation"]["_mode"] == "local_fallback"
    assert "AIzaDummySecretKeyForTesting1234567890" not in json.dumps(pkg)
    assert pkg["execution_enabled"] is False


class _HallucinatingEvidenceClient:
    class _Models:
        @staticmethod
        def generate_content(**kwargs):
            return SimpleNamespace(
                text=json.dumps({
                    "primary_recommendation": "Review database connection pool lifecycle.",
                    "technical_explanation": "Grounded explanation.",
                    "evidence_references": ["FAKE-999", "M1"],
                    "risk_level": "ExtremeInvalid",
                    "risk_score": 999,
                })
            )

    models = _Models()


def test_evidence_ids_filtered_and_risk_normalized():
    team = GeminiTeam(api_key="")
    team.client = _HallucinatingEvidenceClient()
    agents = Level2SpecialistAgents(gemini_team=team)
    incident = {
        "incident_id": "INC-TEST",
        "root_cause": "Database connection pool exhaustion",
        "confidence_score": 80,
        "severity": "CRITICAL",
        "affected_components": ["Database", "Checkout"],
        "anomalies": [],
        "supporting_evidence": ["Database: db_connections_pct=98"],
        "contradicting_evidence": [],
        "evidence_register": [{"id": "M1", "source": "metrics", "text": "db=98"}],
    }
    rem = agents.remediation_intelligence_agent(incident)
    assert rem["evidence_references"] == ["M1"]
    assert "FAKE-999" not in rem["evidence_references"]
    risk = agents.risk_assessment_agent(incident, rem)
    assert risk["risk_level"] in ("Low", "Medium", "High", "Critical")
    assert 0 <= risk["risk_score"] <= 100


# ---- 13: Missing evidence disclosure ---------------------------------------

def test_missing_evidence_disclosed():
    audit = Audit()
    sparse_incident = {
        "incident_id": "INC-SPARSE",
        "detected_at": "2026-12-29T00:00:00+00:00",
        "severity": "INFO",
        "root_cause": "Insufficient evidence to determine root cause",
        "confidence_score": 20,
        "affected_components": [],
        "anomalies": [],
        "supporting_evidence": [],
        "contradicting_evidence": ["Evidence is weak."],
        "evidence_register": [],
    }
    pkg = RemediationOrchestrator(audit=audit).run(sparse_incident)
    disclosed = pkg["evidence_summary"]["missing_evidence_disclosed"]
    assert any("no supporting evidence" in d.lower() for d in disclosed)
    assert any("no threshold-breaching" in d.lower() for d in disclosed)
    assert any("evidence register is empty" in d.lower() for d in disclosed)
    assert "do not apply remediation yet" in pkg["recommended_remediation"]["primary_recommendation"].lower()


# ---- 14-17: Human approval decisions never trigger execution ---------------

def test_human_approval_and_rejection_recorded_without_execution():
    _, pkg, audit, store = _run_scenario("database")
    pid = pkg["approval_package_id"]

    approved = store.record_decision(
        pid,
        "APPROVED_FOR_EXTERNAL_REVIEW",
        reviewer="Alice SRE",
        notes="Reviewed prerequisites; forwarding to change board.",
        audit=audit,
    )
    assert approved["approval_status"] == "APPROVED_FOR_EXTERNAL_REVIEW"
    assert approved["execution_enabled"] is False
    assert approved["last_decision"]["execution_triggered"] is False

    review = store.record_decision(
        pid,
        "REQUIRES_REVIEW",
        reviewer="Bob DBA",
        notes="Need current max_connections snapshot.",
        audit=audit,
    )
    assert review["approval_status"] == "REQUIRES_REVIEW"
    assert review["execution_enabled"] is False

    rejected = store.record_decision(
        pid,
        "REJECTED",
        reviewer="Carol Lead",
        notes="Prefer query optimization before config change.",
        audit=audit,
    )
    assert rejected["approval_status"] == "REJECTED"
    assert rejected["execution_enabled"] is False
    assert len(rejected["decision_history"]) == 3
    assert all(d["execution_triggered"] is False for d in rejected["decision_history"])

    decision_audits = [r for r in audit.list() if r["category"] == "decision"]
    assert len(decision_audits) == 3
    assert all(r["read_only"] is True for r in audit.list())


def test_secret_redaction_helper():
    secret = "AIzaSyTestFakeKeyValue1234567890ABCD"
    assert secret not in redact_secret(f"Error with {secret}", secret)


# ---- Exports: JSON, Markdown, PDF ------------------------------------------

def test_exports_json_markdown_and_pdf():
    _, pkg, audit, store = _run_scenario("database")
    pkg = store.record_decision(
        pkg["approval_package_id"],
        "APPROVED_FOR_EXTERNAL_REVIEW",
        reviewer="Reviewer <A&B>",
        notes="Check edge case chars: <tag> & 'quotes'",
        audit=audit,
    )
    j = export_package_json(pkg)
    parsed = json.loads(j)
    assert parsed["execution_enabled"] is False
    assert parsed["approval_package_id"] == pkg["approval_package_id"]

    md = export_package_markdown(pkg)
    assert "READ-ONLY MODE" in md
    assert pkg["incident_id"] in md
    assert "APPROVED_FOR_EXTERNAL_REVIEW" in md

    pdf_bytes = export_package_pdf(pkg)
    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 2000


# ---- FastAPI Level 1 + Level 2 Endpoints -----------------------------------

def test_api_level1_and_level2_workflow():
    client = TestClient(api_module.app)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["execution_enabled"] is False

    # Missing remediation before investigation
    assert client.post("/api/incidents/INC-MISSING/remediation-plan").status_code == 404

    assert client.post("/api/simulator/trigger/database").status_code == 200
    inv = client.post("/api/incidents/SIM-database/investigate")
    assert inv.status_code == 200
    inc_id = inv.json()["incident_id"]

    plan = client.post(f"/api/incidents/{inc_id}/remediation-plan")
    assert plan.status_code == 200
    pkg = plan.json()
    pkg_id = pkg["approval_package_id"]
    assert pkg["approval_status"] == "PENDING_HUMAN_APPROVAL"
    assert pkg["execution_enabled"] is False

    assert client.get("/api/remediation/latest").json()["approval_package_id"] == pkg_id
    assert client.get("/api/approval/latest").json()["approval_package_id"] == pkg_id
    assert client.get(f"/api/approval/{pkg_id}").json()["incident_id"] == inc_id

    # Record invalid decision -> 400
    assert client.post(f"/api/approval/{pkg_id}/decision", json={"decision": "EXECUTE_NOW"}).status_code == 400

    # Record valid human decision -> updates metadata only, execution_enabled remains False
    dec = client.post(
        f"/api/approval/{pkg_id}/decision",
        json={"decision": "APPROVED_FOR_EXTERNAL_REVIEW", "reviewer": "SRE API Test", "notes": "OK"},
    )
    assert dec.status_code == 200
    assert dec.json()["approval_status"] == "APPROVED_FOR_EXTERNAL_REVIEW"
    assert dec.json()["execution_enabled"] is False

    # Audit endpoint
    aud = client.get("/api/remediation/audit")
    assert aud.status_code == 200
    assert any(row["operation"] == "human_decision_recorded" for row in aud.json())

    # Exports via API
    pdf_resp = client.get(f"/api/approval/{pkg_id}/export/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")
    assert client.get(f"/api/approval/{pkg_id}/export/json").status_code == 200
    assert client.get(f"/api/approval/{pkg_id}/export/md").status_code == 200
    assert client.get(f"/api/approval/{pkg_id}/export/exe").status_code == 400


# ---- Dedicated Safety Test: zero execution capability ----------------------

def test_hard_safety_boundary_no_execution_tools():
    assert AGENT_EXEC_ENABLED is False
    assert REM_EXEC_ENABLED is False
    assert APPROVAL_EXEC_ENABLED is False
    assert RemediationOrchestrator.execution_enabled is False

    # Audit refuses execution category
    a = Audit()
    with pytest.raises(ValueError, match="permanently disabled"):
        a.add("Bad Agent", "run_shell", "prod", category="execution")

    # ApprovalStore refuses execution_enabled=True
    store = ApprovalStore()
    with pytest.raises(ValueError, match="Safety violation"):
        store.save({"approval_package_id": "APR-BAD", "execution_enabled": True})

    # Static AST scan verifying no shell/process execution modules or dangerous calls exist
    root = Path(__file__).resolve().parent.parent
    forbidden_imports = {"subprocess", "pty", "paramiko", "fabric", "docker", "kubernetes"}
    forbidden_attrs = {"system", "popen", "execv", "execl", "spawnl"}
    code_files = [
        root / "api.py",
        root / "app.py",
        *sorted((root / "rootlens").glob("*.py")),
    ]
    for path in code_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_imports, f"{path}: forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_imports, f"{path}: forbidden import {node.module}"
            elif isinstance(node, ast.Attribute):
                assert node.attr not in forbidden_attrs, f"{path}: forbidden attr {node.attr}"
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("eval", "exec"), f"{path}: forbidden call {node.func.id}"

    # Verify no FastAPI routes mutate/execute infrastructure
    route_paths = [route.path.lower() for route in api_module.app.routes]
    for forbidden_word in ("execute", "apply", "restart", "deploy", "rollback", "shell", "sql"):
        assert not any(forbidden_word in rp for rp in route_paths), f"Forbidden API route containing '{forbidden_word}'"
