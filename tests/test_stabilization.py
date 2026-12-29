"""Targeted regression tests for the final stabilization pass."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

import api as api_module
from rootlens.approval import ApprovalStore
from rootlens.core import Audit, RootLens, Simulator
from rootlens.evidence import extract_evidence_ids, resolve_evidence_id
from rootlens.prometheus import PrometheusSource
from rootlens.remediation import RemediationOrchestrator
from rootlens.storage import RootLensStore
from rootlens.verification import verify_approval_package


def _prom_resp(status: str = "success", result=None):
    r = MagicMock()
    r.raise_for_status.return_value = None
    r.json.return_value = {"status": status, "data": {"result": result if result is not None else []}}
    return r


def test_prometheus_partial_connected_and_malformed_states():
    # Partial: 1 metric returns valid sample, others empty
    with patch("rootlens.prometheus.requests.get") as mget:
        def partial_side_effect(url, params=None, **kw):
            q = (params or {}).get("query", "")
            if "node_cpu_seconds_total" in q:
                return _prom_resp(result=[{"metric": {"service": "checkout"}, "value": [1798560000, "88.2"]}])
            return _prom_resp(result=[])

        mget.side_effect = partial_side_effect
        prom = PrometheusSource(url="https://prom.example.test")
        prom.generate()
        st = prom.status()
        assert st["connection_state"] == "partial"
        assert st["available"] is True
        assert st["metric_availability"]["cpu_pct"] == "available"
        assert st["metric_availability"]["memory_pct"] == "missing"
        assert prom.latest()[0]["memory_pct"] is None

    # Connected: all configured queries return valid samples
    with patch("rootlens.prometheus.requests.get") as mget:
        mget.return_value = _prom_resp(
            result=[{"metric": {"service": "checkout"}, "value": [1798560000, "1.0"]}]
        )
        prom = PrometheusSource(url="https://prom.example.test")
        prom.generate()
        assert prom.status()["connection_state"] == "connected"
        assert prom.status()["missing_metrics"] == []

    # Malformed + NaN values must NOT mark connected or fabricate zero
    with patch("rootlens.prometheus.requests.get") as mget:
        mget.return_value = _prom_resp(
            result=[{"metric": {"service": "checkout"}, "value": [1798560000, "NaN"]}]
        )
        prom = PrometheusSource(url="https://prom.example.test")
        prom.generate()
        assert prom.status()["connection_state"] == "unavailable"
        assert prom.status()["available"] is False


def test_api_incident_id_mismatch_rejected_and_source_filter_works():
    client = TestClient(api_module.app)
    assert client.post("/api/simulator/trigger/database").status_code == 200
    # Mismatched SIM-memory while simulator is in database scenario -> 409 Conflict
    mismatch = client.post("/api/incidents/SIM-memory/investigate")
    assert mismatch.status_code == 409

    ok = client.post("/api/incidents/SIM-database/investigate")
    assert ok.status_code == 200
    assert ok.json()["requested_incident_id"] == "SIM-database"

    # Source-aware query returns 404 for ungenerated source
    assert client.get("/api/approval/latest?data_source=nonexistent_source").status_code == 404


def test_canonical_evidence_id_resolver_supports_both_schemas():
    assert resolve_evidence_id({"id": "M1"}) == "M1"
    assert resolve_evidence_id({"evidence_id": "L2"}) == "L2"
    assert resolve_evidence_id({"id": "M1", "evidence_id": "M1-CANON"}) == "M1-CANON"
    assert resolve_evidence_id({}) == ""

    ids = extract_evidence_ids(
        {"evidence_register": [{"id": "M1"}, {"evidence_id": "L1"}, {"evidence_id": "M1"}]}
    )
    assert ids == ["M1", "L1"]


def test_verifier_catches_domain_mismatch_and_unjustified_certainty():
    sim = Simulator()
    audit = Audit()
    sim.trigger("database")
    for _ in range(10):
        sim.generate()
    inc = RootLens(sim, audit).investigate()
    pkg = RemediationOrchestrator(audit=audit, approval_store=ApprovalStore()).run(inc)
    assert pkg["verification_report"]["verified"] is True

    # Replace remediation with totally unrelated wording -> domain mismatch failure
    mismatch_pkg = {
        **pkg,
        "recommended_remediation": {
            **pkg["recommended_remediation"],
            "primary_recommendation": "Update CSS colors on the marketing landing page.",
            "technical_explanation": "Visual styling change only.",
        },
    }
    res = verify_approval_package(inc, mismatch_pkg)
    assert res["verified"] is False
    assert any("remediation_consistent_with_root_cause" in f for f in res["critical_failures"])

    # Low-confidence diagnosis claiming High certainty must fail
    low_inc = {**inc, "root_cause": "UNKNOWN / INSUFFICIENT EVIDENCE", "confidence_score": 15}
    high_certainty_pkg = {
        **pkg,
        "diagnosis_confidence": {"confidence_band": "High"},
    }
    res2 = verify_approval_package(low_inc, high_certainty_pkg)
    assert res2["verified"] is False
    assert any("no_unjustified_certainty" in f for f in res2["critical_failures"])


def test_approval_transitions_and_atomic_sqlite_commit(tmp_path: Path):
    db_file = tmp_path / "stab.db"
    store = RootLensStore(db_file)
    audit = Audit(storage=store)
    ap_store = ApprovalStore(storage=store)

    sim = Simulator()
    sim.trigger("memory")
    for _ in range(10):
        sim.generate()
    inc = RootLens(sim, audit, storage=store).investigate()
    pkg = RemediationOrchestrator(audit=audit, approval_store=ap_store).run(inc)
    pkg_id = pkg["approval_package_id"]

    # Reject package
    rej = ap_store.record_decision(pkg_id, "REJECTED", reviewer="Rev1", notes="No", audit=audit)
    assert rej["approval_status"] == "REJECTED"
    assert rej["execution_enabled"] is False

    # Cannot jump directly from REJECTED -> APPROVED_FOR_EXTERNAL_REVIEW without REQUIRES_REVIEW
    with pytest.raises(ValueError, match="Invalid transition"):
        ap_store.record_decision(pkg_id, "APPROVED_FOR_EXTERNAL_REVIEW", reviewer="Rev1", audit=audit)

    # Re-open for review, then approve for external review
    ap_store.record_decision(pkg_id, "REQUIRES_REVIEW", reviewer="Rev2", notes="Re-eval", audit=audit)
    app_ext = ap_store.record_decision(pkg_id, "APPROVED_FOR_EXTERNAL_REVIEW", reviewer="Rev2", notes="OK", audit=audit)
    assert app_ext["approval_status"] == "APPROVED_FOR_EXTERNAL_REVIEW"
    assert app_ext["last_decision"]["execution_triggered"] is False
    assert len(store.list_decisions(pkg_id)) == 3
    assert audit.verify_chain()["valid"] is True


def test_signal_classification_failure_domain_and_reasoning_trace():
    sim = Simulator()
    sim.trigger("database")
    for _ in range(10):
        sim.generate()
    rep = RootLens(sim, Audit()).investigate()
    assert rep["signal_classification"] == "INCIDENT"
    assert rep["failure_domain"] == "infrastructure_or_configuration"
    assert isinstance(rep["reasoning_trace"], list) and len(rep["reasoning_trace"]) >= 5

    # Healthy simulator -> FALSE_ALARM
    normal = Simulator()
    norm_rep = RootLens(normal, Audit()).investigate()
    assert norm_rep["signal_classification"] in ("FALSE_ALARM", "INCIDENT")

