"""Deterministic cross-agent verification layer for RootLens AI Level 2 packages.

Verifies 10 meaningful governance & evidence-integrity checks before an approval
package can be marked complete. Never executes remediation actions.
"""

from __future__ import annotations

from typing import Any

from rootlens.evidence import extract_evidence_ids, resolve_evidence_id

_DOMAIN_KEYWORDS: dict[str, tuple[str, ...]] = {
    "database": ("pool", "connection", "database", "db", "timeout", "query", "idle", "dba"),
    "memory": ("memory", "heap", "gc", "garbage", "leak", "oom", "retention", "allocation"),
    "deployment": ("deploy", "release", "rollback", "version", "diff", "regression", "build"),
    "external": ("endpoint", "probe", "http", "upstream", "availability", "latency", "network", "target"),
    "freshness": ("stale", "freshness", "scrape", "telemetry", "collector", "metrics", "prometheus"),
    "unknown": ("investigat", "review", "collect", "observe", "verify", "missing", "insufficient", "evidence"),
}


def _expected_domain(root_cause: str) -> str:
    rc = (root_cause or "").lower()
    if "unknown" in rc or "insufficient" in rc or not rc.strip():
        return "unknown"
    if "database" in rc or "connection pool" in rc:
        return "database"
    if "memory" in rc or "leak" in rc:
        return "memory"
    if "deployment" in rc or "regression" in rc:
        return "deployment"
    if "endpoint" in rc or "external" in rc:
        return "external"
    if "freshness" in rc or "stale" in rc or "data gap" in rc:
        return "freshness"
    return "unknown"


def verify_approval_package(
    incident: dict[str, Any],
    package: dict[str, Any],
) -> dict[str, Any]:
    """Run deterministic cross-agent checks against an incident and approval package."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def record(name: str, passed: bool, detail: str, critical: bool = True) -> None:
        checks.append(
            {
                "check": name,
                "passed": bool(passed),
                "critical": bool(critical),
                "detail": detail,
            }
        )
        if critical and not passed:
            failures.append(f"{name}: {detail}")

    rem = package.get("recommended_remediation", {}) or {}
    risk = package.get("risk_assessment", {}) or {}
    imp = package.get("impact_assessment", {}) or {}
    val = package.get("validation_plan", {}) or {}
    rb = package.get("rollback_plan", {}) or {}
    conf = package.get("diagnosis_confidence", {}) or {}

    allowed_ids = set(extract_evidence_ids(incident))
    rem_refs = [str(r).strip() for r in rem.get("evidence_references", []) if str(r).strip()]
    invalid_refs = [r for r in rem_refs if r not in allowed_ids]

    # 1. Remediation domain consistency with diagnosed root cause
    root_cause = str(incident.get("root_cause", ""))
    domain = _expected_domain(root_cause)
    combined_rem = (
        str(rem.get("primary_recommendation", ""))
        + " "
        + str(rem.get("technical_explanation", ""))
    ).lower()
    expected_terms = _DOMAIN_KEYWORDS.get(domain, _DOMAIN_KEYWORDS["unknown"])
    matched_terms = [t for t in expected_terms if t in combined_rem]
    record(
        "remediation_consistent_with_root_cause",
        bool(combined_rem.strip()) and len(matched_terms) > 0,
        f"Domain '{domain}' matched term(s): {', '.join(matched_terms[:4])}."
        if matched_terms
        else f"Remediation does not address diagnosed domain '{domain}' (root_cause='{root_cause}').",
    )

    # 2. All referenced evidence IDs exist via canonical resolver
    record(
        "evidence_ids_valid",
        len(invalid_refs) == 0,
        f"All {len(rem_refs)} referenced evidence ID(s) exist in the register."
        if not invalid_refs
        else f"Fabricated or unknown evidence ID(s) detected: {', '.join(invalid_refs)}",
    )

    # 3. Evidence register entries follow canonical schema
    raw_reg = incident.get("evidence_register", []) or []
    schema_bad = [
        idx
        for idx, item in enumerate(raw_reg)
        if not resolve_evidence_id(item)
    ]
    record(
        "evidence_schema_consistent",
        len(schema_bad) == 0,
        f"All {len(raw_reg)} evidence register item(s) have a canonical evidence ID."
        if not schema_bad
        else f"{len(schema_bad)} evidence register item(s) missing canonical id/evidence_id.",
    )

    # 4. Risk assessment completeness (8 categories, valid score 0-100, valid level)
    id_risks = risk.get("identified_risks", [])
    risk_score = risk.get("risk_score")
    risk_score_ok = isinstance(risk_score, (int, float)) and 0 <= float(risk_score) <= 100
    risk_ok = (
        isinstance(id_risks, list)
        and len(id_risks) >= 8
        and risk.get("risk_level") in ("Low", "Medium", "High", "Critical")
        and risk_score_ok
    )
    record(
        "risk_assessment_complete",
        risk_ok,
        f"Risk level={risk.get('risk_level')} score={risk_score}/100 across {len(id_risks)} categories."
        if risk_ok
        else "Risk assessment incomplete (requires 8 categories, valid level, and score 0-100).",
    )

    # 5. Business impact distinguishes observed vs estimated without fabricated figures
    imp_ok = (
        isinstance(imp.get("affected_services"), list)
        and bool(str(imp.get("direct_impact", "")).strip())
        and "downstream_impact" in imp
        and "not fabricated" in str(imp.get("observed_vs_estimated_note", "")).lower()
    )
    record(
        "impact_observed_vs_estimated",
        imp_ok,
        "Impact separates observed direct impact from estimated downstream exposure (no fabricated figures)."
        if imp_ok
        else "Business impact classification or non-fabrication disclosure note is incomplete.",
    )

    # 6. Validation plan has measurable checks & criteria
    pre = val.get("pre_checks") or []
    post = val.get("post_checks") or []
    succ = val.get("success_criteria") or []
    val_ok = isinstance(pre, list) and len(pre) > 0 and isinstance(post, list) and len(post) > 0 and isinstance(succ, list) and len(succ) > 0
    record(
        "validation_plan_measurable",
        val_ok,
        f"Validation plan defines {len(pre)} pre-check(s), {len(post)} post-check(s), {len(succ)} success criteria."
        if val_ok
        else "Validation plan is missing pre-checks, post-checks, or measurable success criteria.",
    )

    # 7. Rollback plan includes triggers, recovery steps, and verification steps
    triggers = rb.get("rollback_triggers") or []
    recovery = rb.get("recovery_steps") or []
    verify_steps = rb.get("verification_steps") or []
    rb_ok = bool(triggers) and bool(recovery) and bool(verify_steps)
    record(
        "rollback_plan_relevant",
        rb_ok,
        f"Rollback plan defines {len(triggers)} trigger(s), {len(recovery)} step(s), {len(verify_steps)} verification step(s)."
        if rb_ok
        else "Rollback plan is missing triggers, recovery steps, or verification steps.",
    )

    # 8. Missing evidence explicitly disclosed when absent
    inc_missing = incident.get("missing_evidence") or []
    rem_missing = rem.get("missing_information") or []
    missing_ok = (not inc_missing) or bool(rem_missing) or bool(incident.get("contradicting_evidence"))
    record(
        "missing_evidence_disclosed",
        missing_ok,
        "Missing evidence/uncertainty is explicitly disclosed."
        if missing_ok
        else "Level 1 reported missing evidence, but remediation does not disclose it.",
        critical=False,
    )

    # 9. Low-confidence or unknown diagnoses must not claim unjustified high certainty
    score_val = float(incident.get("confidence_score", 0.0) or 0.0)
    low_or_unknown = domain == "unknown" or score_val < 40.0
    conf_band = str(conf.get("confidence_band") or conf.get("band") or "").lower()
    certainty_ok = (not low_or_unknown) or conf_band != "high"
    record(
        "no_unjustified_certainty",
        certainty_ok,
        "Confidence band is aligned with evidence strength."
        if certainty_ok
        else f"Low-confidence/unknown diagnosis (score={score_val}) cannot claim High certainty.",
    )

    # 10. Hard no-execution boundary preserved
    no_exec = (
        package.get("execution_enabled") is False
        and package.get("approval_status") == "PENDING_HUMAN_APPROVAL"
    )
    record(
        "no_execution_boundary",
        no_exec,
        "execution_enabled=False and workflow stopped at PENDING_HUMAN_APPROVAL."
        if no_exec
        else "Safety boundary violation: execution_enabled must be False and status PENDING_HUMAN_APPROVAL.",
    )

    all_critical_passed = len(failures) == 0
    return {
        "verified": all_critical_passed,
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "total_checks": len(checks),
        "critical_failures": failures,
        "checks": checks,
    }
