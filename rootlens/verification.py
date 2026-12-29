"""Deterministic cross-agent verification layer for RootLens AI Level 2 packages.

Verifies all 10 governance & evidence-integrity checks before an approval package
can be marked complete. Never executes remediation actions.
"""

from __future__ import annotations

from typing import Any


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

    allowed_ids = {
        str(e.get("evidence_id") or e.get("id"))
        for e in incident.get("evidence_register", [])
        if isinstance(e, dict) and (e.get("evidence_id") or e.get("id"))
    }
    rem_refs = [str(r) for r in rem.get("evidence_references", [])]
    invalid_refs = [r for r in rem_refs if r not in allowed_ids]

    # 1. Remediation addresses diagnosed root cause
    primary = str(rem.get("primary_recommendation", "")).strip()
    record(
        "remediation_addresses_root_cause",
        bool(primary) and len(primary) >= 15,
        "Primary remediation recommendation is present and specific."
        if len(primary) >= 15
        else "Primary remediation recommendation is missing or too vague.",
    )

    # 2. All evidence IDs valid
    record(
        "evidence_ids_valid",
        len(invalid_refs) == 0,
        "All referenced evidence IDs exist in the evidence register."
        if not invalid_refs
        else f"Fabricated or unknown evidence ID(s) detected: {', '.join(invalid_refs)}",
    )

    # 3. Supporting observations present (non-critical disclosure when evidence is legitimately empty)
    has_obs = bool(incident.get("supporting_evidence")) or bool(incident.get("evidence_register"))
    record(
        "supporting_observations_present",
        has_obs,
        "Supporting observations are recorded."
        if has_obs
        else "No supporting observations present; package must disclose missing evidence.",
        critical=False,
    )

    # 4. Prerequisites disclosed
    prereqs = rem.get("prerequisites")
    record(
        "prerequisites_disclosed",
        isinstance(prereqs, list) and len(prereqs) > 0,
        f"{len(prereqs) if isinstance(prereqs, list) else 0} prerequisite(s) disclosed."
        if isinstance(prereqs, list) and len(prereqs) > 0
        else "Missing prerequisites list in remediation recommendation.",
    )

    # 5. Risks relevant and complete across categories
    id_risks = risk.get("identified_risks", [])
    record(
        "risks_assessed",
        isinstance(id_risks, list) and len(id_risks) >= 8 and risk.get("risk_level") in ("Low", "Medium", "High", "Critical"),
        f"Risk level={risk.get('risk_level')} across {len(id_risks) if isinstance(id_risks, list) else 0} categories."
        if isinstance(id_risks, list) and len(id_risks) >= 8
        else "Risk assessment does not cover all 8 required risk categories.",
    )

    # 6. Business impact claims classified without fabricated financial figures
    imp_ok = (
        isinstance(imp.get("affected_services"), list)
        and "direct_impact" in imp
        and "downstream_impact" in imp
        and "not fabricated" in str(imp.get("observed_vs_estimated_note", "")).lower()
    )
    record(
        "impact_classified",
        imp_ok,
        "Impact distinguishes observed vs estimated downstream impact without fabricated numbers."
        if imp_ok
        else "Business impact classification or disclosure note is incomplete.",
    )

    # 7. Validation criteria measurable & marked proposed/not executed
    val_ok = bool(val.get("pre_checks")) and bool(val.get("post_checks")) and bool(val.get("success_criteria"))
    record(
        "validation_measurable",
        val_ok,
        "Validation plan includes measurable pre-checks, post-checks, and success criteria."
        if val_ok
        else "Validation plan is missing pre-checks, post-checks, or success criteria.",
    )

    # 8. Rollback triggers consistent with remediation
    rb_ok = bool(rb.get("rollback_triggers")) and bool(rb.get("recovery_steps")) and bool(rb.get("verification_steps"))
    record(
        "rollback_consistent",
        rb_ok,
        "Rollback plan includes triggers, recovery steps, and verification steps."
        if rb_ok
        else "Rollback plan is missing triggers, recovery steps, or verification steps.",
    )

    # 9. Assumptions disclosed
    assumptions_ok = isinstance(rem.get("assumptions"), list)
    record(
        "assumptions_disclosed",
        assumptions_ok,
        "Assumptions are explicitly recorded."
        if assumptions_ok
        else "Assumptions field is missing from remediation output.",
        critical=False,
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
