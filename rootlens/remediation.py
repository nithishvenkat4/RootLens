"""Level 2 remediation planning orchestration engine (READ-ONLY).

Orchestrates the 6 specialist agents sequentially from a completed Level 1
incident report and ALWAYS stops at PENDING_HUMAN_APPROVAL with execution_enabled=False.
"""

from __future__ import annotations

from typing import Any, Callable

from rootlens.approval import ApprovalStore
from rootlens.core import Audit
from rootlens.evidence import extract_evidence_ids
from rootlens.gemini_agents import GeminiTeam
from rootlens.remediation_agents import (
    EXECUTION_ENABLED,
    INITIAL_APPROVAL_STATUS,
    Level2SpecialistAgents,
)
from rootlens.verification import verify_approval_package

ProgressCallback = Callable[[str, str, str, str], None]

AGENT_PIPELINE: list[tuple[str, str]] = [
    ("remediation", "Remediation Intelligence Agent"),
    ("risk", "Risk Assessment Agent"),
    ("impact", "Business Impact Analysis Agent"),
    ("validation", "Validation Agent"),
    ("rollback", "Rollback Planning Agent"),
    ("approval_package", "Human Approval Package Agent"),
]


class RemediationOrchestrator:
    """Runs Level 2 specialist agents strictly in read-only recommendation mode."""

    execution_enabled: bool = False

    def __init__(
        self,
        audit: Audit,
        gemini: GeminiTeam | None = None,
        approval_store: ApprovalStore | None = None,
    ):
        self.audit = audit
        self.gemini = gemini
        self.agents = Level2SpecialistAgents(gemini_team=gemini)
        self.approval_store = approval_store or ApprovalStore()

    @staticmethod
    def validate_incident_report(incident: dict[str, Any] | None) -> dict[str, Any]:
        """Validate that a completed Level 1 incident report contains required fields."""
        if not isinstance(incident, dict) or not incident:
            raise ValueError(
                "Missing Level 1 incident report. Run a Level 1 investigation first."
            )
        missing = [
            key for key in ("incident_id", "root_cause", "confidence_score")
            if key not in incident or incident[key] is None or str(incident[key]).strip() == ""
        ]
        if missing:
            raise ValueError(
                f"Incomplete Level 1 incident report; missing required field(s): {', '.join(missing)}"
            )
        return incident

    def run(
        self,
        incident: dict[str, Any] | None,
        progress_callback: ProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Execute all 6 Level 2 specialist agents and stop at PENDING_HUMAN_APPROVAL."""
        inc = self.validate_incident_report(incident)
        inc_id = str(inc["incident_id"])
        statuses: dict[str, str] = {key: "Waiting" for key, _ in AGENT_PIPELINE}

        def notify(key: str, label: str, state: str, detail: str = "") -> None:
            statuses[key] = state
            if progress_callback is not None:
                progress_callback(key, label, state, detail)

        self.audit.add(
            "Level 2 Orchestrator",
            "level2_workflow_started",
            "level1_incident_report",
            f"Read-only remediation planning started for {inc_id}; execution_enabled={EXECUTION_ENABLED}",
            incident_id=inc_id,
            category="governance",
        )

        # Log evidence bundle traceability via canonical evidence ID resolver
        ev_refs = extract_evidence_ids(inc)
        self.audit.add(
            "Level 2 Orchestrator",
            "evidence_bundle_loaded",
            "evidence_register",
            f"Loaded {len(ev_refs)} evidence IDs" + (f" (sample: {', '.join(ev_refs[:8])})" if ev_refs else " (none present — disclosed)"),
            incident_id=inc_id,
            category="read",
        )

        # Step 3: Remediation Intelligence Agent
        notify("remediation", "Remediation Intelligence Agent", "Running", "Analysing Level 1 diagnosis...")
        self.audit.add("Remediation Intelligence Agent", "agent_started", "level1_incident_report", "Generating remediation recommendation", incident_id=inc_id, category="recommendation")
        remediation = self.agents.remediation_intelligence_agent(inc)
        rem_state = "Completed" if remediation.get("_mode") == "gemini" else "Fallback"
        notify("remediation", "Remediation Intelligence Agent", rem_state, remediation.get("_mode", "local_fallback"))
        self.audit.add(
            "Remediation Intelligence Agent",
            "remediation_recommendation_generated",
            "evidence_bundle",
            f"mode={remediation.get('_mode')} refs={len(remediation.get('evidence_references', []))}",
            incident_id=inc_id,
            category="recommendation",
        )

        # Step 4: Risk Assessment Agent
        notify("risk", "Risk Assessment Agent", "Running", "Evaluating heuristic risks across 8 categories...")
        self.audit.add("Risk Assessment Agent", "agent_started", "remediation_recommendation", "Assessing remediation risks", incident_id=inc_id, category="recommendation")
        risk = self.agents.risk_assessment_agent(inc, remediation)
        risk_state = "Completed" if risk.get("_mode") == "gemini" else "Fallback"
        notify("risk", "Risk Assessment Agent", risk_state, f"Risk: {risk.get('risk_level')} ({risk.get('risk_score')}/100)")
        self.audit.add(
            "Risk Assessment Agent",
            "risk_assessment_generated",
            "remediation_recommendation",
            f"mode={risk.get('_mode')} risk_level={risk.get('risk_level')} score={risk.get('risk_score')}",
            incident_id=inc_id,
            category="recommendation",
        )

        # Step 5: Business Impact Analysis Agent
        notify("impact", "Business Impact Analysis Agent", "Running", "Mapping direct and downstream service impact...")
        self.audit.add("Business Impact Analysis Agent", "agent_started", "service_topology", "Assessing service & business impact", incident_id=inc_id, category="recommendation")
        impact = self.agents.business_impact_agent(inc)
        imp_state = "Completed" if impact.get("_mode") == "gemini" else "Fallback"
        notify("impact", "Business Impact Analysis Agent", imp_state, f"Severity: {impact.get('severity')}")
        self.audit.add(
            "Business Impact Analysis Agent",
            "impact_assessment_generated",
            "service_topology",
            f"mode={impact.get('_mode')} severity={impact.get('severity')} affected={len(impact.get('affected_services', []))}",
            incident_id=inc_id,
            category="recommendation",
        )

        # Step 6: Validation Agent
        notify("validation", "Validation Agent", "Running", "Designing measurable proposed validation plan...")
        self.audit.add("Validation Agent", "agent_started", "remediation_recommendation", "Preparing proposed validation checks", incident_id=inc_id, category="recommendation")
        validation = self.agents.validation_agent(inc, remediation)
        val_state = "Completed" if validation.get("_mode") == "gemini" else "Fallback"
        notify("validation", "Validation Agent", val_state, "Proposed plan ready (not executed)")
        self.audit.add(
            "Validation Agent",
            "validation_plan_generated",
            "remediation_recommendation",
            f"mode={validation.get('_mode')} pre_checks={len(validation.get('pre_checks', []))} post_checks={len(validation.get('post_checks', []))}",
            incident_id=inc_id,
            category="recommendation",
        )

        # Step 7: Rollback Planning Agent
        notify("rollback", "Rollback Planning Agent", "Running", "Preparing safe proposed rollback instructions...")
        self.audit.add("Rollback Planning Agent", "agent_started", "risk_assessment", "Preparing proposed rollback strategy", incident_id=inc_id, category="recommendation")
        rollback = self.agents.rollback_planning_agent(inc, remediation, risk)
        rb_state = "Completed" if rollback.get("_mode") == "gemini" else "Fallback"
        notify("rollback", "Rollback Planning Agent", rb_state, "Proposed rollback ready (not executed)")
        self.audit.add(
            "Rollback Planning Agent",
            "rollback_plan_generated",
            "risk_assessment",
            f"mode={rollback.get('_mode')} triggers={len(rollback.get('rollback_triggers', []))}",
            incident_id=inc_id,
            category="recommendation",
        )

        # Steps 8-9: Human Approval Package Agent
        notify("approval_package", "Human Approval Package Agent", "Running", "Compiling complete approval package...")
        self.audit.add("Human Approval Package Agent", "agent_started", "level2_agent_outputs", "Compiling approval package", incident_id=inc_id, category="governance")
        package = self.agents.approval_package_agent(
            inc, remediation, risk, impact, validation, rollback, agent_statuses=statuses
        )
        # Hard execution boundary enforcement
        package["approval_status"] = INITIAL_APPROVAL_STATUS
        package["execution_enabled"] = False
        package["read_only_verified"] = True
        package["data_source"] = str(inc.get("data_source", "simulator"))
        package["source_identity"] = str(inc.get("source_identity", package["data_source"]))

        # Cross-agent deterministic verification before finalizing package
        verification = verify_approval_package(inc, package)
        package["verification_report"] = verification
        if not verification["verified"]:
            package.setdefault("package_completeness", {})["complete"] = False
            missing_list = list(package["package_completeness"].get("missing_sections", []))
            missing_list.extend(verification["critical_failures"])
            package["package_completeness"]["missing_sections"] = missing_list

        self.audit.add(
            "Cross-Agent Verifier",
            "verification_completed",
            "approval_package",
            (
                f"verified={verification['verified']} "
                f"passed={verification['checks_passed']}/{verification['total_checks']}"
            ),
            incident_id=inc_id,
            package_id=str(package.get("approval_package_id", "")),
            category="governance",
            data_source=package["data_source"],
        )

        pkg_state = "Completed" if package.get("_mode") == "gemini" else "Fallback"
        if not package.get("package_completeness", {}).get("complete", False):
            pkg_state = "Failed"
        statuses["approval_package"] = pkg_state
        package["package_completeness"]["agent_statuses"] = dict(statuses)
        notify("approval_package", "Human Approval Package Agent", pkg_state, f"Package {package['approval_package_id']} ready")

        stored_package = self.approval_store.save(package)

        self.audit.add(
            "Human Approval Package Agent",
            "approval_package_created",
            "level2_agent_outputs",
            (
                f"package_id={stored_package['approval_package_id']} "
                f"complete={stored_package['package_completeness']['complete']} "
                f"status={INITIAL_APPROVAL_STATUS} execution_enabled=False"
            ),
            incident_id=inc_id,
            category="governance",
        )

        # Step 11: Stop autonomous workflow at the human approval gate
        self.audit.add(
            "Level 2 Orchestrator",
            "workflow_stopped_at_approval_gate",
            "approval_package",
            (
                f"Autonomous workflow halted at {INITIAL_APPROVAL_STATUS} for "
                f"{stored_package['approval_package_id']}. No production changes executed."
            ),
            incident_id=inc_id,
            category="governance",
        )
        return stored_package
