"""Human approval package store, decision recording, and JSON/Markdown/PDF exporters.

IMPORTANT SAFETY BOUNDARY:
- EXECUTION_ENABLED is permanently False.
- Recording a human decision updates metadata and audit records ONLY.
- No decision triggers any remediation, script, deployment, or infrastructure action.
- Persistence is in-memory for this hackathon prototype.
"""

from __future__ import annotations

import io
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from rootlens.core import Audit
from rootlens.gemini_agents import redact_secret
from rootlens.storage import RootLensStore

EXECUTION_ENABLED = False
VALID_APPROVAL_STATUSES = (
    "PENDING_HUMAN_APPROVAL",
    "APPROVED_FOR_EXTERNAL_REVIEW",
    "REJECTED",
    "REQUIRES_REVIEW",
)
DECISION_STATUSES = (
    "APPROVED_FOR_EXTERNAL_REVIEW",
    "REJECTED",
    "REQUIRES_REVIEW",
)
ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "PENDING_HUMAN_APPROVAL": (
        "APPROVED_FOR_EXTERNAL_REVIEW",
        "REQUIRES_REVIEW",
        "REJECTED",
    ),
    "REQUIRES_REVIEW": (
        "APPROVED_FOR_EXTERNAL_REVIEW",
        "REQUIRES_REVIEW",
        "REJECTED",
    ),
    "APPROVED_FOR_EXTERNAL_REVIEW": (
        "APPROVED_FOR_EXTERNAL_REVIEW",
        "REQUIRES_REVIEW",
        "REJECTED",
    ),
    "REJECTED": (
        "REQUIRES_REVIEW",
        "REJECTED",
    ),
}


class ApprovalStore:
    """Thread-safe store for Level 2 approval packages (optional SQLite persistence)."""

    def __init__(self, storage: RootLensStore | None = None):
        self._lock = threading.RLock()
        self.storage = storage
        self._packages: dict[str, dict[str, Any]] = {}
        self._latest_id: str | None = None

    def save(self, package: dict[str, Any]) -> dict[str, Any]:
        if package.get("execution_enabled") is not False:
            raise ValueError("Safety violation: execution_enabled must always remain False.")
        pkg_id = str(package["approval_package_id"])
        with self._lock:
            stored = dict(package)
            stored["execution_enabled"] = False
            stored["read_only_verified"] = True
            if self.storage is not None:
                stored = self.storage.save_package(stored)
            self._packages[pkg_id] = stored
            self._latest_id = pkg_id
            return stored

    def get(self, package_id: str) -> dict[str, Any] | None:
        if self.storage is not None:
            return self.storage.get_package(package_id)
        with self._lock:
            pkg = self._packages.get(package_id)
            return dict(pkg) if pkg is not None else None

    def latest(self, data_source: str | None = None) -> dict[str, Any] | None:
        if self.storage is not None:
            return self.storage.latest_package(data_source=data_source)
        with self._lock:
            if data_source:
                matching = [
                    v for v in self._packages.values()
                    if v.get("data_source") == data_source
                ]
                return dict(matching[-1]) if matching else None
            if self._latest_id is None:
                return None
            pkg = self._packages.get(self._latest_id)
            return dict(pkg) if pkg is not None else None

    def list_all(self) -> list[dict[str, Any]]:
        if self.storage is not None:
            return self.storage.list_packages()
        with self._lock:
            return [dict(v) for v in self._packages.values()]

    def record_decision(
        self,
        package_id: str,
        decision: str,
        reviewer: str = "Human Reviewer",
        notes: str = "",
        audit: Audit | None = None,
    ) -> dict[str, Any]:
        """Record a human approval decision ONLY. Never executes any remediation action."""
        norm_decision = str(decision or "").strip().upper()
        if norm_decision not in DECISION_STATUSES:
            raise ValueError(
                f"Invalid decision '{decision}'. Allowed: {', '.join(DECISION_STATUSES)}"
            )
        clean_reviewer = redact_secret(str(reviewer or "Human Reviewer").strip()) or "Human Reviewer"
        clean_notes = redact_secret(str(notes or "").strip())
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

        with self._lock:
            pkg = self.get(package_id)
            if pkg is None:
                raise KeyError(f"Approval package '{package_id}' not found.")
            previous_status = str(pkg.get("approval_status", "PENDING_HUMAN_APPROVAL"))
            allowed_next = ALLOWED_TRANSITIONS.get(previous_status, DECISION_STATUSES)
            if norm_decision not in allowed_next:
                raise ValueError(
                    f"Invalid transition from '{previous_status}' to '{norm_decision}'. "
                    f"Allowed next state(s): {', '.join(allowed_next)}."
                )
            entry = {
                "timestamp": timestamp,
                "previous_status": previous_status,
                "new_status": norm_decision,
                "decision": norm_decision,
                "reviewer": clean_reviewer,
                "reviewer_auth_status": "self_declared_unauthenticated",
                "notes": clean_notes,
                "execution_triggered": False,
                "note": (
                    "Human decision recorded only (reviewer identity is self-declared/unauthenticated). "
                    "NO production change applied by RootLens AI."
                ),
            }
            history = list(pkg.get("decision_history", []))
            history.append(entry)
            pkg["decision_history"] = history
            pkg["approval_status"] = norm_decision
            pkg["last_decision"] = entry
            pkg["execution_enabled"] = False
            pkg["read_only_verified"] = True

            audit_detail = (
                f"package={package_id} previous={previous_status} new={norm_decision} "
                f"reviewer={clean_reviewer} (self-declared/unauthenticated) "
                f"execution_triggered=False execution_enabled=False"
                + (f" notes={clean_notes[:180]}" if clean_notes else "")
            )
            if self.storage is not None:
                audit_evt_id = "EVT-" + uuid.uuid4().hex[:12].upper() if audit is not None else None
                pkg, audit_rec = self.storage.record_decision_atomic(
                    package=pkg,
                    previous_status=previous_status,
                    new_status=norm_decision,
                    reviewer=clean_reviewer,
                    reviewer_auth_status="self_declared_unauthenticated",
                    notes=clean_notes,
                    timestamp=timestamp,
                    audit_event_id=audit_evt_id,
                    audit_detail=audit_detail,
                )
                if audit is not None and audit_rec is not None:
                    audit.rows.append(audit_rec)
            elif audit is not None:
                audit.add(
                    "Human Approval Gate",
                    "human_decision_recorded",
                    "approval_package",
                    audit_detail,
                    incident_id=str(pkg.get("incident_id", "")),
                    package_id=package_id,
                    category="decision",
                    data_source=str(pkg.get("data_source", "")),
                )
            self._packages[package_id] = pkg
            return dict(pkg)


# ---------------------------------------------------------------------------
# Export Helpers: JSON, Markdown, PDF (ReportLab)
# ---------------------------------------------------------------------------

def _sanitize_for_export(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secret(obj)
    if isinstance(obj, dict):
        return {k: _sanitize_for_export(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_for_export(v) for v in obj]
    return obj


def export_package_json(package: dict[str, Any]) -> str:
    safe_pkg = _sanitize_for_export(package)
    safe_pkg["execution_enabled"] = False
    safe_pkg["read_only_verified"] = True
    return json.dumps(safe_pkg, indent=2, ensure_ascii=False, default=str)


def export_package_markdown(package: dict[str, Any]) -> str:
    p = _sanitize_for_export(package)
    rem = p.get("recommended_remediation", {})
    risk = p.get("risk_assessment", {})
    imp = p.get("impact_assessment", {})
    val = p.get("validation_plan", {})
    rb = p.get("rollback_plan", {})
    ev = p.get("evidence_summary", {})
    conf = p.get("diagnosis_confidence", {})
    inc_sum = p.get("incident_summary", {})

    def bullets(items: list[Any]) -> str:
        if not items:
            return "- None listed\n"
        return "".join(f"- {item}\n" for item in items)

    lines = [
        "# RootLens AI — Human Approval Package",
        "",
        "> **READ-ONLY MODE · RECOMMENDATION ONLY · NO PRODUCTION CHANGES**",
        f"> Execution enabled: **`{p.get('execution_enabled', False)}`**",
        "",
        "## 1. Package & Incident Overview",
        f"- **Approval Package ID:** `{p.get('approval_package_id', '')}`",
        f"- **Incident ID:** `{p.get('incident_id', '')}`",
        f"- **Created At:** {p.get('created_at', '')}",
        f"- **Approval Status:** **`{p.get('approval_status', 'PENDING_HUMAN_APPROVAL')}`**",
        f"- **Severity:** {inc_sum.get('severity', 'UNKNOWN')}",
        f"- **AI Mode:** {p.get('package_completeness', {}).get('ai_mode', 'Local fallback')}",
        "",
        inc_sum.get("executive_brief", ""),
        "",
        "## 2. Root Cause Diagnosis (Level 1)",
        f"- **Root Cause:** {p.get('root_cause', '')}",
        f"- **Confidence Score (Heuristic):** {conf.get('score', 0)}% — {conf.get('note', '')}",
        "",
        "### Observed Supporting Evidence",
        bullets(ev.get("supporting_evidence", [])),
        "### Contradicting Evidence / Uncertainty",
        bullets(ev.get("contradicting_evidence", [])),
        "### Disclosed Missing Information",
        bullets(ev.get("missing_evidence_disclosed", [])),
        "## 3. Recommended Remediation (AI-Generated Recommendation Only)",
        f"**Primary Recommendation:** {rem.get('primary_recommendation', '')}",
        "",
        f"**Technical Explanation:** {rem.get('technical_explanation', '')}",
        "",
        f"**Expected Outcome:** {rem.get('expected_outcome', '')}",
        "",
        "### Prerequisites",
        bullets(rem.get("prerequisites", [])),
        "### Alternative Recommendations",
    ]
    for alt in p.get("alternative_remediations", []):
        lines.append(
            f"- **#{alt.get('suitability_rank', '-')} {alt.get('title', '')}**: "
            f"{alt.get('description', '')} *(Trade-offs: {alt.get('trade_offs', '')})*"
        )
    lines.extend([
        "",
        "## 4. Risk Assessment (Heuristic)",
        f"- **Overall Risk Level:** {risk.get('risk_level', 'Unknown')} (Score: {risk.get('risk_score', 0)}/100)",
        f"- **Note:** {risk.get('risk_score_note', '')}",
        f"- **Residual Risk:** {risk.get('residual_risk', 'Unknown')}",
        f"- **Mitigation Strategy:** {risk.get('mitigation_strategy', '')}",
        "",
        "| Category | Likelihood | Severity | Description | Mitigation |",
        "|---|---|---|---|---|",
    ])
    for r in risk.get("identified_risks", []):
        lines.append(
            f"| {r.get('category','')} | {r.get('likelihood','')} | {r.get('severity','')} "
            f"| {r.get('description','')} | {r.get('mitigation','')} |"
        )
    lines.extend([
        "",
        "## 5. Business Impact Analysis",
        f"- **Severity:** {imp.get('severity', '')}",
        f"- **Blast Radius:** {imp.get('blast_radius', '')}",
        f"- **User Impact:** {imp.get('user_impact', '')}",
        f"- **Note:** {imp.get('observed_vs_estimated_note', '')}",
        "",
        "### Direct Impact (Observed)",
        bullets(imp.get("direct_impact", [])),
        "### Downstream Impact (Estimated Potential)",
        bullets(imp.get("downstream_impact", [])),
        "## 6. Proposed Validation Plan (NOT Executed)",
        f"*{val.get('validation_notes', 'Proposed plan only; not executed.')}*",
        "",
        f"**Observation Window:** {val.get('observation_window', '')}",
        "",
        "### Pre-Checks",
        bullets(val.get("pre_checks", [])),
        "### Post-Checks",
        bullets(val.get("post_checks", [])),
        "### Metrics to Monitor",
        bullets(val.get("metrics_to_monitor", [])),
        "### Success Criteria",
        bullets(val.get("success_criteria", [])),
        "### Failure Criteria",
        bullets(val.get("failure_criteria", [])),
        "## 7. Proposed Rollback Plan (NOT Executed)",
        f"*{rb.get('rollback_note', 'Proposed instructions only; not executed.')}*",
        "",
        f"**Responsible Role:** {rb.get('responsible_role', '')}",
        "",
        "### Rollback Triggers",
        bullets(rb.get("rollback_triggers", [])),
        "### Recovery Steps",
        bullets(rb.get("recovery_steps", [])),
        "### Data Safety Considerations",
        bullets(rb.get("data_safety_considerations", [])),
        "### Rollback Risks",
        bullets(rb.get("rollback_risks", [])),
        "## 8. Outstanding Assumptions",
        bullets(p.get("outstanding_assumptions", [])),
        "## 9. Human Decision Record",
    ])
    decisions = p.get("decision_history", [])
    if decisions:
        for d in decisions:
            lines.append(
                f"- **{d.get('decision')}** by {d.get('reviewer')} at {d.get('timestamp')} "
                f"(execution_triggered={d.get('execution_triggered', False)})"
                + (f" — Notes: {d.get('notes')}" if d.get("notes") else "")
            )
    else:
        lines.append("- Pending human approval decision. No action taken.")
    lines.extend([
        "",
        "---",
        "*Disclaimer: RootLens AI operates strictly in read-only recommendation mode. No production changes, restarts, deployments, or rollbacks are executed by this platform.*",
    ])
    return "\n".join(lines)


def _xml_safe(value: Any) -> str:
    return xml_escape(redact_secret(str(value if value is not None else "")))


def export_package_pdf(package: dict[str, Any]) -> bytes:
    """Generate a clean, professional RootLens AI Approval Package PDF using ReportLab."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    p = _sanitize_for_export(package)
    rem = p.get("recommended_remediation", {})
    risk = p.get("risk_assessment", {})
    imp = p.get("impact_assessment", {})
    val = p.get("validation_plan", {})
    rb = p.get("rollback_plan", {})
    ev = p.get("evidence_summary", {})
    conf = p.get("diagnosis_confidence", {})
    inc_sum = p.get("incident_summary", {})
    comp = p.get("package_completeness", {})

    navy = colors.HexColor("#0D1B2E")
    slate = colors.HexColor("#1E3A5F")
    blue = colors.HexColor("#2B6CB0")
    cyan = colors.HexColor("#0E7490")
    light_bg = colors.HexColor("#F1F5F9")
    warn_bg = colors.HexColor("#FEF3C7")
    warn_border = colors.HexColor("#D97706")
    border = colors.HexColor("#CBD5E1")
    text_dark = colors.HexColor("#0F172A")
    text_muted = colors.HexColor("#475569")
    red_txt = colors.HexColor("#B91C1C")
    amber_txt = colors.HexColor("#B45309")
    green_txt = colors.HexColor("#047857")

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=f"RootLens AI Approval Package - {p.get('approval_package_id', '')}",
        author="RootLens AI (Read-Only)",
    )

    styles = getSampleStyleSheet()
    s_title = ParagraphStyle("RLTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=18, textColor=colors.white, alignment=0, leading=22)
    s_subtitle = ParagraphStyle("RLSub", parent=styles["Normal"], fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#BAE6FD"), leading=12)
    s_h2 = ParagraphStyle("RLH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, textColor=navy, spaceBefore=12, spaceAfter=5, leading=15)
    s_h3 = ParagraphStyle("RLH3", parent=styles["Heading3"], fontName="Helvetica-Bold", fontSize=9.5, textColor=slate, spaceBefore=7, spaceAfter=3, leading=12)
    s_body = ParagraphStyle("RLBody", parent=styles["Normal"], fontName="Helvetica", fontSize=8.5, textColor=text_dark, leading=12, spaceAfter=3)
    s_small = ParagraphStyle("RLSmall", parent=styles["Normal"], fontName="Helvetica", fontSize=7.5, textColor=text_muted, leading=10)
    s_bullet = ParagraphStyle("RLBullet", parent=s_body, leftIndent=10, firstLineIndent=-6, spaceAfter=2)
    s_tag = ParagraphStyle("RLTag", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.5, textColor=cyan, spaceAfter=3)
    s_warn = ParagraphStyle("RLWarn", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.2, textColor=amber_txt, leading=11)
    s_cell = ParagraphStyle("RLCell", parent=styles["Normal"], fontName="Helvetica", fontSize=7.3, textColor=text_dark, leading=9.5)
    s_cell_hdr = ParagraphStyle("RLCellHdr", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.5, textColor=colors.white, leading=10)

    def bullet_list(items: list[Any], fallback: str = "None listed.") -> list[Any]:
        if not items:
            return [Paragraph(_xml_safe(fallback), s_small)]
        return [Paragraph(f"&bull; {_xml_safe(i)}", s_bullet) for i in items]

    def risk_color(level: str) -> colors.Color:
        lv = str(level).lower()
        if lv in ("critical", "high"):
            return red_txt
        if lv == "medium":
            return amber_txt
        return green_txt

    def add_footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.2)
        canvas.setFillColor(text_muted)
        canvas.drawString(
            15 * mm,
            9 * mm,
            f"RootLens AI | READ-ONLY · RECOMMENDATION ONLY · execution_enabled=False | {p.get('approval_package_id', '')}",
        )
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    story: list[Any] = []

    # Header Banner
    banner_tbl = Table(
        [[
            Paragraph("◈ ROOTLENS AI — HUMAN APPROVAL PACKAGE", s_title),
        ], [
            Paragraph(
                f"Autonomous Incident Intelligence &amp; Safe Remediation Planning  |  Package: {_xml_safe(p.get('approval_package_id'))}",
                s_subtitle,
            )
        ]],
        colWidths=[doc.width],
    )
    banner_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), navy),
        ("LEFTPADDING", (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("TOPPADDING", (0, 0), (0, 0), 12),
        ("BOTTOMPADDING", (0, 0), (0, 0), 2),
        ("TOPPADDING", (0, 1), (0, 1), 0),
        ("BOTTOMPADDING", (0, 1), (0, 1), 11),
    ]))
    story.append(banner_tbl)
    story.append(Spacer(1, 7))

    # Read-Only Disclaimer Strip
    warn_tbl = Table(
        [[Paragraph(
            "READ-ONLY MODE · RECOMMENDATION ONLY · NO PRODUCTION CHANGES WILL BE APPLIED BY ROOTLENS AI. "
            f"execution_enabled = {str(p.get('execution_enabled', False)).upper()} | "
            f"Approval Status = {_xml_safe(p.get('approval_status', 'PENDING_HUMAN_APPROVAL'))}",
            s_warn,
        )]],
        colWidths=[doc.width],
    )
    warn_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), warn_bg),
        ("BOX", (0, 0), (-1, -1), 1, warn_border),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(warn_tbl)
    story.append(Spacer(1, 8))

    # Metadata Grid
    meta_rows = [
        [
            Paragraph("<b>Incident ID</b>", s_cell), Paragraph(_xml_safe(p.get("incident_id")), s_cell),
            Paragraph("<b>Generated At</b>", s_cell), Paragraph(_xml_safe(p.get("created_at")), s_cell),
        ],
        [
            Paragraph("<b>Severity</b>", s_cell), Paragraph(_xml_safe(inc_sum.get("severity")), s_cell),
            Paragraph("<b>AI Reasoning Mode</b>", s_cell), Paragraph(_xml_safe(comp.get("ai_mode", "Local fallback")), s_cell),
        ],
        [
            Paragraph("<b>Root Cause</b>", s_cell), Paragraph(_xml_safe(p.get("root_cause")), s_cell),
            Paragraph("<b>Confidence (Heuristic)</b>", s_cell), Paragraph(f"{_xml_safe(conf.get('score', 0))}%", s_cell),
        ],
        [
            Paragraph("<b>Risk Level</b>", s_cell),
            Paragraph(f"<font color='{risk_color(risk.get('risk_level','Medium')).hexval()}'><b>{_xml_safe(risk.get('risk_level'))} ({_xml_safe(risk.get('risk_score'))}/100)</b></font>", s_cell),
            Paragraph("<b>Approval Status</b>", s_cell), Paragraph(f"<b>{_xml_safe(p.get('approval_status'))}</b>", s_cell),
        ],
    ]
    meta_tbl = Table(meta_rows, colWidths=[32 * mm, 60 * mm, 36 * mm, doc.width - 128 * mm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), light_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, border),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(meta_tbl)

    # Executive Summary & Observed Facts
    story.append(Paragraph("1. Incident Summary &amp; Root Cause Diagnosis", s_h2))
    story.append(Paragraph("[LABEL: OBSERVED FACTS + LEVEL 1 DIAGNOSIS]", s_tag))
    story.append(Paragraph(_xml_safe(inc_sum.get("executive_brief", "")), s_body))
    story.append(Paragraph(f"<i>Confidence Note: {_xml_safe(conf.get('note', ''))}</i>", s_small))
    story.append(Paragraph("Supporting Evidence", s_h3))
    story.extend(bullet_list(ev.get("supporting_evidence", [])[:12]))
    if ev.get("contradicting_evidence"):
        story.append(Paragraph("Contradicting Evidence / Uncertainty", s_h3))
        story.extend(bullet_list(ev.get("contradicting_evidence", [])))

    # Remediation Recommendation
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=6))
    story.append(Paragraph("2. Remediation Recommendation", s_h2))
    story.append(Paragraph("[LABEL: AI-GENERATED RECOMMENDATION ONLY — NOT EXECUTED]", s_tag))
    story.append(Paragraph(f"<b>Primary Recommendation:</b> {_xml_safe(rem.get('primary_recommendation'))}", s_body))
    story.append(Paragraph(f"<b>Technical Explanation:</b> {_xml_safe(rem.get('technical_explanation'))}", s_body))
    story.append(Paragraph(f"<b>Expected Outcome:</b> {_xml_safe(rem.get('expected_outcome'))}", s_body))
    story.append(Paragraph("Prerequisites", s_h3))
    story.extend(bullet_list(rem.get("prerequisites", [])))
    story.append(Paragraph("Alternative Recommendations", s_h3))
    for alt in p.get("alternative_remediations", []):
        story.append(Paragraph(
            f"&bull; <b>#{_xml_safe(alt.get('suitability_rank'))} {_xml_safe(alt.get('title'))}:</b> "
            f"{_xml_safe(alt.get('description'))} <i>(Trade-offs: {_xml_safe(alt.get('trade_offs'))})</i>",
            s_bullet,
        ))

    # Risk Analysis Table
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=6))
    story.append(Paragraph("3. Risk Assessment", s_h2))
    story.append(Paragraph("[LABEL: HEURISTIC RISK ASSESSMENT — NOT A MEASURED PROBABILITY]", s_tag))
    story.append(Paragraph(
        f"<b>Overall Risk:</b> {_xml_safe(risk.get('risk_level'))} | "
        f"<b>Score:</b> {_xml_safe(risk.get('risk_score'))}/100 | "
        f"<b>Likelihood:</b> {_xml_safe(risk.get('likelihood'))} | "
        f"<b>Residual Risk:</b> {_xml_safe(risk.get('residual_risk'))}",
        s_body,
    ))
    story.append(Paragraph(_xml_safe(risk.get("risk_explanation", "")), s_body))
    risk_rows = [[
        Paragraph("Category", s_cell_hdr),
        Paragraph("Lik.", s_cell_hdr),
        Paragraph("Sev.", s_cell_hdr),
        Paragraph("Risk Description", s_cell_hdr),
        Paragraph("Mitigation", s_cell_hdr),
    ]]
    for item in risk.get("identified_risks", []):
        risk_rows.append([
            Paragraph(_xml_safe(item.get("category")), s_cell),
            Paragraph(_xml_safe(item.get("likelihood")), s_cell),
            Paragraph(_xml_safe(item.get("severity")), s_cell),
            Paragraph(_xml_safe(item.get("description")), s_cell),
            Paragraph(_xml_safe(item.get("mitigation")), s_cell),
        ])
    rtbl = Table(risk_rows, colWidths=[28 * mm, 14 * mm, 16 * mm, 62 * mm, doc.width - 120 * mm], repeatRows=1)
    rtbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), slate),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light_bg]),
        ("GRID", (0, 0), (-1, -1), 0.4, border),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]))
    story.append(Spacer(1, 3))
    story.append(rtbl)

    # Business Impact
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=8))
    story.append(Paragraph("4. Business Impact Analysis", s_h2))
    story.append(Paragraph("[LABEL: OBSERVED IMPACT VS ESTIMATED POTENTIAL IMPACT]", s_tag))
    story.append(Paragraph(
        f"<b>Severity:</b> {_xml_safe(imp.get('severity'))} | "
        f"<b>Blast Radius:</b> {_xml_safe(imp.get('blast_radius'))}",
        s_body,
    ))
    story.append(Paragraph(f"<b>User Impact:</b> {_xml_safe(imp.get('user_impact'))}", s_body))
    story.append(Paragraph("Direct Observed Impact", s_h3))
    story.extend(bullet_list(imp.get("direct_impact", [])))
    story.append(Paragraph("Downstream Estimated Exposure", s_h3))
    story.extend(bullet_list(imp.get("downstream_impact", [])))
    story.append(Paragraph(f"<i>{_xml_safe(imp.get('observed_vs_estimated_note', ''))}</i>", s_small))

    # Validation Plan
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=8))
    story.append(Paragraph("5. Validation Strategy", s_h2))
    story.append(Paragraph("[LABEL: PROPOSED VALIDATION PLAN — NOT EXECUTED]", s_tag))
    story.append(Paragraph(f"<b>Strategy:</b> {_xml_safe(val.get('validation_strategy'))}", s_body))
    story.append(Paragraph(f"<b>Observation Window:</b> {_xml_safe(val.get('observation_window'))}", s_body))
    story.append(Paragraph("Pre-Checks", s_h3))
    story.extend(bullet_list(val.get("pre_checks", [])))
    story.append(Paragraph("Post-Checks &amp; Metrics to Monitor", s_h3))
    story.extend(bullet_list(val.get("post_checks", []) + val.get("metrics_to_monitor", [])))
    story.append(Paragraph("Success Criteria", s_h3))
    story.extend(bullet_list(val.get("success_criteria", [])))
    story.append(Paragraph("Failure Criteria", s_h3))
    story.extend(bullet_list(val.get("failure_criteria", [])))

    # Rollback Plan
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=8))
    story.append(Paragraph("6. Rollback Strategy", s_h2))
    story.append(Paragraph("[LABEL: PROPOSED ROLLBACK INSTRUCTIONS — NOT EXECUTED]", s_tag))
    story.append(Paragraph(f"<b>Strategy:</b> {_xml_safe(rb.get('rollback_strategy'))}", s_body))
    story.append(Paragraph(f"<b>Responsible Human Role:</b> {_xml_safe(rb.get('responsible_role'))}", s_body))
    story.append(Paragraph("Rollback Triggers", s_h3))
    story.extend(bullet_list(rb.get("rollback_triggers", [])))
    story.append(Paragraph("Recovery Steps", s_h3))
    story.extend(bullet_list(rb.get("recovery_steps", [])))
    story.append(Paragraph("Data Safety Considerations", s_h3))
    story.extend(bullet_list(rb.get("data_safety_considerations", [])))
    story.append(Paragraph("Rollback Risks", s_h3))
    story.extend(bullet_list(rb.get("rollback_risks", [])))

    # Assumptions & Missing Info
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=8))
    story.append(Paragraph("7. Outstanding Assumptions &amp; Missing Evidence", s_h2))
    story.append(Paragraph("[LABEL: UNVERIFIED ASSUMPTIONS]", s_tag))
    story.extend(bullet_list(p.get("outstanding_assumptions", [])))
    if ev.get("missing_evidence_disclosed"):
        story.append(Paragraph("Missing Information Disclosed", s_h3))
        story.extend(bullet_list(ev.get("missing_evidence_disclosed", [])))

    # Approval Decision
    story.append(HRFlowable(width="100%", thickness=0.5, color=border, spaceBefore=8))
    story.append(Paragraph("8. Human Approval Decision Record", s_h2))
    decisions = p.get("decision_history", [])
    if decisions:
        d_rows = [[
            Paragraph("Decision", s_cell_hdr),
            Paragraph("Reviewer", s_cell_hdr),
            Paragraph("Timestamp (UTC)", s_cell_hdr),
            Paragraph("Notes", s_cell_hdr),
            Paragraph("Executed?", s_cell_hdr),
        ]]
        for d in decisions:
            d_rows.append([
                Paragraph(f"<b>{_xml_safe(d.get('decision'))}</b>", s_cell),
                Paragraph(_xml_safe(d.get("reviewer")), s_cell),
                Paragraph(_xml_safe(d.get("timestamp")), s_cell),
                Paragraph(_xml_safe(d.get("notes") or "—"), s_cell),
                Paragraph("NO (False)", s_cell),
            ])
        dtbl = Table(d_rows, colWidths=[38 * mm, 28 * mm, 33 * mm, doc.width - 117 * mm, 18 * mm], repeatRows=1)
        dtbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), blue),
            ("GRID", (0, 0), (-1, -1), 0.4, border),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(dtbl)
    else:
        story.append(Paragraph(
            "<b>Status: PENDING HUMAN APPROVAL.</b> No human decision has been recorded yet. "
            "No production changes have been executed.",
            s_body,
        ))

    story.append(Spacer(1, 10))
    disclaimer_tbl = Table(
        [[Paragraph(
            "<b>READ-ONLY DISCLAIMER:</b> RootLens AI is an autonomous incident intelligence and safe remediation "
            "planning prototype. It reads synthetic telemetry, logs, and platform events only. It never restarts "
            "services, modifies configurations, runs shell commands, executes SQL, or applies production changes "
            "even after human approval. Human control is permanently enforced (execution_enabled = False).",
            s_small,
        )]],
        colWidths=[doc.width],
    )
    disclaimer_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), light_bg),
        ("BOX", (0, 0), (-1, -1), 0.6, slate),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(disclaimer_tbl)

    doc.build(story, onFirstPage=add_footer, onLaterPages=add_footer)
    return buf.getvalue()
