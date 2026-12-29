"""Level 2 specialist agents for RootLens AI (READ-ONLY / RECOMMENDATION ONLY).

All agents reuse GeminiTeam._ask from rootlens.gemini_agents when Gemini is available,
validate returned JSON schemas strictly, ground evidence references strictly to the
supplied evidence_register IDs, and fall back to deterministic scenario-aware local
reasoning when Gemini is unavailable or returns invalid output.

EXECUTION_ENABLED is permanently False. No agent may execute any remediation action.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from rootlens.core import SERVICE_BUSINESS_FUNCTIONS, SERVICE_DEPENDENCIES
from rootlens.gemini_agents import GeminiTeam, redact_secret

EXECUTION_ENABLED = False
VALID_RISK_LEVELS = ("Low", "Medium", "High", "Critical")
VALID_LIKELIHOODS = ("Low", "Medium", "High")
INITIAL_APPROVAL_STATUS = "PENDING_HUMAN_APPROVAL"
SAFETY_NOTICE = (
    "RECOMMENDATION ONLY · READ-ONLY MODE · "
    "NO PRODUCTION CHANGES WILL BE APPLIED BY ROOTLENS AI · "
    "WAITING FOR HUMAN APPROVAL"
)


def _classify_scenario(root_cause: str) -> str:
    rc = (root_cause or "").lower()
    if "insufficient" in rc or not rc.strip():
        return "insufficient"
    if "database" in rc or "connection pool" in rc:
        return "database"
    if "memory" in rc or "leak" in rc:
        return "memory"
    if "deployment" in rc or "regression" in rc or "application" in rc:
        return "deployment"
    return "generic"


def _allowed_evidence_ids(incident: dict[str, Any]) -> list[str]:
    return [
        str(item["id"])
        for item in incident.get("evidence_register", [])
        if isinstance(item, dict) and item.get("id")
    ]


def _filter_evidence_refs(refs: Any, allowed: list[str], fallback: list[str]) -> list[str]:
    if not isinstance(refs, list):
        return list(fallback)
    allowed_set = set(allowed)
    cleaned = [str(r) for r in refs if str(r) in allowed_set]
    return cleaned if cleaned else list(fallback)


def _extract_observed_anomalies_by_service(incident: dict[str, Any]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for a in incident.get("anomalies", []):
        svc = str(a.get("service", "Unknown"))
        msg = f"{a.get('metric')}={a.get('value')} (baseline {a.get('baseline')}, severity {a.get('severity')})"
        grouped.setdefault(svc, []).append(msg)
    return grouped


def _downstream_services(affected: list[str]) -> list[str]:
    downstream: set[str] = set()
    affected_set = set(affected)
    for svc, deps in SERVICE_DEPENDENCIES.items():
        if svc not in affected_set and any(d in affected_set for d in deps):
            downstream.add(svc)
    return sorted(downstream)


def _normalize_risk_level(value: Any, default: str = "Medium") -> str:
    if isinstance(value, str):
        for lvl in VALID_RISK_LEVELS:
            if value.strip().lower() == lvl.lower():
                return lvl
    return default


def _normalize_likelihood(value: Any, default: str = "Medium") -> str:
    if isinstance(value, str):
        for lvl in VALID_LIKELIHOODS:
            if value.strip().lower() == lvl.lower():
                return lvl
    return default


def _clamp_score(value: Any, default: int = 50) -> int:
    try:
        num = int(round(float(value)))
        return max(0, min(100, num))
    except Exception:
        return default


def _as_str_list(value: Any, default: list[str]) -> list[str]:
    if isinstance(value, list) and value:
        return [str(x) for x in value if str(x).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return list(default)


def _as_str(value: Any, default: str) -> str:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return default


def _release_event_note(incident: dict[str, Any]) -> str | None:
    """Return an actual recorded deployment/release event message if present in evidence."""
    for item in incident.get("evidence_register", []):
        if item.get("source") == "events":
            text = str(item.get("text", ""))
            if "release" in text.lower() or "deploy" in text.lower():
                return text
    return None


def _select_sample_refs(incident: dict[str, Any], limit: int = 8) -> list[str]:
    reg = incident.get("evidence_register", [])
    metrics = [str(e["id"]) for e in reg if e.get("source") == "metrics"][:4]
    logs = [str(e["id"]) for e in reg if e.get("source") == "logs"][-3:]
    events = [str(e["id"]) for e in reg if e.get("source") == "events"][-2:]
    combined: list[str] = []
    for eid in metrics + logs + events:
        if eid not in combined:
            combined.append(eid)
    return combined[:limit]


def _validate_required_fields(data: dict[str, Any], required: tuple[str, ...]) -> list[str]:
    missing: list[str] = []
    for key in required:
        if key not in data or data[key] is None:
            missing.append(key)
    return missing


def _ensure_read_only_metadata(
    result: dict[str, Any],
    agent_name: str,
    mode: str,
    reason: str = "",
    api_key: str = "",
) -> dict[str, Any]:
    out = dict(result)
    out["_agent"] = agent_name
    out["_mode"] = mode
    out["_execution_enabled"] = False
    if reason:
        out["_reason"] = redact_secret(reason, api_key)
    elif "_reason" in out:
        out["_reason"] = redact_secret(str(out["_reason"]), api_key)
    return out


# ---------------------------------------------------------------------------
# Deterministic scenario-specific fallbacks (grounded in supplied evidence)
# ---------------------------------------------------------------------------

def _fallback_remediation(incident: dict[str, Any]) -> dict[str, Any]:
    scenario = _classify_scenario(incident.get("root_cause", ""))
    affected = incident.get("affected_components") or list(_extract_observed_anomalies_by_service(incident).keys())
    refs = _select_sample_refs(incident)
    has_evidence = bool(incident.get("supporting_evidence"))

    if scenario == "database":
        return {
            "primary_recommendation": (
                "Review database connection pool sizing, connection lifecycle management, "
                "and application-side connection leaks across Database and Checkout before proposing "
                "any controlled configuration adjustment."
            ),
            "technical_explanation": (
                "Observed telemetry shows elevated database connection utilization alongside "
                "connection pool exhaustion / acquisition timeout logs and elevated latency/error "
                "rates on dependent services. Reviewing pool boundaries and connection release paths "
                "directly addresses saturation without prematurely changing production limits."
            ),
            "alternative_recommendations": [
                {
                    "title": "Audit long-running queries and uncommitted transactions",
                    "description": (
                        "Inspect database session diagnostics to determine whether slow queries or idle-in-transaction "
                        "connections are holding pool slots longer than expected."
                    ),
                    "suitability_rank": 2,
                    "trade_offs": "Low change risk, read-only diagnostic step, but may not resolve bursts alone if leaks exist.",
                },
                {
                    "title": "Review client retry/backoff and timeout policies",
                    "description": (
                        "Evaluate Checkout and API Gateway retry amplification under timeout errors to prevent "
                        "connection storms during saturation."
                    ),
                    "suitability_rank": 3,
                    "trade_offs": "Reduces cascading contention, but requires coordinated service owner review.",
                },
                {
                    "title": "Evaluate controlled connection pool capacity increase (only after DB review)",
                    "description": (
                        "If leak/query review confirms healthy usage, a DBA may evaluate raising pool limits "
                        "within verified database host resource headroom."
                    ),
                    "suitability_rank": 4,
                    "trade_offs": "May relieve saturation quickly but can worsen CPU/memory contention on Database if applied blindly.",
                },
            ],
            "prerequisites": [
                "Database owner and Checkout service owner review of active session and pool diagnostics.",
                "Confirmation of current approved connection pool configuration (not present in simulator telemetry).",
                "Verified snapshot/record of current configuration for rollback readiness.",
                "Maintenance window or human change-advisory approval before any external action.",
            ],
            "affected_services": affected or ["Database", "Checkout", "API Gateway"],
            "expected_outcome": (
                "Once an approved remediation is applied externally by human operators, database connection "
                "utilization should fall below threshold, acquisition timeout logs should stop, and Checkout / "
                "API Gateway latency and error rates should recover toward baseline."
            ),
            "potential_side_effects": [
                "Increasing pool limits without fixing leaks can amplify database CPU and memory pressure.",
                "Tightening connection timeouts may surface short-term client failures if slow queries persist.",
            ],
            "assumptions": [
                "Current pool sizing, max_connections, and DB host memory limits are not present in telemetry.",
                "RootLens AI has not inspected application source code or live database session tables.",
                "Simulator evidence represents synthetic signals; real incident triage must verify live diagnostics.",
            ],
            "missing_information": [
                "Exact database connection pool configuration values.",
                "Active query execution plans and lock wait states.",
                "Recent traffic volume changes or batch job schedules.",
            ],
            "evidence_references": refs,
            "proposed_instructions_note": "Proposed investigation/remediation plan only. NO commands executed by RootLens AI.",
        }

    if scenario == "memory":
        return {
            "primary_recommendation": (
                "Investigate memory allocation behavior, object retention, and garbage-collection pressure "
                "on affected services, prioritizing heap/runtime profiling before any approved restart or "
                "capacity adjustment."
            ),
            "technical_explanation": (
                "Observed telemetry shows steadily rising memory utilization accompanied by elevated garbage "
                "collection duration warnings and Checkout latency/error degradation. Profiling retention "
                "paths addresses the suspected leak source rather than masking it temporarily."
            ),
            "alternative_recommendations": [
                {
                    "title": "Plan a controlled rolling restart as temporary relief (external human action only)",
                    "description": (
                        "If memory exhaustion threatens imminent service instability, operators may consider a "
                        "staggered restart after capturing diagnostic heap data."
                    ),
                    "suitability_rank": 2,
                    "trade_offs": "Restores memory headroom temporarily but loses live state and does not fix an underlying leak.",
                },
                {
                    "title": "Review recent configuration or dependency changes affecting caches/buffers",
                    "description": (
                        "Check cache TTLs, unbounded queues, and batch sizes for changes correlated with memory growth."
                    ),
                    "suitability_rank": 3,
                    "trade_offs": "Safe investigative step, though requires change-history access outside telemetry.",
                },
                {
                    "title": "Evaluate temporary memory limit headroom (if workload growth is legitimate)",
                    "description": (
                        "Confirm whether growth reflects a leak versus sustained demand before considering capacity changes."
                    ),
                    "suitability_rank": 4,
                    "trade_offs": "Delays exhaustion but increases resource cost and masks leaks if used without profiling.",
                },
            ],
            "prerequisites": [
                "Capture runtime heap/GC diagnostics before any restart clears in-memory evidence.",
                "Confirm current container/host memory limits and approved baseline configuration.",
                "Coordinate with service owners to verify redundancy prior to any external action.",
            ],
            "affected_services": affected or ["Checkout", "API Gateway"],
            "expected_outcome": (
                "After root cause resolution by human operators, memory utilization should stabilize below "
                "threshold, GC duration warnings should clear, and Checkout latency/error rate should trend back to baseline."
            ),
            "potential_side_effects": [
                "Capturing full heap dumps on a memory-constrained process may briefly pause request processing.",
                "Unplanned restarts without redundancy can trigger brief availability dips.",
            ],
            "assumptions": [
                "Heap dumps, allocation flamegraphs, and runtime version details are not available in telemetry.",
                "Sustained memory growth suggests a leak, but legitimate traffic/cache growth is not ruled out.",
            ],
            "missing_information": [
                "Exact process memory limits and heap sizing.",
                "Object retention breakdown and GC pause histograms.",
                "Recent release/config diffs for affected services.",
            ],
            "evidence_references": refs,
            "proposed_instructions_note": "Proposed investigation/remediation plan only. NO commands executed by RootLens AI.",
        }

    if scenario == "deployment":
        evt_note = _release_event_note(incident)
        release_context = f"Recorded platform event: '{evt_note}'." if evt_note else "A recent deployment/release event was recorded."
        return {
            "primary_recommendation": (
                "Review the recent release changes and checkout validation regression, and prepare a controlled "
                "release rollback recommendation for human change approval if regression is confirmed."
            ),
            "technical_explanation": (
                f"{release_context} Observed telemetry shows sharply elevated Checkout error rates and latency "
                "with unhandled checkout validation regression exceptions and downstream API Gateway errors. "
                "Reviewing the release diff and preparing a rollback option targets the most likely trigger."
            ),
            "alternative_recommendations": [
                {
                    "title": "Disable the regressed validation path via existing feature flag (if available)",
                    "description": (
                        "If the changed checkout validation logic is gated by a feature flag, operators may evaluate "
                        "disabling only that path rather than rolling back the entire release."
                    ),
                    "suitability_rank": 2,
                    "trade_offs": "Narrower blast radius than full rollback, but only viable if an approved flag exists.",
                },
                {
                    "title": "Prepare a targeted hotfix patch after isolating the failing validation rule",
                    "description": (
                        "If the previous release cannot be restored due to schema or dependency constraints, prepare "
                        "a peer-reviewed forward fix with regression tests."
                    ),
                    "suitability_rank": 3,
                    "trade_offs": "Avoids rollback compatibility issues but typically takes longer to validate safely.",
                },
            ],
            "prerequisites": [
                "Verify exact release artifact identifier, diff contents, and last known good release.",
                "Confirm database schema and API contract backward compatibility before recommending rollback.",
                "Obtain peer review and change-owner approval prior to any external deployment action.",
            ],
            "affected_services": affected or ["Checkout", "API Gateway"],
            "expected_outcome": (
                "Once an approved rollback or targeted fix is performed externally, checkout validation exceptions "
                "should cease and Checkout and API Gateway error rates and latency should return toward baseline."
            ),
            "potential_side_effects": [
                "Rolling back a release may revert unrelated improvements or introduce schema/contract mismatches.",
                "Disabling validation logic prematurely could affect data quality or business rule enforcement.",
            ],
            "assumptions": [
                "Exact code diff, previous artifact version, and schema migration state are not present in telemetry.",
                "Timing correlation with the platform event is strong but does not by itself prove causality.",
            ],
            "missing_information": [
                "Full stack trace of the checkout validation exception.",
                "Previous approved release artifact identifier and compatibility matrix.",
                "Whether any database migrations accompanied the release.",
            ],
            "evidence_references": refs,
            "proposed_instructions_note": "Proposed investigation/remediation plan only. NO commands executed by RootLens AI.",
        }

    return {
        "primary_recommendation": (
            "Do not apply remediation yet. Gather additional telemetry, logs, and change history because "
            "current Level 1 evidence is insufficient to justify a targeted production change."
        ),
        "technical_explanation": (
            "The Level 1 diagnosis reports weak or inconclusive evidence. Recommending a specific fix without "
            "strong supporting signals risks introducing unnecessary disruption or addressing the wrong component."
        ),
        "alternative_recommendations": [
            {
                "title": "Continue read-only monitoring and collect additional diagnostic signals",
                "description": "Allow more telemetry samples to accumulate and inspect service-specific dashboards.",
                "suitability_rank": 1,
                "trade_offs": "Zero change risk, though diagnosis remains pending until clearer signals emerge.",
            }
        ],
        "prerequisites": [
            "Fresh telemetry showing reproducible threshold breaches or clear error patterns.",
            "Manual triage confirmation from the relevant service owner.",
        ],
        "affected_services": affected,
        "expected_outcome": (
            "Additional evidence should enable a higher-confidence diagnosis before any remediation plan is approved."
        ),
        "potential_side_effects": [
            "Delaying action if a hidden issue worsens; mitigate via continued read-only alerting."
        ],
        "assumptions": [
            "Insufficient evidence was available during the Level 1 investigation snapshot."
            if not has_evidence
            else "Collected evidence did not strongly differentiate a single root cause."
        ],
        "missing_information": [
            "Clear anomalous metric observations and correlated error logs.",
            "Recent platform or deployment change records.",
        ],
        "evidence_references": refs,
        "proposed_instructions_note": "Proposed investigation/remediation plan only. NO commands executed by RootLens AI.",
    }


def _fallback_risk(incident: dict[str, Any], remediation: dict[str, Any]) -> dict[str, Any]:
    scenario = _classify_scenario(incident.get("root_cause", ""))
    if scenario == "database":
        identified = [
            {"category": "Service availability", "description": "Database or Checkout contention during pool/config changes could briefly elevate request failures.", "likelihood": "Medium", "severity": "High", "mitigation": "Perform changes only after human review, during controlled windows, with gradual verification."},
            {"category": "Data integrity", "description": "Forcefully terminating active DB connections could abort in-flight checkout transactions.", "likelihood": "Medium", "severity": "High", "mitigation": "Avoid abrupt kills; review transaction idempotency and uncommitted work before any external action."},
            {"category": "Performance regression", "description": "Raising pool size without leak fixes may increase DB CPU saturation and lock contention.", "likelihood": "High", "severity": "High", "mitigation": "Audit leaks and slow queries first; monitor CPU and query latency continuously after any approved change."},
            {"category": "Security", "description": "Broadening connection limits or altering auth/pooling rules could widen exposure to connection-flood denial of service.", "likelihood": "Low", "severity": "Medium", "mitigation": "Preserve least-privilege credentials and rate limiting at API Gateway."},
            {"category": "Dependency", "description": "Authentication, Checkout, and Payment all depend on Database; changes affect shared capacity.", "likelihood": "Medium", "severity": "High", "mitigation": "Verify health across all Database-dependent services during validation."},
            {"category": "Configuration compatibility", "description": "Application pool settings may mismatch Database server max connection limits.", "likelihood": "Medium", "severity": "High", "mitigation": "Cross-check approved client and server configurations with the DBA prior to change approval."},
            {"category": "Operational complexity", "description": "Coordinating DB and application pool lifecycle changes spans multiple teams.", "likelihood": "Medium", "severity": "Medium", "mitigation": "Assign clear human owners for Database and Checkout changes."},
            {"category": "Recovery difficulty", "description": "Reverting pool configuration is usually straightforward, though active saturation may delay recovery.", "likelihood": "Low", "severity": "Medium", "mitigation": "Keep previous approved config backed up and document connection draining steps."},
        ]
        return {
            "risk_level": "High",
            "risk_score": 72,
            "risk_score_note": "Heuristic risk assessment based on failure domain and dependency coupling, not a measured probability.",
            "identified_risks": identified,
            "likelihood": "Medium",
            "severity": "High",
            "mitigation_strategy": (
                "Prioritize read-only leak and query analysis before resizing pools; validate DB host headroom; "
                "require DBA and Checkout owner approval; retain previous configuration for rollback."
            ),
            "residual_risk": "Medium",
            "risk_explanation": (
                "Database is a shared dependency for Authentication, Checkout, and Payment. Any configuration change "
                "to connection pooling carries High heuristic risk due to potential resource contention and connection starvation."
            ),
        }

    if scenario == "memory":
        identified = [
            {"category": "Service availability", "description": "Memory pressure or uncoordinated restarts can interrupt active Checkout requests.", "likelihood": "Medium", "severity": "High", "mitigation": "Verify redundancy and perform any approved restart one instance at a time."},
            {"category": "Data integrity", "description": "Abrupt termination during GC pressure or restart could drop in-memory transient state.", "likelihood": "Low", "severity": "Medium", "mitigation": "Confirm Checkout persists durable state externally before any restart."},
            {"category": "Performance regression", "description": "Heap profiling or GC tuning may temporarily increase pause times and latency.", "likelihood": "Medium", "severity": "Medium", "mitigation": "Prefer low-overhead diagnostics first and monitor latency closely."},
            {"category": "Security", "description": "Heap dumps may capture sensitive tokens or request payloads if stored insecurely.", "likelihood": "Medium", "severity": "High", "mitigation": "Restrict access, encrypt diagnostic dumps, and follow retention policies."},
            {"category": "Dependency", "description": "Slow Checkout responses can cause upstream queuing and timeouts in API Gateway.", "likelihood": "Medium", "severity": "Medium", "mitigation": "Monitor upstream API Gateway error rate and latency alongside Checkout."},
            {"category": "Configuration compatibility", "description": "Changing runtime memory limits without verifying host headroom may trigger OS OOM kills.", "likelihood": "Low", "severity": "High", "mitigation": "Confirm host/container capacity limits before proposing limit increases."},
            {"category": "Operational complexity", "description": "Diagnosing object retention leaks requires engineering profiling expertise.", "likelihood": "Medium", "severity": "Medium", "mitigation": "Engage application owners to interpret retention profiles."},
            {"category": "Recovery difficulty", "description": "Restoring prior config or restarting instances is generally low difficulty if a leak patch is not yet ready.", "likelihood": "Low", "severity": "Low", "mitigation": "Document baseline memory settings and approved restart sequencing."},
        ]
        return {
            "risk_level": "Medium",
            "risk_score": 58,
            "risk_score_note": "Heuristic risk assessment based on failure domain and dependency coupling, not a measured probability.",
            "identified_risks": identified,
            "likelihood": "Medium",
            "severity": "Medium",
            "mitigation_strategy": (
                "Protect sensitive diagnostic artifacts, confirm host headroom before adjusting limits, "
                "and stage any approved recovery actions to preserve availability."
            ),
            "residual_risk": "Low",
            "risk_explanation": (
                "Memory pressure carries Medium heuristic risk: diagnostic profiling is low-to-medium impact, "
                "while uncoordinated restarts or unbounded memory increases could affect stability or data confidentiality in dumps."
            ),
        }

    if scenario == "deployment":
        identified = [
            {"category": "Service availability", "description": "Release rollback or hotfix rollout can cause brief service disruption if instances restart together.", "likelihood": "Medium", "severity": "High", "mitigation": "Recommend rolling/staged recovery after confirming capacity headroom."},
            {"category": "Data integrity", "description": "Rolling back application code after incompatible schema or validation changes may corrupt or reject records.", "likelihood": "Medium", "severity": "Critical", "mitigation": "Verify database schema and payload backward compatibility before approving rollback."},
            {"category": "Performance regression", "description": "Restoring an older release may reintroduce previously fixed performance issues.", "likelihood": "Low", "severity": "Medium", "mitigation": "Review release diff notes to check for performance fixes included in the new release."},
            {"category": "Security", "description": "Rolling back a release could revert a security patch or validation safeguard.", "likelihood": "Low", "severity": "High", "mitigation": "Confirm whether the release includes security fixes before reverting."},
            {"category": "Dependency", "description": "API Gateway, Payment, and Database contracts must remain compatible with the reverted Checkout version.", "likelihood": "Medium", "severity": "High", "mitigation": "Run interface compatibility checks against downstream and upstream services."},
            {"category": "Configuration compatibility", "description": "Config flags or environment variables introduced for the new release may behave differently on the prior version.", "likelihood": "Medium", "severity": "Medium", "mitigation": "Compare configuration keys between current and previous approved releases."},
            {"category": "Operational complexity", "description": "Coordinating release review, rollback verification, and stakeholder sign-off requires structured change control.", "likelihood": "Medium", "severity": "Medium", "mitigation": "Use this approval package to track human sign-off and validation steps."},
            {"category": "Recovery difficulty", "description": "Reverting code is normally fast if artifacts exist, but schema reversals can be complex.", "likelihood": "Medium", "severity": "High", "mitigation": "Document artifact availability and forward-fix contingency before approving."},
        ]
        return {
            "risk_level": "High",
            "risk_score": 76,
            "risk_score_note": "Heuristic risk assessment based on failure domain and dependency coupling, not a measured probability.",
            "identified_risks": identified,
            "likelihood": "Medium",
            "severity": "High",
            "mitigation_strategy": (
                "Validate schema, security, and dependency compatibility before any human-approved rollback; "
                "maintain a forward-fix option if backward compatibility cannot be confirmed."
            ),
            "residual_risk": "Medium",
            "risk_explanation": (
                "Deployment rollback carries High heuristic risk because version, schema, security, and API "
                "compatibility must be confirmed externally before reverting."
            ),
        }

    return {
        "risk_level": "Low",
        "risk_score": 25,
        "risk_score_note": "Heuristic risk assessment based on weak evidence and recommended hold-and-observe posture.",
        "identified_risks": [
            {"category": "Service availability", "description": "Low immediate risk from read-only observation; risk rises if an undetected issue escalates.", "likelihood": "Low", "severity": "Medium", "mitigation": "Continue monitoring thresholds and escalate if anomalies intensify."},
            {"category": "Data integrity", "description": "No data changes are proposed while evidence remains insufficient.", "likelihood": "Low", "severity": "Low", "mitigation": "Maintain read-only posture until root cause is established."},
            {"category": "Performance regression", "description": "No configuration or code changes proposed.", "likelihood": "Low", "severity": "Low", "mitigation": "Continue baseline comparisons."},
            {"category": "Security", "description": "No access or permission changes proposed.", "likelihood": "Low", "severity": "Low", "mitigation": "Retain standard audit logging."},
            {"category": "Dependency", "description": "Unknown until stronger telemetry identifies affected components.", "likelihood": "Low", "severity": "Medium", "mitigation": "Monitor all five services for emerging anomalies."},
            {"category": "Configuration compatibility", "description": "Not applicable while no change is recommended.", "likelihood": "Low", "severity": "Low", "mitigation": "Reassess after evidence improves."},
            {"category": "Operational complexity", "description": "Additional human triage may be needed to locate missing telemetry.", "likelihood": "Medium", "severity": "Low", "mitigation": "Document missing signal gaps for operators."},
            {"category": "Recovery difficulty", "description": "No recovery needed because no change is proposed.", "likelihood": "Low", "severity": "Low", "mitigation": "N/A — observation only."},
        ],
        "likelihood": "Low",
        "severity": "Low",
        "mitigation_strategy": "Remain read-only and gather stronger diagnostic evidence before proposing production changes.",
        "residual_risk": "Low",
        "risk_explanation": "Because no mutation is recommended under insufficient evidence, change risk is Low, though diagnostic uncertainty remains.",
    }


def _fallback_impact(incident: dict[str, Any]) -> dict[str, Any]:
    scenario = _classify_scenario(incident.get("root_cause", ""))
    observed = _extract_observed_anomalies_by_service(incident)
    affected = incident.get("affected_components") or sorted(observed.keys())
    downstream = _downstream_services(affected)
    all_relevant = sorted(set(affected) | set(downstream))

    functions = [
        f"{svc}: {SERVICE_BUSINESS_FUNCTIONS.get(svc, 'Core service function.')}"
        for svc in all_relevant
    ]

    direct_impact = [
        f"{svc} — Observed anomalies: {'; '.join(msgs)}"
        for svc, msgs in observed.items()
    ] or ["No threshold-breaching metric anomalies currently observed."]

    downstream_impact = [
        f"{svc} — Potential indirect impact (depends on affected component(s) per service map; not directly breaching threshold in snapshot)."
        for svc in downstream
    ] or ["No additional non-affected dependent services identified beyond those already listed."]

    if scenario == "database":
        severity = "Critical"
        blast_radius = "System-wide (core shared Database dependency)"
        user_impact = (
            "Users attempting checkout or API-backed operations may experience timeouts, elevated errors, "
            "or slow page responses. Exact affected user count and financial impact are NOT available in telemetry."
        )
        explanation = (
            "Observed impact centers on Database, Checkout, and API Gateway. Because Authentication and Payment "
            "also depend on Database in the service topology, prolonged exhaustion carries estimated potential "
            "impact across sign-in and payment settlement workflows."
        )
    elif scenario == "memory":
        severity = "High" if incident.get("severity") == "CRITICAL" else "Medium"
        blast_radius = "Multi-service (affected Checkout/application tier and upstream API Gateway)"
        user_impact = (
            "Users may observe degraded Checkout responsiveness and intermittent request failures as memory "
            "pressure and GC delays persist. No customer counts or revenue figures are estimated."
        )
        explanation = (
            "Observed telemetry shows elevated memory utilization across monitored services and degraded latency/errors "
            "on Checkout. Sustained growth could escalate into wider service instability if unaddressed."
        )
    elif scenario == "deployment":
        severity = "Critical" if incident.get("severity") == "CRITICAL" else "High"
        blast_radius = "Targeted-to-multi-service (Checkout regression propagating to API Gateway)"
        user_impact = (
            "Users attempting to complete checkout flows may encounter failed requests and validation exceptions. "
            "API Gateway shows elevated errors reflecting upstream propagation. Exact transaction volume lost is unknown."
        )
        explanation = (
            "Observed impact directly affects Checkout and API Gateway. Authentication, Database, and Payment "
            "remain outside observed threshold breaches in the current snapshot, though checkout failures interrupt end-to-end user journeys."
        )
    else:
        severity = "Low"
        blast_radius = "Limited / undetermined"
        user_impact = "No broad user-facing impact is established by the current evidence snapshot."
        explanation = "Observed anomalies are insufficient to confirm significant business-function exposure."

    return {
        "affected_services": affected,
        "affected_business_functions": functions,
        "direct_impact": direct_impact,
        "downstream_impact": downstream_impact,
        "user_impact": user_impact,
        "severity": severity,
        "blast_radius": blast_radius,
        "impact_explanation": explanation,
        "observed_vs_estimated_note": (
            "Direct impact reflects observed telemetry anomalies only. Downstream exposure and user impact are "
            "qualitative estimates based on service dependencies. Financial losses, customer counts, and transaction "
            "volumes are intentionally NOT fabricated."
        ),
    }


def _fallback_validation(incident: dict[str, Any], remediation: dict[str, Any]) -> dict[str, Any]:
    scenario = _classify_scenario(incident.get("root_cause", ""))
    if scenario == "database":
        return {
            "validation_strategy": (
                "Compare Database, Checkout, and API Gateway metrics and error logs before and after any "
                "human-approved remediation to confirm pool pressure resolves without shifting saturation elsewhere."
            ),
            "pre_checks": [
                "Record baseline Database connection utilization (%), CPU (%), and latency (ms) before change.",
                "Record baseline Checkout and API Gateway error rate (%) and request latency (ms).",
                "Capture current count/rate of 'connection pool exhausted' and 'acquisition timeout' log entries.",
                "Verify Database, Authentication, Checkout, and Payment health status prior to change.",
            ],
            "post_checks": [
                "Confirm Database connection utilization drops below the 90% alert threshold and trends toward the 65% baseline.",
                "Verify no new connection exhaustion or acquisition timeout logs appear during the observation window.",
                "Check Database CPU and memory to ensure no secondary resource contention emerges.",
                "Verify Checkout and API Gateway health indicators report operational.",
            ],
            "metrics_to_monitor": [
                "Database: db_connections_pct (baseline 65%, alert limit 90%)",
                "Database: cpu_pct (baseline 45%, alert limit 85%)",
                "Checkout & API Gateway: latency_ms (baseline 250 ms, alert limit 700 ms)",
                "Checkout & API Gateway: error_rate_pct (baseline 2%, alert limit 8%)",
                "Application logs: connection pool exhaustion / timeout error frequency",
            ],
            "dependency_checks": [
                "Confirm Authentication sign-in latency and error rate remain healthy.",
                "Confirm Payment dependency checks show no elevated DB timeout errors.",
            ],
            "regression_checks": [
                "Verify normal Checkout request flow completes without newly introduced validation or transaction errors.",
                "Monitor for sudden spikes in Database memory or lock waits.",
            ],
            "expected_results": [
                "Database connection utilization stabilizes comfortably below 90%.",
                "Zero new connection pool exhaustion errors after stabilization.",
                "Checkout and API Gateway latency and error rates recover toward baseline levels.",
            ],
            "success_criteria": [
                "db_connections_pct remains below 90% throughout the full observation window.",
                "Checkout and API Gateway error_rate_pct remains below 8% and latency_ms below 700 ms.",
                "No new connection acquisition timeout errors observed in application logs.",
                "All five monitored services report healthy with no new regressions.",
            ],
            "failure_criteria": [
                "db_connections_pct remains at or above 90% after remediation.",
                "Database cpu_pct or memory_pct climbs above 85% indicating resource contention.",
                "Connection exhaustion logs continue or Checkout error_rate_pct remains above 8%.",
                "Any dependent service (Authentication, Payment) degrades below baseline thresholds.",
            ],
            "observation_window": "Minimum 30 minutes of continuous post-change observation, plus follow-up review across the next peak traffic period.",
            "validation_notes": "PROPOSED VALIDATION PLAN ONLY — NO VALIDATION CHECKS HAVE BEEN EXECUTED BY ROOTLENS AI.",
        }

    if scenario == "memory":
        return {
            "validation_strategy": (
                "Track memory utilization slope, garbage-collection warnings, and Checkout latency/errors over "
                "a sustained observation window to confirm stabilization rather than temporary relief."
            ),
            "pre_checks": [
                "Record baseline memory_pct trend across all monitored services (capture last 30+ minutes if available).",
                "Record current garbage-collection warning frequency and Checkout latency/error rate.",
                "Confirm heap/diagnostic artifacts were safely stored prior to any approved restart.",
            ],
            "post_checks": [
                "Verify memory_pct flattens or trends below the 85% alert threshold without continuous upward drift.",
                "Confirm garbage-collection duration warnings cease or decrease substantially.",
                "Verify Checkout latency_ms and error_rate_pct stabilize below thresholds.",
            ],
            "metrics_to_monitor": [
                "All affected services: memory_pct (baseline 65%, alert limit 85%) — focus on slope over time",
                "Checkout: latency_ms (baseline 250 ms, alert limit 700 ms)",
                "Checkout: error_rate_pct (baseline 2%, alert limit 8%)",
                "Application logs: garbage collection duration warning count",
            ],
            "dependency_checks": [
                "Confirm API Gateway upstream timeout errors do not increase.",
                "Confirm Database and Payment remain within normal resource bounds.",
            ],
            "regression_checks": [
                "Verify Checkout throughput (requests_per_sec) remains consistent with pre-incident baseline.",
                "Check for recurring upward memory growth over multiple consecutive intervals.",
            ],
            "expected_results": [
                "Memory utilization stabilizes below 85% with flat slope.",
                "GC duration warnings stop appearing in application logs.",
                "Checkout latency and error rates recover toward baseline.",
            ],
            "success_criteria": [
                "memory_pct stays below 85% with no sustained >10% upward trend during the observation window.",
                "No repeated garbage collection pressure warnings appear.",
                "Checkout error_rate_pct remains below 8% and latency_ms below 700 ms.",
            ],
            "failure_criteria": [
                "memory_pct resumes sustained upward climb toward or above 85%.",
                "GC warnings return or Checkout latency_ms exceeds 700 ms.",
                "Service restarts or OOM events occur during observation.",
            ],
            "observation_window": "Minimum 60 minutes (longer recommended to distinguish a leak fix from a temporary reset).",
            "validation_notes": "PROPOSED VALIDATION PLAN ONLY — NO VALIDATION CHECKS HAVE BEEN EXECUTED BY ROOTLENS AI.",
        }

    if scenario == "deployment":
        return {
            "validation_strategy": (
                "Verify that checkout validation regression exceptions stop and Checkout / API Gateway error "
                "rates and latency return to baseline following any human-approved rollback or targeted fix."
            ),
            "pre_checks": [
                "Record current Checkout error_rate_pct, latency_ms, and API Gateway error_rate_pct.",
                "Record frequency of 'checkout validation regression' exceptions in application logs.",
                "Verify compatibility checks completed for Database schema, API contracts, and dependent services.",
            ],
            "post_checks": [
                "Verify unhandled checkout validation exceptions cease in Checkout logs.",
                "Confirm Checkout and API Gateway error rates drop below the 8% alert threshold.",
                "Confirm Checkout latency returns below 700 ms.",
                "Execute human-led smoke checks on end-to-end checkout workflow.",
            ],
            "metrics_to_monitor": [
                "Checkout: error_rate_pct (baseline 2%, alert limit 8%)",
                "Checkout: latency_ms (baseline 250 ms, alert limit 700 ms)",
                "API Gateway: error_rate_pct (baseline 2%, alert limit 8%)",
                "API Gateway: latency_ms (baseline 250 ms, alert limit 700 ms)",
                "Application logs: checkout validation regression exception rate",
            ],
            "dependency_checks": [
                "Confirm Authentication, Payment, and Database continue operating normally with restored release.",
                "Check API contract responses between API Gateway and Checkout.",
            ],
            "regression_checks": [
                "Verify core checkout happy-path and expected validation rejections work correctly.",
                "Verify no previously fixed bugs or security regressions re-emerge if rolled back.",
            ],
            "expected_results": [
                "Checkout validation exceptions drop to zero.",
                "API Gateway and Checkout error rates and latency recover to baseline.",
                "All five services report operational health.",
            ],
            "success_criteria": [
                "No new unhandled checkout validation exceptions during the observation window.",
                "Checkout and API Gateway error_rate_pct remain below 8% and latency_ms below 700 ms.",
                "Human smoke/regression checks pass across Checkout and dependent services.",
            ],
            "failure_criteria": [
                "Checkout exceptions continue or new exception types appear.",
                "API Gateway or Checkout error_rate_pct remains above 8%.",
                "Any schema mismatch, payment failure, or authentication regression is detected.",
            ],
            "observation_window": "Minimum 30 minutes of active post-change monitoring plus follow-up verification on subsequent checkout traffic.",
            "validation_notes": "PROPOSED VALIDATION PLAN ONLY — NO VALIDATION CHECKS HAVE BEEN EXECUTED BY ROOTLENS AI.",
        }

    return {
        "validation_strategy": "Continue read-only telemetry monitoring until enough evidence supports a targeted remediation and measurable validation plan.",
        "pre_checks": ["Confirm all five services are reporting current telemetry samples."],
        "post_checks": ["Re-run Level 1 investigation if new anomalies or error logs appear."],
        "metrics_to_monitor": ["cpu_pct", "memory_pct", "latency_ms", "error_rate_pct", "db_connections_pct"],
        "dependency_checks": ["Verify service topology health indicators remain up to date."],
        "regression_checks": ["Not applicable until a remediation change is proposed."],
        "expected_results": ["Clearer evidence distinguishing healthy operation from an emerging incident."],
        "success_criteria": ["Sufficient evidence collected or confirmed return to normal baselines."],
        "failure_criteria": ["Threshold breaches emerge without timely triage."],
        "observation_window": "15–30 minutes of continued passive observation.",
        "validation_notes": "PROPOSED VALIDATION PLAN ONLY — NO VALIDATION CHECKS HAVE BEEN EXECUTED BY ROOTLENS AI.",
    }


def _fallback_rollback(incident: dict[str, Any], remediation: dict[str, Any], risk: dict[str, Any]) -> dict[str, Any]:
    scenario = _classify_scenario(incident.get("root_cause", ""))
    if scenario == "database":
        return {
            "rollback_strategy": (
                "If any human-approved pool or lifecycle adjustment increases resource contention or fails validation, "
                "restore the previously approved database/application configuration under DBA supervision and verify connection health."
            ),
            "rollback_triggers": [
                "Database cpu_pct or memory_pct exceeds 85% and continues rising after change.",
                "Connection acquisition timeouts persist or increase above pre-change baseline.",
                "Checkout, Authentication, or Payment experience newly elevated error rates (>8%).",
                "Unexpected deadlocks, lock wait spikes, or transaction integrity errors appear.",
            ],
            "recovery_steps": [
                "Halt any further pool sizing or timeout adjustments immediately (human decision).",
                "Restore the previously approved connection pool and timeout configuration from change backup.",
                "Allow active transactions to drain gracefully before cycling affected application workers if required.",
                "Re-verify Database connection counts, CPU/memory, and dependent service health.",
                "Escalate to database engineering for deeper query/leak remediation before retrying.",
            ],
            "prerequisites": [
                "Documented snapshot of the previous approved pool and DB configuration.",
                "Confirmed DBA and Checkout service owner availability during change window.",
                "Verified ability to revert configuration without destructive database restarts.",
            ],
            "data_safety_considerations": [
                "Avoid abrupt termination of active checkout/payment transactions to prevent partial or orphaned records.",
                "Verify transaction rollback/idempotency behavior if connections reset during recovery.",
                "No schema or data deletion is part of this proposed rollback.",
            ],
            "dependency_considerations": [
                "Monitor Authentication, Checkout, and Payment while restoring DB pool settings.",
                "Coordinate with API Gateway owner in case retry traffic needs temporary dampening.",
            ],
            "verification_steps": [
                "Confirm db_connections_pct stabilizes below pre-change peak.",
                "Confirm Database cpu_pct and memory_pct return below 85%.",
                "Verify Checkout and API Gateway error rates stop climbing.",
                "Confirm Authentication and Payment health checks pass.",
            ],
            "rollback_risks": [
                "Restoring the prior configuration may return the system to the original saturation state until the leak is fixed.",
                "Connection resets during restoration may cause transient client errors.",
            ],
            "responsible_role": "Database Administrator (DBA) with Checkout Service Owner / On-Call SRE",
            "rollback_note": "PROPOSED ROLLBACK INSTRUCTIONS ONLY — NO ROLLBACK HAS BEEN EXECUTED BY ROOTLENS AI.",
        }

    if scenario == "memory":
        return {
            "rollback_strategy": (
                "Restore the previous approved runtime/memory configuration or pause further restarts if "
                "proposed changes increase latency, instability, or OOM risk."
            ),
            "rollback_triggers": [
                "Increased service instability, crash loops, or OOM terminations after configuration change.",
                "Sustained latency degradation (>700 ms) or error rate (>8%) on Checkout.",
                "Memory growth accelerates compared to pre-change baseline.",
            ],
            "recovery_steps": [
                "Pause ongoing tuning or rolling restart operations (human operator decision).",
                "Restore previously approved memory limit / runtime configuration settings.",
                "Restore full instance redundancy if any instance was drained during diagnostics.",
                "Confirm service health and continue collecting read-only memory trend metrics.",
            ],
            "prerequisites": [
                "Recorded copy of previous approved runtime/memory configuration.",
                "Confirmed available compute capacity and healthy peer instances.",
            ],
            "data_safety_considerations": [
                "Ensure diagnostic heap dumps are access-controlled and purged per security policy after review.",
                "Verify durable order/payment state resides outside transient process memory.",
            ],
            "dependency_considerations": [
                "Watch API Gateway for upstream timeout propagation during recovery.",
            ],
            "verification_steps": [
                "Confirm Checkout returns to operational state with stable instance count.",
                "Verify memory_pct is no longer accelerating faster than pre-change slope.",
                "Verify error_rate_pct and latency_ms stop worsening.",
            ],
            "rollback_risks": [
                "Returning to prior configuration leaves the underlying suspected memory leak unresolved.",
                "Additional restarts during rollback can briefly affect availability.",
            ],
            "responsible_role": "Service Owner / On-Call SRE",
            "rollback_note": "PROPOSED ROLLBACK INSTRUCTIONS ONLY — NO ROLLBACK HAS BEEN EXECUTED BY ROOTLENS AI.",
        }

    if scenario == "deployment":
        return {
            "rollback_strategy": (
                "If a human-approved release rollback or hotfix causes compatibility failures or fails to resolve "
                "checkout exceptions, halt rollout immediately and revert to the agreed recovery artifact or switch "
                "to a peer-reviewed forward fix."
            ),
            "rollback_triggers": [
                "New exception classes or higher error rates appear after rollback/hotfix.",
                "Schema, payload, or API contract mismatch is observed between services.",
                "Security safeguard regression or invalid checkout state is detected.",
                "Checkout or API Gateway error rate fails to decline within observation window.",
            ],
            "recovery_steps": [
                "Pause rollout/rollback immediately via standard human-controlled release pipeline.",
                "Verify compatibility status of database schema, config keys, and API contracts.",
                "Restore the last agreed compatible artifact or prepare an expedited peer-reviewed forward fix.",
                "Confirm Checkout, API Gateway, Payment, and Authentication health after recovery.",
            ],
            "prerequisites": [
                "Verified availability of the last known good release artifact (exact identifier must be confirmed externally).",
                "Verified backward/forward compatibility assessment of any schema or config changes.",
                "Release manager and service owner sign-off for recovery decision.",
            ],
            "data_safety_considerations": [
                "Do not run destructive schema downgrades without verified backups and DBA review.",
                "Check checkout transactions processed during the incident window for validation integrity.",
            ],
            "dependency_considerations": [
                "Confirm API Gateway routing and Payment integration match the recovered Checkout contract.",
            ],
            "verification_steps": [
                "Verify Checkout exception rate stabilizes and does not spike with new error types.",
                "Verify Checkout and API Gateway error_rate_pct and latency_ms trends.",
                "Perform human-verified checkout smoke tests before closing incident.",
            ],
            "rollback_risks": [
                "Reverting code again adds release churn and brief deployment disruption.",
                "If schema migration is irreversible, rollback may not be safe and forward-fix is required.",
            ],
            "responsible_role": "Release Manager with Checkout Service Owner & On-Call SRE",
            "rollback_note": "PROPOSED ROLLBACK INSTRUCTIONS ONLY — NO ROLLBACK HAS BEEN EXECUTED BY ROOTLENS AI.",
        }

    return {
        "rollback_strategy": "No rollback is required while RootLens remains in read-only observation mode with no proposed production changes.",
        "rollback_triggers": ["Not applicable until an approved remediation change is planned."],
        "recovery_steps": ["Maintain normal read-only monitoring and escalate if anomalies worsen."],
        "prerequisites": ["None — no change proposed."],
        "data_safety_considerations": ["No data modifications proposed."],
        "dependency_considerations": ["Monitor all five services passively."],
        "verification_steps": ["Verify telemetry stream continues updating."],
        "rollback_risks": ["None from RootLens actions (read-only)."],
        "responsible_role": "On-Call SRE",
        "rollback_note": "PROPOSED ROLLBACK INSTRUCTIONS ONLY — NO ROLLBACK HAS BEEN EXECUTED BY ROOTLENS AI.",
    }


# ---------------------------------------------------------------------------
# Six Level 2 Specialist Agents
# ---------------------------------------------------------------------------

class Level2SpecialistAgents:
    """Six modular Level 2 agents reusing GeminiTeam._ask with deterministic fallbacks."""

    def __init__(self, gemini_team: GeminiTeam | None = None):
        self.gemini = gemini_team
        self._api_key = getattr(gemini_team, "api_key", "") if gemini_team else ""

    def _ask(self, agent_name: str, task: str, evidence: dict[str, Any], fallback: dict[str, Any]) -> dict[str, Any]:
        if self.gemini is None:
            return _ensure_read_only_metadata(
                fallback, agent_name, "local_fallback",
                "Gemini client not configured; used deterministic local reasoning.",
            )
        try:
            res = self.gemini._ask(agent_name, task, evidence, fallback)
            if not isinstance(res, dict):
                raise ValueError("Agent response was not a dictionary.")
            mode = res.get("_mode", "local_fallback")
            reason = res.get("_reason", "")
            return _ensure_read_only_metadata(res, agent_name, mode, reason, self._api_key)
        except Exception as exc:
            return _ensure_read_only_metadata(
                fallback, agent_name, "local_fallback",
                f"Agent invocation failed: {exc}", self._api_key,
            )

    def remediation_intelligence_agent(self, incident: dict[str, Any]) -> dict[str, Any]:
        agent_name = "Remediation Intelligence Agent"
        fb = _fallback_remediation(incident)
        allowed_ids = _allowed_evidence_ids(incident)
        evidence_payload = {
            "incident_id": incident.get("incident_id"),
            "root_cause": incident.get("root_cause"),
            "confidence_score": incident.get("confidence_score"),
            "severity": incident.get("severity"),
            "affected_components": incident.get("affected_components", []),
            "anomalies": incident.get("anomalies", []),
            "supporting_evidence": incident.get("supporting_evidence", []),
            "contradicting_evidence": incident.get("contradicting_evidence", []),
            "candidate_causes": incident.get("candidate_causes", []),
            "evidence_register": incident.get("evidence_register", [])[:40],
        }
        raw = self._ask(
            agent_name,
            (
                "Analyse the Level 1 diagnosis and propose a READ-ONLY remediation recommendation "
                "(no execution). Do NOT invent config values, versions, or evidence IDs. "
                "Return JSON keys: primary_recommendation (str), technical_explanation (str), "
                "alternative_recommendations (list of {title, description, suitability_rank, trade_offs}), "
                "prerequisites (list of str), affected_services (list of str), expected_outcome (str), "
                "potential_side_effects (list of str), assumptions (list of str), missing_information (list of str), "
                "evidence_references (list of exact IDs from evidence_register)."
            ),
            evidence_payload,
            fb,
        )
        # Validate and ground every required field
        alts = raw.get("alternative_recommendations")
        if not isinstance(alts, list) or not alts:
            alts = fb["alternative_recommendations"]
        else:
            cleaned_alts = []
            for idx, item in enumerate(alts, 1):
                if isinstance(item, dict):
                    cleaned_alts.append({
                        "title": _as_str(item.get("title"), f"Alternative {idx}"),
                        "description": _as_str(item.get("description"), "Review alternative option."),
                        "suitability_rank": item.get("suitability_rank", idx + 1),
                        "trade_offs": _as_str(item.get("trade_offs"), "Requires human evaluation."),
                    })
                elif isinstance(item, str) and item.strip():
                    cleaned_alts.append({
                        "title": f"Alternative {idx}",
                        "description": item.strip(),
                        "suitability_rank": idx + 1,
                        "trade_offs": "Requires human evaluation.",
                    })
            alts = cleaned_alts or fb["alternative_recommendations"]

        out = {
            "primary_recommendation": _as_str(raw.get("primary_recommendation"), fb["primary_recommendation"]),
            "technical_explanation": _as_str(raw.get("technical_explanation"), fb["technical_explanation"]),
            "alternative_recommendations": alts,
            "prerequisites": _as_str_list(raw.get("prerequisites"), fb["prerequisites"]),
            "affected_services": _as_str_list(raw.get("affected_services"), fb["affected_services"]),
            "expected_outcome": _as_str(raw.get("expected_outcome"), fb["expected_outcome"]),
            "potential_side_effects": _as_str_list(raw.get("potential_side_effects"), fb["potential_side_effects"]),
            "assumptions": _as_str_list(raw.get("assumptions"), fb["assumptions"]),
            "missing_information": _as_str_list(raw.get("missing_information"), fb["missing_information"]),
            "evidence_references": _filter_evidence_refs(
                raw.get("evidence_references"), allowed_ids, fb["evidence_references"]
            ),
            "proposed_instructions_note": fb["proposed_instructions_note"],
        }
        return _ensure_read_only_metadata(out, agent_name, raw.get("_mode", "local_fallback"), raw.get("_reason", ""), self._api_key)

    def risk_assessment_agent(self, incident: dict[str, Any], remediation: dict[str, Any]) -> dict[str, Any]:
        agent_name = "Risk Assessment Agent"
        fb = _fallback_risk(incident, remediation)
        evidence_payload = {
            "incident_id": incident.get("incident_id"),
            "root_cause": incident.get("root_cause"),
            "severity": incident.get("severity"),
            "affected_components": incident.get("affected_components", []),
            "supporting_evidence": incident.get("supporting_evidence", []),
            "proposed_remediation": {
                k: v for k, v in remediation.items() if not k.startswith("_")
            },
            "service_dependencies": SERVICE_DEPENDENCIES,
        }
        raw = self._ask(
            agent_name,
            (
                "Evaluate risks of implementing the proposed remediation across these 8 categories: "
                "Service availability, Data integrity, Performance regression, Security, Dependency, "
                "Configuration compatibility, Operational complexity, Recovery difficulty. "
                "Risk score (0-100) is heuristic, NOT a measured probability. "
                "Return JSON keys: risk_level (Low|Medium|High|Critical), risk_score (0-100 int), "
                "identified_risks (list of {category, description, likelihood, severity, mitigation}), "
                "likelihood (Low|Medium|High), severity (Low|Medium|High|Critical), "
                "mitigation_strategy (str), residual_risk (Low|Medium|High|Critical), risk_explanation (str)."
            ),
            evidence_payload,
            fb,
        )
        risks_raw = raw.get("identified_risks")
        cleaned_risks = []
        if isinstance(risks_raw, list) and risks_raw:
            for item in risks_raw:
                if isinstance(item, dict):
                    cleaned_risks.append({
                        "category": _as_str(item.get("category"), "General"),
                        "description": _as_str(item.get("description"), "Potential operational risk."),
                        "likelihood": _normalize_likelihood(item.get("likelihood"), "Medium"),
                        "severity": _normalize_risk_level(item.get("severity"), "Medium"),
                        "mitigation": _as_str(item.get("mitigation"), "Review and mitigate before human approval."),
                    })
        if not cleaned_risks:
            cleaned_risks = fb["identified_risks"]

        out = {
            "risk_level": _normalize_risk_level(raw.get("risk_level"), fb["risk_level"]),
            "risk_score": _clamp_score(raw.get("risk_score"), fb["risk_score"]),
            "risk_score_note": "Heuristic risk assessment, not a measured probability.",
            "identified_risks": cleaned_risks,
            "likelihood": _normalize_likelihood(raw.get("likelihood"), fb["likelihood"]),
            "severity": _normalize_risk_level(raw.get("severity"), fb["severity"]),
            "mitigation_strategy": _as_str(raw.get("mitigation_strategy"), fb["mitigation_strategy"]),
            "residual_risk": _normalize_risk_level(raw.get("residual_risk"), fb["residual_risk"]),
            "risk_explanation": _as_str(raw.get("risk_explanation"), fb["risk_explanation"]),
        }
        return _ensure_read_only_metadata(out, agent_name, raw.get("_mode", "local_fallback"), raw.get("_reason", ""), self._api_key)

    def business_impact_agent(self, incident: dict[str, Any]) -> dict[str, Any]:
        agent_name = "Business Impact Analysis Agent"
        fb = _fallback_impact(incident)
        evidence_payload = {
            "incident_id": incident.get("incident_id"),
            "root_cause": incident.get("root_cause"),
            "severity": incident.get("severity"),
            "affected_components": incident.get("affected_components", []),
            "anomalies": incident.get("anomalies", []),
            "service_dependencies": SERVICE_DEPENDENCIES,
            "service_business_functions": SERVICE_BUSINESS_FUNCTIONS,
        }
        raw = self._ask(
            agent_name,
            (
                "Determine affected services, downstream dependencies, user impact, and blast radius. "
                "Do NOT invent financial losses, customer counts, or transaction volumes. "
                "Clearly distinguish observed impact from estimated potential impact. "
                "Return JSON keys: affected_services (list of str), affected_business_functions (list of str), "
                "direct_impact (list of str), downstream_impact (list of str), user_impact (str), "
                "severity (Low|Medium|High|Critical), blast_radius (str), impact_explanation (str)."
            ),
            evidence_payload,
            fb,
        )
        out = {
            "affected_services": _as_str_list(raw.get("affected_services"), fb["affected_services"]),
            "affected_business_functions": _as_str_list(raw.get("affected_business_functions"), fb["affected_business_functions"]),
            "direct_impact": _as_str_list(raw.get("direct_impact"), fb["direct_impact"]),
            "downstream_impact": _as_str_list(raw.get("downstream_impact"), fb["downstream_impact"]),
            "user_impact": _as_str(raw.get("user_impact"), fb["user_impact"]),
            "severity": _normalize_risk_level(raw.get("severity"), fb["severity"]),
            "blast_radius": _as_str(raw.get("blast_radius"), fb["blast_radius"]),
            "impact_explanation": _as_str(raw.get("impact_explanation"), fb["impact_explanation"]),
            "observed_vs_estimated_note": fb["observed_vs_estimated_note"],
        }
        return _ensure_read_only_metadata(out, agent_name, raw.get("_mode", "local_fallback"), raw.get("_reason", ""), self._api_key)

    def validation_agent(self, incident: dict[str, Any], remediation: dict[str, Any]) -> dict[str, Any]:
        agent_name = "Validation Agent"
        fb = _fallback_validation(incident, remediation)
        evidence_payload = {
            "incident_id": incident.get("incident_id"),
            "root_cause": incident.get("root_cause"),
            "anomalies": incident.get("anomalies", []),
            "supporting_evidence": incident.get("supporting_evidence", []),
            "proposed_remediation": {
                k: v for k, v in remediation.items() if not k.startswith("_")
            },
        }
        raw = self._ask(
            agent_name,
            (
                "Prepare a measurable proposed validation plan for the recommended remediation. "
                "Do NOT claim validation has been performed. "
                "Return JSON keys: validation_strategy (str), pre_checks (list of str), "
                "post_checks (list of str), metrics_to_monitor (list of str), "
                "dependency_checks (list of str), regression_checks (list of str), "
                "expected_results (list of str), success_criteria (list of str), "
                "failure_criteria (list of str), observation_window (str), validation_notes (str)."
            ),
            evidence_payload,
            fb,
        )
        notes = _as_str(raw.get("validation_notes"), fb["validation_notes"])
        if "not" not in notes.lower() and "proposed" not in notes.lower():
            notes = f"{notes} | PROPOSED PLAN ONLY — validation has NOT been executed."
        out = {
            "validation_strategy": _as_str(raw.get("validation_strategy"), fb["validation_strategy"]),
            "pre_checks": _as_str_list(raw.get("pre_checks"), fb["pre_checks"]),
            "post_checks": _as_str_list(raw.get("post_checks"), fb["post_checks"]),
            "metrics_to_monitor": _as_str_list(raw.get("metrics_to_monitor"), fb["metrics_to_monitor"]),
            "dependency_checks": _as_str_list(raw.get("dependency_checks"), fb["dependency_checks"]),
            "regression_checks": _as_str_list(raw.get("regression_checks"), fb["regression_checks"]),
            "expected_results": _as_str_list(raw.get("expected_results"), fb["expected_results"]),
            "success_criteria": _as_str_list(raw.get("success_criteria"), fb["success_criteria"]),
            "failure_criteria": _as_str_list(raw.get("failure_criteria"), fb["failure_criteria"]),
            "observation_window": _as_str(raw.get("observation_window"), fb["observation_window"]),
            "validation_notes": notes,
        }
        return _ensure_read_only_metadata(out, agent_name, raw.get("_mode", "local_fallback"), raw.get("_reason", ""), self._api_key)

    def rollback_planning_agent(
        self,
        incident: dict[str, Any],
        remediation: dict[str, Any],
        risk: dict[str, Any],
    ) -> dict[str, Any]:
        agent_name = "Rollback Planning Agent"
        fb = _fallback_rollback(incident, remediation, risk)
        evidence_payload = {
            "incident_id": incident.get("incident_id"),
            "root_cause": incident.get("root_cause"),
            "affected_components": incident.get("affected_components", []),
            "proposed_remediation": {
                k: v for k, v in remediation.items() if not k.startswith("_")
            },
            "risk_assessment": {
                k: v for k, v in risk.items() if not k.startswith("_")
            },
        }
        raw = self._ask(
            agent_name,
            (
                "Prepare a safe proposed rollback strategy if the recommended remediation causes unexpected results. "
                "Do NOT claim rollback has been executed. "
                "Return JSON keys: rollback_strategy (str), rollback_triggers (list of str), "
                "recovery_steps (list of str), prerequisites (list of str), "
                "data_safety_considerations (list of str), dependency_considerations (list of str), "
                "verification_steps (list of str), rollback_risks (list of str), responsible_role (str)."
            ),
            evidence_payload,
            fb,
        )
        out = {
            "rollback_strategy": _as_str(raw.get("rollback_strategy"), fb["rollback_strategy"]),
            "rollback_triggers": _as_str_list(raw.get("rollback_triggers"), fb["rollback_triggers"]),
            "recovery_steps": _as_str_list(raw.get("recovery_steps"), fb["recovery_steps"]),
            "prerequisites": _as_str_list(raw.get("prerequisites"), fb["prerequisites"]),
            "data_safety_considerations": _as_str_list(raw.get("data_safety_considerations"), fb["data_safety_considerations"]),
            "dependency_considerations": _as_str_list(raw.get("dependency_considerations"), fb["dependency_considerations"]),
            "verification_steps": _as_str_list(raw.get("verification_steps"), fb["verification_steps"]),
            "rollback_risks": _as_str_list(raw.get("rollback_risks"), fb["rollback_risks"]),
            "responsible_role": _as_str(raw.get("responsible_role"), fb["responsible_role"]),
            "rollback_note": fb["rollback_note"],
        }
        return _ensure_read_only_metadata(out, agent_name, raw.get("_mode", "local_fallback"), raw.get("_reason", ""), self._api_key)

    def approval_package_agent(
        self,
        incident: dict[str, Any],
        remediation: dict[str, Any],
        risk: dict[str, Any],
        impact: dict[str, Any],
        validation: dict[str, Any],
        rollback: dict[str, Any],
        agent_statuses: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        agent_name = "Human Approval Package Agent"
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")[:18]
        inc_id = str(incident.get("incident_id", "UNKNOWN"))
        package_id = f"APR-{inc_id}-{stamp[-6:]}"

        missing_evidence_disclosed: list[str] = []
        if not incident.get("supporting_evidence"):
            missing_evidence_disclosed.append("No supporting evidence records were present in the Level 1 report.")
        if not incident.get("anomalies"):
            missing_evidence_disclosed.append("No threshold-breaching metric anomalies were present in the Level 1 report.")
        if not incident.get("evidence_register"):
            missing_evidence_disclosed.append("Evidence register is empty; source ID traceability is limited.")
        missing_evidence_disclosed.extend(remediation.get("missing_information", []))

        # Deduplicate assumptions preserving order
        outstanding_assumptions: list[str] = []
        for item in (
            list(remediation.get("assumptions", []))
            + list(incident.get("contradicting_evidence", []))
            + [
                "Risk scores and diagnosis confidence are heuristic assessments, not calibrated probabilities.",
                "RootLens AI does NOT execute remediation, validation, or rollback actions.",
            ]
        ):
            s = str(item).strip()
            if s and s not in outstanding_assumptions:
                outstanding_assumptions.append(s)

        # Completeness check across required specialist outputs
        missing_sections: list[str] = []
        if _validate_required_fields(remediation, ("primary_recommendation", "technical_explanation", "affected_services")):
            missing_sections.append("recommended_remediation")
        if _validate_required_fields(risk, ("risk_level", "risk_score", "identified_risks", "mitigation_strategy")):
            missing_sections.append("risk_assessment")
        if _validate_required_fields(impact, ("affected_services", "user_impact", "blast_radius", "severity")):
            missing_sections.append("impact_assessment")
        if _validate_required_fields(validation, ("validation_strategy", "pre_checks", "post_checks", "success_criteria", "failure_criteria")):
            missing_sections.append("validation_plan")
        if _validate_required_fields(rollback, ("rollback_strategy", "rollback_triggers", "recovery_steps", "responsible_role")):
            missing_sections.append("rollback_plan")

        agent_modes = {
            "remediation": remediation.get("_mode", "local_fallback"),
            "risk": risk.get("_mode", "local_fallback"),
            "impact": impact.get("_mode", "local_fallback"),
            "validation": validation.get("_mode", "local_fallback"),
            "rollback": rollback.get("_mode", "local_fallback"),
            "approval_package": "gemini" if (self.gemini and self.gemini.available) else "local_fallback",
        }

        default_summary = (
            f"Incident {inc_id} ({incident.get('severity', 'UNKNOWN')}) diagnosed as "
            f"'{incident.get('root_cause', 'Unknown')}' with heuristic confidence "
            f"{incident.get('confidence_score', 0)}%. Level 2 compiled remediation, risk, impact, "
            f"validation, and rollback plans for human approval only."
        )
        # Optional Gemini executive synthesis while keeping all structured fields intact
        synthesis = self._ask(
            agent_name,
            (
                "Synthesize a concise executive approval brief summarizing the incident, proposed remediation, "
                "key risks, and human decision requirements. Do NOT claim any change was executed. "
                "Return JSON keys: executive_brief (str), human_decision_requirements (list of str)."
            ),
            {
                "incident_id": inc_id,
                "root_cause": incident.get("root_cause"),
                "confidence_score": incident.get("confidence_score"),
                "primary_recommendation": remediation.get("primary_recommendation"),
                "risk_level": risk.get("risk_level"),
                "blast_radius": impact.get("blast_radius"),
                "observation_window": validation.get("observation_window"),
                "responsible_role": rollback.get("responsible_role"),
            },
            {
                "executive_brief": default_summary,
                "human_decision_requirements": [
                    "Confirm observed Level 1 evidence matches live operational telemetry outside this prototype.",
                    "Verify prerequisites (current configs, backups, compatibility checks) are satisfied.",
                    "Approve, reject, or request further review of this recommendation package.",
                    "If approved for external review, assign a human operator to execute changes through approved change-management tooling.",
                ],
            },
        )
        agent_modes["approval_package"] = synthesis.get("_mode", "local_fallback")

        package: dict[str, Any] = {
            "approval_package_id": package_id,
            "incident_id": inc_id,
            "created_at": created_at,
            "incident_summary": {
                "incident_id": inc_id,
                "detected_at": incident.get("detected_at", ""),
                "severity": incident.get("severity", "INFO"),
                "affected_components": incident.get("affected_components", []),
                "anomaly_count": len(incident.get("anomalies", [])),
                "executive_brief": _as_str(synthesis.get("executive_brief"), default_summary),
            },
            "root_cause": str(incident.get("root_cause", "Insufficient evidence")),
            "diagnosis_confidence": {
                "score": incident.get("confidence_score", 0),
                "note": incident.get(
                    "confidence_note",
                    "Heuristic evidence-strength score, not a calibrated probability.",
                ),
            },
            "evidence_summary": {
                "supporting_evidence": list(incident.get("supporting_evidence", [])),
                "contradicting_evidence": list(incident.get("contradicting_evidence", [])),
                "evidence_references": remediation.get("evidence_references", []),
                "evidence_count": len(incident.get("evidence_register", [])),
                "missing_evidence_disclosed": missing_evidence_disclosed,
            },
            "recommended_remediation": remediation,
            "alternative_remediations": remediation.get("alternative_recommendations", []),
            "risk_assessment": risk,
            "impact_assessment": impact,
            "validation_plan": validation,
            "rollback_plan": rollback,
            "outstanding_assumptions": outstanding_assumptions,
            "human_decision_requirements": _as_str_list(
                synthesis.get("human_decision_requirements"),
                [
                    "Confirm observed Level 1 evidence matches live operational telemetry.",
                    "Verify prerequisites and compatibility checks before any external action.",
                    "Record a human decision (Approve for External Review, Request Further Review, or Reject).",
                ],
            ),
            "package_completeness": {
                "complete": len(missing_sections) == 0,
                "missing_sections": missing_sections,
                "agent_modes": agent_modes,
                "agent_statuses": dict(agent_statuses or {}),
                "ai_mode": (
                    "Gemini live agents"
                    if any(m == "gemini" for m in agent_modes.values())
                    else "Local fallback"
                ),
            },
            "approval_status": INITIAL_APPROVAL_STATUS,
            "execution_enabled": False,
            "read_only_verified": True,
            "safety_notice": SAFETY_NOTICE,
            "decision_history": [],
            "_agent": agent_name,
            "_mode": synthesis.get("_mode", "local_fallback"),
        }
        return package
