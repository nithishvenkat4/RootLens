# Level 2 Remediation Planning & Human Approval Workflow

RootLens AI Level 2 extends the Level 1 detection and root-cause diagnosis engine into a complete, read-only remediation planning pipeline that **always stops at the human approval gate**.

```mermaid
flowchart LR
    L1[Level 1 Incident Report] --> V[Validate Report & Evidence Bundle]
    V --> A1[1. Remediation Intelligence Agent]
    A1 --> A2[2. Risk Assessment Agent]
    A2 --> A3[3. Business Impact Analysis Agent]
    A3 --> A4[4. Validation Agent]
    A4 --> A5[5. Rollback Planning Agent]
    A5 --> A6[6. Human Approval Package Agent]
    A6 --> PKG[Approval Package: PENDING_HUMAN_APPROVAL]
    PKG --> GATE{Human Approval Gate}
    GATE -->|Decision Only| S1[APPROVED_FOR_EXTERNAL_REVIEW]
    GATE -->|Decision Only| S2[REQUIRES_REVIEW]
    GATE -->|Decision Only| S3[REJECTED]
    S1 -. NO EXECUTION .-> STOP([WORKFLOW STOPPED · execution_enabled = False])
    S2 -. NO EXECUTION .-> STOP
    S3 -. NO EXECUTION .-> STOP
```

## Orchestration Sequence
1. Retrieve the completed Level 1 incident report (`incident_id`, `root_cause`, `confidence_score`, `evidence_register`).
2. Validate required diagnosis fields; explicitly disclose any missing evidence or anomalies.
3. **Remediation Intelligence Agent** proposes a primary remediation, ranked alternatives, prerequisites, side effects, assumptions, and evidence references strictly filtered to valid Level 1 `evidence_register` IDs.
4. **Risk Assessment Agent** evaluates heuristic risk across 8 categories (availability, data integrity, performance regression, security, dependency, configuration compatibility, operational complexity, recovery difficulty).
5. **Business Impact Analysis Agent** distinguishes observed direct telemetry impact from estimated downstream dependency exposure without fabricating financial losses or customer counts.
6. **Validation Agent** builds a measurable proposed verification plan (pre-checks, post-checks, metrics, dependency/regression checks, success/failure criteria, observation window) clearly marked as **not executed**.
7. **Rollback Planning Agent** produces proposed rollback triggers, recovery steps, prerequisites, data safety considerations, dependency considerations, verification steps, rollback risks, and responsible human role clearly marked as **not executed**.
8. Outputs are validated and normalized; invalid Gemini JSON or missing credentials automatically fall back to deterministic local reasoning.
9. **Human Approval Package Agent** compiles all outputs into a single traceable package (`APR-INC-...`) with completeness check, `approval_status = "PENDING_HUMAN_APPROVAL"`, and `execution_enabled = False`.
10. The package is displayed in the **Approval Center** and exportable as **PDF**, **JSON**, or **Markdown**.
11. The autonomous workflow **stops**. Human decisions update package status and append an audit entry only — they never trigger execution.

## Audit Events Recorded
| Stage | Operation | Category | `read_only` |
|---|---|---|---|
| Level 1 Start | `level1_investigation_started` | `investigation` | `True` |
| Level 1 Complete | `level1_diagnosis_completed` | `investigation` | `True` |
| Level 2 Start | `level2_workflow_started` | `governance` | `True` |
| Evidence Trace | `evidence_bundle_loaded` | `read` | `True` |
| Agents 1–5 | `agent_started` / `*_generated` | `recommendation` | `True` |
| Agent 6 | `approval_package_created` | `governance` | `True` |
| Workflow Gate | `workflow_stopped_at_approval_gate` | `governance` | `True` |
| Human Action | `human_decision_recorded` | `decision` | `True` |

## Gemini & Fallback Mode
- Uses `google-genai` SDK with `gemini-2.5-flash` by default and low temperature (`0.1`) for structured JSON output.
- If `GEMINI_API_KEY` is absent, initialization fails, or a response is invalid JSON, that agent falls back deterministically and records `mode=local_fallback` truthfully.
- `redact_secret()` strips API keys from error messages, logs, UI displays, and exported files.
