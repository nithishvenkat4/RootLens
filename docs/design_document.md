# RootLens AI — Design Document (≤ 4 Pages)

## 1. Problem Statement & Core Principle
Modern data platforms chain together ingestion pipelines, cloud services, databases, APIs, and application code. When a link degrades, on-call engineers spend critical time manually correlating metrics, logs, events, and service dependencies.

**RootLens AI** automates **Observe → Detect → Investigate → Diagnose → Recommend → Approval Package** while enforcing one non-negotiable invariant:

> **The agent is an advisor, never an operator.** `execution_enabled = False` is enforced at the agent, orchestrator, approval store, SQLite `CHECK` constraint, FastAPI, and Streamlit layers.

## 2. System Architecture

```mermaid
flowchart LR
  S1["Live Telemetry (psutil + SSRF-hardened HTTP GET)"] --> CORE
  S2["Prometheus HTTP API (GET only, optional)"] --> CORE
  S3["Synthetic Simulator (3 repeatable faults)"] --> CORE
  CORE["Level 1 Engine: Detection, Signal Triage & Unified Evidence Register"] --> DIAG["Root Cause Diagnosis + Abstention (UNKNOWN / INSUFFICIENT EVIDENCE)"]
  DIAG --> L2["6 Sequential Level 2 Specialist Agents"]
  L2 --> VER["Deterministic Cross-Agent Verifier (10 checks)"]
  VER --> GATE["Human Approval Package (JSON / MD / PDF) -> STOP"]
  GATE --> DB[("Shared SQLite + SHA-256 Hash-Chained Audit")]
```

### Data Sources & Honesty Guarantees
1. **Live (`rootlens/live.py`):** Real local host CPU/RAM via `psutil` plus SSRF-hardened HTTP GET probes (scheme check, allowlist, private/loopback/metadata blocking, NAT64 embedded-IPv4 validation, manual redirect checks, 64 KiB cap). Inapplicable metrics remain `None`.
2. **Prometheus (`rootlens/prometheus.py`):** Read-only `GET /api/v1/query` with explicit `connected`, `partial`, and `unavailable` states, per-metric availability tracking, and `NaN`/`Inf` safety. Never silently substitutes simulated data.
3. **Simulator (`rootlens/core.py`):** Repeatable synthetic scenarios (`database`, `memory`, `deployment`) for controlled evaluation and hidden-incident testing.

## 3. Level 1: Detection, Evidence Register & Diagnosis
- **Signal triage & failure domain classification:** Labels each run as `INCIDENT`, `DEGRADED_MONITORING`, or `FALSE_ALARM` and maps signals to standardized failure domains (data pipeline, schema/contract, SQL/transformation, cloud/GCP, auth/connectivity, infra/config, API/rate-limit/dependency, data quality, application/framework, or `UNKNOWN`).
- **Anomaly detection:** Combines static thresholds, baseline deviations, trend-based memory growth, stale-data detection, missing-data disclosure, and deduplication.
- **Canonical Evidence Register (`rootlens/evidence.py`):** Assigns consistent `id`/`evidence_id`, source identity, timestamps, original observation, and SHA-256 `observation_hash`.
- **Generalized diagnosis & abstention:** Evaluates metrics, logs, and events together, ranks competing hypotheses, separates observed facts from AI interpretations, reports heuristic confidence (explicitly *not* calibrated probability), and returns `UNKNOWN / INSUFFICIENT EVIDENCE` when evidence is weak.

## 4. Level 2: Six Specialist Agents & Cross-Agent Verifier
1. **Remediation Intelligence Agent** — primary recommendation, ranked alternatives, prerequisites, side effects, assumptions, missing info, grounded evidence IDs.
2. **Risk Assessment Agent** — deterministic heuristic scoring (0–100) across 8 risk categories with mitigation and residual risk.
3. **Business Impact Analysis Agent** — separates observed direct impact from dependency-derived downstream exposure (never fabricates financial or customer counts).
4. **Validation Agent** — measurable pre-/post-checks, baselines, and success/failure criteria marked `PROPOSED / NOT EXECUTED`.
5. **Rollback Planning Agent** — triggers, recovery steps, prerequisites, data safety, and verification steps.
6. **Human Approval Package Agent** — bundles everything into a traceable package defaulting to `PENDING_HUMAN_APPROVAL`.

Before completion, `rootlens/verification.py` runs **10 deterministic checks** (domain/root-cause consistency, canonical evidence IDs & schema, 8-category risk completeness, non-fabricated impact disclosure, measurable validation criteria, relevant rollback plan, missing-evidence disclosure, no unjustified high certainty on low-confidence/unknown diagnoses, and `execution_enabled = False`).

## 5. Security, Governance & Persistence
- **Prompt-injection defense:** External logs/events/metrics are wrapped in `<UNTRUSTED_EVIDENCE>` blocks and scanned for override phrases.
- **Secret masking:** Redacts `AIza...`, `Bearer ...`, and `api_key=...` patterns from errors, audit records, UI, and exports. API keys are never persisted in SQLite.
- **Shared SQLite & hash-chained audit (`rootlens/storage.py`):** Both Streamlit (`app.py`) and FastAPI (`api.py`) share `rootlens.db` (WAL mode, schema versioning, atomic decision+audit transactions, SHA-256 hash chain verified via `GET /api/audit/verify`).
- **Approval state machine:** Enforces `PENDING_HUMAN_APPROVAL`, `APPROVED_FOR_EXTERNAL_REVIEW`, `REQUIRES_REVIEW`, and `REJECTED` (`REJECTED` must pass through `REQUIRES_REVIEW` before external review approval). No decision triggers execution.

## 6. Known Limitations & Future Work
- Local SHA-256 audit hash chaining is tamper-evident locally, not externally immutable.
- Reviewer identity in local demo mode is `self_declared_unauthenticated`.
- Prometheus and live Gemini integrations depend on operator-supplied external endpoints/keys; deterministic fallback ensures uninterrupted read-only operation.
