# Architecture — RootLens AI (Level 1 + Level 2)

```mermaid
flowchart TD
    A[Simulated Telemetry, Logs & Events] --> B[Monitoring Agent]
    B --> C[Detection Agent]
    C --> D[Level 1 Investigation Orchestrator]
    D --> E[Metrics Investigation Agent]
    D --> F[Logs Investigation Agent]
    D --> G[Events Investigation Agent]
    E --> H[Cross-source Correlation Agent]
    F --> H
    G --> H
    H --> I[Root Cause Diagnosis Agent]
    I --> J[Incident Reporting Agent]
    J --> K[Level 1 Incident Report]

    K --> L[Level 2 Remediation Orchestrator]
    L --> M[Remediation Intelligence Agent]
    M --> N[Risk Assessment Agent]
    N --> O[Business Impact Analysis Agent]
    O --> P[Validation Agent]
    P --> Q[Rollback Planning Agent]
    Q --> R[Human Approval Package Agent]
    R --> S[Approval Store & PDF/JSON/MD Export]
    S --> T["HUMAN APPROVAL GATE (STOP · execution_enabled = False)"]

    D -. Read-Only .-> U[(Audit Trail)]
    L -. Recommendation / Governance .-> U
    T -. Decision Only .-> U

    T --> V[Streamlit Dashboard & FastAPI]
```

## Module Responsibilities
- `rootlens/core.py` — `Simulator`, `Audit` (extended with `incident_id` and `category`, forbidding `"execution"`), `RootLens` Level 1 engine, and service topology metadata (`SERVICE_DEPENDENCIES`, `SERVICE_BUSINESS_FUNCTIONS`).
- `rootlens/gemini_agents.py` — Level 1 `GeminiTeam` powered by `google-genai` (`gemini-2.5-flash` default) with `redact_secret()` and deterministic fallbacks.
- `rootlens/remediation_agents.py` — Six Level 2 specialist agents reusing `GeminiTeam._ask`, enforcing schema validation, strict evidence ID filtering, and scenario-specific local fallbacks.
- `rootlens/remediation.py` — `RemediationOrchestrator` coordinating sequential agent execution with real-time progress callbacks and hard `execution_enabled = False`.
- `rootlens/approval.py` — `ApprovalStore` (thread-safe in-memory prototype store), human decision recording, and JSON/Markdown/PDF (ReportLab) export builders.
- `api.py` — FastAPI backend serving preserved Level 1 routes and new read-only Level 2 routes.
- `app.py` — Dark operations-console Streamlit UI with 6 preserved Level 1 pages and 4 new Level 2 pages.

## Safety Boundary
All investigation and planning components are strictly read-only. Simulator controls affect local synthetic data only. No module imports `subprocess` or exposes infrastructure mutation, deployment, restart, SQL, or shell tools.
