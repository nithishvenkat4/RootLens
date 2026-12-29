# RootLens AI — Level 2 Final Stage

**Autonomous Incident Detection, Root Cause Intelligence and Safe Remediation Planning Platform.**

> **SAFETY NOTICE:** RootLens AI operates strictly in **READ-ONLY MODE / RECOMMENDATION ONLY**. `execution_enabled = False` is permanently enforced across the core engine, API, UI, and approval store. **No production changes, restarts, deployments, SQL updates, configuration edits, or rollbacks are executed — even after human approval.**

---

## End-to-End Flow (Level 1 + Level 2)

`LIVE SIGNAL → ANOMALY DETECTION → ROOT CAUSE DIAGNOSIS → REMEDIATION RECOMMENDATION → RISK ASSESSMENT → IMPACT ANALYSIS → VALIDATION PLAN → ROLLBACK PLAN → APPROVAL PACKAGE → HUMAN APPROVAL GATE (STOP)`

---

## Level 1 Functionality (Preserved)
- Synthetic telemetry generator for 5 monitored services: **API Gateway, Authentication, Checkout, Database, Payment**.
- Three controllable fault scenarios in **Incident Lab**:
  - Database connection exhaustion (`database`)
  - Memory pressure / possible leak (`memory`)
  - Faulty application deployment (`deployment`)
- Threshold and baseline deviation anomaly detection plus memory-growth trend detection.
- Six Level 1 specialist agents: Metrics, Logs, Events, Cross-source Correlation, Root Cause Diagnosis, and Incident Reporting.
- Heuristic confidence scoring (not calibrated probability) and contradiction disclosure.
- Read-only investigation audit trail and JSON incident report export.

## Level 2 Functionality (New)
- Six modular Level 2 specialist agents (`rootlens/remediation_agents.py`):
  1. **Remediation Intelligence Agent** — primary recommendation, explanation, ranked alternatives, prerequisites, side effects, assumptions, missing info, grounded evidence IDs.
  2. **Risk Assessment Agent** — Low/Medium/High/Critical classification, heuristic risk score (0–100), 8 risk categories (availability, data integrity, performance regression, security, dependency, configuration compatibility, operational complexity, recovery difficulty), mitigation, residual risk.
  3. **Business Impact Analysis Agent** — affected services, business functions, observed direct impact vs estimated downstream exposure, blast radius, user impact (no fabricated financial/customer numbers).
  4. **Validation Agent** — measurable proposed pre-checks, post-checks, metrics to monitor, dependency & regression checks, success/failure criteria, observation window (not executed).
  5. **Rollback Planning Agent** — rollback triggers, recovery steps, prerequisites, data safety, dependencies, verification steps, rollback risks, responsible human role (not executed).
  6. **Human Approval Package Agent** — compiles everything into a traceable approval package stopping at `PENDING_HUMAN_APPROVAL` with `execution_enabled = False`.
- Sequential orchestration engine (`rootlens/remediation.py`) with real-time progress callbacks, strict schema validation, evidence ID grounding, and secret redaction.
- Four new Streamlit workspaces:
  - **Remediation Center**
  - **Risk & Impact**
  - **Validation & Rollback**
  - **Approval Center**
- Human approval decision recording (`APPROVED_FOR_EXTERNAL_REVIEW`, `REQUIRES_REVIEW`, `REJECTED`) — metadata & audit ONLY.
- Downloadable approval package exports: **PDF** (ReportLab), **JSON**, and **Markdown**.
- Extended FastAPI backend (`api.py`) with Level 2 endpoints.

---

## Installation & Environment Setup

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Windows CMD:        .venv\Scripts\activate
# macOS/Linux:        source .venv/bin/activate
pip install -r requirements.txt
```

### Optional Gemini Configuration
RootLens AI uses Google's official `google-genai` SDK with default model `gemini-2.5-flash`.

1. Create a Gemini API key in [Google AI Studio](https://aistudio.google.com/app/apikey).
2. Configure it either by:
   - Copying `.env.example` to `.env` and setting `GEMINI_API_KEY=...` (never commit `.env`), **or**
   - Pasting the key into **Gemini API key** in the Streamlit sidebar (session-only input).
3. If no key is provided (or if Gemini fails / returns invalid JSON), all Level 1 and Level 2 agents transparently fall back to deterministic local reasoning and display **LOCAL FALLBACK MODE**.
4. API keys are redacted from error messages, audit entries, UI displays, and exported files.

---

## Running the Application

### Streamlit Dashboard
```bash
streamlit run app.py
```
Open `http://localhost:8501`.

### FastAPI Backend
```bash
uvicorn api:app --reload
```
Open `http://127.0.0.1:8000/docs`.

#### Key Level 2 API Endpoints
- `POST /api/incidents/{incident_id}/remediation-plan` — run the 6 Level 2 agents for a completed Level 1 report.
- `GET /api/remediation/latest` — retrieve the latest remediation/approval package.
- `GET /api/approval/latest` — retrieve the latest approval package.
- `GET /api/approval/{package_id}` — retrieve a specific approval package by ID.
- `POST /api/approval/{package_id}/decision` — record a human decision only (`APPROVED_FOR_EXTERNAL_REVIEW`, `REQUIRES_REVIEW`, `REJECTED`).
- `GET /api/approval/{package_id}/export/{fmt}` — export package as `pdf`, `json`, or `md`.
- `GET /api/remediation/audit` — retrieve Level 2 recommendation, governance, and decision audit records.

*(Existing Level 1 endpoints remain fully preserved.)*

### Test Suite
```bash
python -m pytest -v
```

---

## Demonstration Workflow
See [docs/demo_script.md](docs/demo_script.md) for the step-by-step 5–7 minute hackathon demo script and [docs/level2_workflow.md](docs/level2_workflow.md) for the full Level 1 + Level 2 Mermaid diagram.

### Example Incident Workflows
1. **Database connection exhaustion:** Recommends reviewing pool sizing, connection lifecycle, and application-side leaks before any DBA-approved config change; highlights shared-DB blast radius across Authentication, Checkout, and Payment.
2. **Memory pressure / possible leak:** Recommends heap/object-retention profiling and GC pressure review before any controlled rolling restart; emphasizes security handling of heap dumps.
3. **Faulty application deployment:** References the recorded deployment platform event (`Deployment release v2.4.1 started` when present in simulator events), recommends release diff review and controlled rollback evaluation with schema/contract compatibility checks.

---

## Safety Boundaries
- `execution_enabled = False` is permanently hardcoded across agents, orchestrator, approval store, API, and UI.
- No shell execution, service restart, deployment, SQL update, or infrastructure mutation tools exist.
- Human approval records a decision for external change-management review only.
- Static AST and runtime safety tests in `tests/test_level2.py` enforce this boundary.

## Known Limitations
- **In-memory persistence:** Telemetry, incident reports, approval packages, and audit logs live in memory and reset when the process restarts.
- **Synthetic telemetry:** Connected to a local simulator, not a live production observability stack.
- **Heuristic scoring:** Diagnosis confidence and risk scores are heuristic indicators, not calibrated probabilities.
- **No external ITSM/ticketing integration:** Exporting PDF/JSON/Markdown enables manual handoff to external change-management tools.

See also [docs/architecture.md](docs/architecture.md), [docs/methodology.md](docs/methodology.md), [docs/level2_workflow.md](docs/level2_workflow.md), and [docs/demo_script.md](docs/demo_script.md).
