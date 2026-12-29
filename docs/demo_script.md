# RootLens AI — 5–7 Minute Hackathon Live Demo Script

**Goal:** Demonstrate the complete Level 1 + Level 2 workflow from live synthetic signal to human approval gate with zero production changes.

> **Before starting:** Run `streamlit run app.py` and open `http://localhost:8501`. Confirm **LOCAL FALLBACK MODE** (or a valid Gemini key) appears in the sidebar and **READ-ONLY MODE / `Execution enabled: False`** is visible.

---

### Minute 0:00 – 0:45 | Command Center & Scope
1. Open **Command Center**.
2. Point out the **five monitored services**: API Gateway, Authentication, Checkout, Database, and Payment.
3. Highlight the permanent safety indicator in the sidebar: **`READ-ONLY MODE`**, **`Execution enabled: False`**.

### Minute 0:45 – 1:30 | Inject Incident (Level 1 Trigger)
4. Open **Incident Lab**.
5. Select **Database connection exhaustion**.
6. Click **Inject scenario** (injects local synthetic telemetry only — no external systems affected).
7. Briefly return to **Command Center** or **Live Telemetry** if you want to show Database, Checkout, and API Gateway turning degraded.

### Minute 1:30 – 2:30 | Level 1 Root Cause Diagnosis
8. Open **AI Investigation**.
9. Click **Start investigation**.
10. Show:
    - Leading hypothesis: **Database connection pool exhaustion**.
    - Heuristic confidence score (explain it is evidence-strength, not probability).
    - **Supporting evidence** (metric threshold breaches + timeout logs) and **Contradictions / affected components**.
    - Expand **Agent reasoning** to show all Level 1 specialist agents and whether Gemini or Local Fallback ran.

### Minute 2:30 – 3:45 | Level 2 Remediation Center
11. Open **Remediation Center** (or click **Proceed to Remediation →**).
12. Note the amber safety strip: **`RECOMMENDATION ONLY · READ-ONLY MODE · NO PRODUCTION CHANGES`**.
13. Click **Generate Remediation Plan**.
14. Watch the **six specialist agents** update live in the right panel:
    - Remediation Intelligence Agent
    - Risk Assessment Agent
    - Business Impact Analysis Agent
    - Validation Agent
    - Rollback Planning Agent
    - Human Approval Package Agent
15. Highlight the **Primary Remediation Recommendation**, **Alternatives**, **Prerequisites**, **Assumptions**, and **Missing information** (e.g. exact pool config values are explicitly disclosed as missing, never fabricated).

### Minute 3:45 – 4:30 | Risk & Impact Analysis
16. Open **Risk & Impact**.
17. Explain the **heuristic risk score gauge** (72/100 High in local fallback) and the **8-category risk register**.
18. Show the **Service dependency exposure map** contrasting **Direct (Observed)** impact (Database, Checkout, API Gateway) vs **Downstream (Estimated)** exposure (Authentication, Payment). Emphasize that no financial losses or customer counts are invented.

### Minute 4:30 – 5:15 | Validation & Rollback Plans
19. Open **Validation & Rollback**.
20. Show **Validation Plan (Proposed)**: pre-checks, post-checks, measurable metrics (`db_connections_pct < 90%`, `error_rate_pct < 8%`, `latency_ms < 700 ms`), success/failure criteria, and 30-minute observation window.
21. Switch to **Rollback Plan (Proposed)**: triggers, human recovery steps, data safety considerations, responsible role (DBA + Checkout Owner / SRE), and rollback risks.
22. Emphasize: *"These are proposed plans only — nothing has been executed."*

### Minute 5:15 – 6:30 | Approval Center, Human Gate & PDF Export
23. Open **Approval Center**.
24. Show the prominent red warning banner: **`NO PRODUCTION CHANGES WILL BE APPLIED BY ROOTLENS AI.`**
25. Show **`PENDING HUMAN APPROVAL`** and **`Execution enabled: False`**.
26. Enter reviewer name (e.g., `On-Call SRE Lead`) and a short note, then click **Approve for External Review**.
27. Point out: status updates to `APPROVED_FOR_EXTERNAL_REVIEW`, **`Execution triggered: False`**, and **there is no execute button anywhere**.
28. Click **Download Approval Package (PDF)** and briefly show the exported report containing observed facts, recommendations, risk/impact, validation/rollback, decision record, and read-only disclaimer.
29. (Optional, 15s) Open **Audit Trail**, filter to **Human Decisions** or **Level 2**, and show `workflow_stopped_at_approval_gate` and `human_decision_recorded` with `read_only = True`.

---

### Bonus Q&A Talking Points
- **What if Gemini is down or no API key is set?** Every single Level 1 and Level 2 agent gracefully switches to deterministic local reasoning and clearly displays `LOCAL FALLBACK MODE`.
- **Could an LLM halluncinate evidence IDs or run commands?** Evidence IDs are strictly filtered against `evidence_register`, and our test suite runs an AST safety scan confirming zero shell/mutation imports or execution endpoints exist.
- **How do you reset between scenarios?** Go to **Incident Lab** → **Reset environment**, then inject **Memory pressure** or **Faulty application deployment**.
