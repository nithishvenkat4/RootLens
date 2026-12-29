# RootLens AI — Usage Declaration

**Hackathon:** IITM FedEx SMART Center Hackathon — Self-Healing Platform  
**Project:** RootLens AI (Level 1 + Level 2, Read-Only Incident Intelligence)

## 1. Models & Versions
| Component | Model / Mode | Provider / Source | Version / Identifier |
| --- | --- | --- | --- |
| Optional AI Specialist Agents | `gemini-2.5-flash` | Google Gen AI (`google-genai` SDK) | Configurable via `GEMINI_MODEL` |
| Deterministic Fallback Engine | Rule-based local specialist logic | Built in-repo | `local_deterministic` |

## 2. Token & Tool-Call Accounting
- RootLens AI tracks **per-agent execution mode** (`GEMINI` vs `LOCAL_FALLBACK`), **actual model name**, and **read-only audit events** in SQLite (`rootlens.db`).
- **Token totals:** Live Gemini token counts depend on the operator's `GEMINI_API_KEY` usage in Google AI Studio; automated test runs in this repository use mocked responses or deterministic local fallback (**0 live API tokens** spent in CI/tests).
- **Infrastructure tool calls:** **0** mutating tool calls. All operations are strictly read-only (`execution_enabled = False`).

## 3. External Services
| Service | Purpose | Auth Required | Fallback Behavior |
| --- | --- | --- | --- |
| Google Gemini API | Optional LLM interpretation of bounded evidence | Yes (`GEMINI_API_KEY`) | Automatic `LOCAL_FALLBACK` |
| Public HTTP Status Endpoint (default `githubstatus.com/api/v2/status.json`) | Live read-only HTTP GET probe | No | Error logged honestly; SSRF-protected |
| Prometheus HTTP API | Optional read-only `GET /api/v1/query` | Optional / env-configured | Explicit `unavailable` state (never simulated) |

## 4. Prompts, Seeds & Configuration
- Level 1 & Level 2 prompts live in [rootlens/gemini_agents.py](file:///Users/manojkumar/Desktop/rootlens/RootLens/rootlens/gemini_agents.py) and [rootlens/remediation_agents.py](file:///Users/manojkumar/Desktop/rootlens/RootLens/rootlens/remediation_agents.py).
- Temperature is pinned to `0.1` with `response_mime_type="application/json"`.
- Configuration template: `.env.example` (`GEMINI_API_KEY`, `GEMINI_MODEL`, `PROMETHEUS_URL`, `PROMETHEUS_TIMEOUT`, `PROMETHEUS_VERIFY_TLS`, `DATABASE_PATH`, `LIVE_PROBE_ALLOWLIST`, `CORS_ALLOWED_ORIGINS`).
- No hardcoded API keys or production credentials exist in the repository.

## 5. Open-Source Libraries & Licenses
- `streamlit` (Apache-2.0) — operations console UI
- `fastapi` (MIT) & `uvicorn` (BSD-3-Clause) — REST API
- `pandas` (BSD-3-Clause), `numpy` (BSD-3-Clause), `plotly` (MIT) — analytics & charts
- `google-genai` (Apache-2.0) — Gemini SDK
- `requests` (Apache-2.0) & `psutil` (BSD-3-Clause) — read-only live telemetry
- `reportlab` (BSD) — PDF approval package export
- `python-dotenv` (BSD-3-Clause) — environment loading
- `pytest` (MIT) — automated testing
