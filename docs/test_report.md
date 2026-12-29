# RootLens AI — Test Report

Executed in `.venv` (`Python 3.14.6`, `pytest 9.2.0`):

- **Syntax check (`py_compile`):** Passed across `app.py`, `api.py`, and all modules under `rootlens/`.
- **Automated suite (`pytest -v`):** **43 passed, 0 failed**.
  - `tests/test_core.py` (3 tests): database, memory, and deployment Level 1 diagnosis.
  - `tests/test_level2.py` (18 tests): all 6 Level 2 specialist agents, Gemini fallback & invalid JSON safety, evidence ID grounding, human decision recording, JSON/Markdown/PDF exports, FastAPI workflow, and AST hard safety boundary check.
  - `tests/test_hardening.py` (22 tests): SSRF blocking (11 attack vectors + allowlist), Prometheus unconfigured honesty, `UNKNOWN / INSUFFICIENT EVIDENCE` abstention, stale telemetry detection, evidence observation hashes, prompt-injection sanitization, extended secret redaction, fallback mode reporting, cross-agent verification, SQLite persistence & hash-chained audit verification, and absence of execution endpoints.

## Not Verified Against Live External Services
- **Live Prometheus server:** Tested unconfigured/unavailable behavior only (no external Prometheus instance is configured in this environment).
- **Live Gemini API:** Tested deterministic fallback and mock/validation paths (no live API key exercised in automated tests).
