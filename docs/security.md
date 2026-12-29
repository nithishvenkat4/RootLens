# RootLens AI — Security Controls

## Hard Execution Boundary
- `execution_enabled = False` is enforced across core, Level 2 agents, orchestrator, approval store, SQLite `CHECK` constraints, FastAPI, and Streamlit.
- No shell execution, service restarts, deployments, SQL writes, or cloud mutations exist.
- Human approval (`APPROVED_FOR_EXTERNAL_REVIEW`, `REQUIRES_REVIEW`, `REJECTED`) records metadata only and does **not** execute any action.

## SSRF Hardening (`rootlens/live.py`)
- Only `http://` and `https://` schemes are allowed; embedded credentials (`user:pass@host`) are rejected.
- Optional destination allowlist via `LIVE_PROBE_ALLOWLIST`.
- Blocks loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918 private networks, link-local, multicast, reserved, unspecified, IPv4-mapped IPv6 private addresses, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
- Validates DNS resolution before requests and validates every manual redirect hop (`allow_redirects=False`, max 3 hops).
- Bounds timeouts and caps response body reads at 64 KiB.

## Prompt-Injection & Secret Redaction (`rootlens/gemini_agents.py`)
- All telemetry, logs, and events are delimited inside `<UNTRUSTED_EVIDENCE>` blocks and scanned for obvious override phrases.
- API keys (`AIza...`), bearer tokens, and `api_key=...` patterns are redacted from errors, audit records, UI displays, and exported files.
- API keys are never written to SQLite.

## Audit Trail & Authentication Notes
- Audit records are append-only at the application layer and SHA-256 hash-chained in SQLite (`prev_hash` → `entry_hash`).
- Hash chaining is **tamper-evident locally**, not externally immutable without external log shipping.
- In local demo mode, reviewer identity on approval decisions is explicitly labeled `self_declared_unauthenticated`.
