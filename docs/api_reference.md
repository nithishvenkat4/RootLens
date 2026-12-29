# RootLens AI — API Reference (v2.1, Read-Only)

All endpoints enforce `execution_enabled = False`. No execution, restart, deploy, or rollback-run endpoints exist.

## Health & Data Sources
- `GET /health` — service status, version, `execution_enabled`, SQLite DB path, auth mode.
- `GET /api/sources/status` — health and configuration state for Simulator, Prometheus, and default live probe.
- `GET /api/metrics/current` — latest telemetry snapshot per service.
- `GET /api/metrics/history` — historical telemetry samples.
- `GET /api/services` — monitored service list.

## Level 1 Investigation
- `GET /api/incidents` — persisted incidents from SQLite (or active simulator stub if empty).
- `GET /api/incidents/{incident_id}` — persisted Level 1 report or current snapshot.
- `POST /api/incidents/{incident_id}/investigate` — run read-only Level 1 detection & diagnosis.
- `GET /api/investigations/latest` / `GET /api/reports/latest` — latest report.

## Level 2 Remediation & Approval Gate
- `POST /api/incidents/{incident_id}/remediation-plan` — run all 6 Level 2 specialist agents + deterministic cross-agent verifier.
- `GET /api/remediation/latest` — latest remediation/approval package.
- `GET /api/approval/latest` — latest approval package.
- `GET /api/approval/{package_id}` — retrieve specific package by ID.
- `POST /api/approval/{package_id}/decision` — record human decision only (`APPROVED_FOR_EXTERNAL_REVIEW`, `REQUIRES_REVIEW`, `REJECTED`).
- `GET /api/approval/{package_id}/export/{fmt}` — export package as `json`, `md`, or `pdf`.

## Audit Trail
- `GET /api/audit` — all read-only audit records.
- `GET /api/audit/verify` — verify SHA-256 hash chain integrity across stored audit records.
- `GET /api/remediation/audit` — Level 2 recommendation, governance, and decision audit entries.

## Simulator Controls
- `GET /api/simulator/status`
- `POST /api/simulator/trigger/{scenario}` (`database`, `memory`, `deployment`)
- `POST /api/simulator/reset`
