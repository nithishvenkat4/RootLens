"""Canonical evidence ID resolution shared across Level 1, Level 2, and verification.

Supports both legacy (`id`) and canonical (`evidence_id`) keys without breaking
previously persisted incident reports.
"""

from __future__ import annotations

from typing import Any


def resolve_evidence_id(item: Any) -> str:
    """Return the canonical evidence ID string for a register entry, or empty string."""
    if not isinstance(item, dict):
        return ""
    raw = item.get("evidence_id") or item.get("id")
    if raw is None:
        return ""
    return str(raw).strip()


def normalize_evidence_item(item: dict[str, Any]) -> dict[str, Any]:
    """Ensure both `evidence_id` and `id` are populated consistently."""
    ev_id = resolve_evidence_id(item)
    out = dict(item)
    if ev_id:
        out["evidence_id"] = ev_id
        out["id"] = ev_id
    return out


def extract_evidence_ids(incident: dict[str, Any]) -> list[str]:
    """Extract ordered, deduplicated canonical evidence IDs from an incident report."""
    seen: set[str] = set()
    ordered: list[str] = []
    for item in incident.get("evidence_register", []):
        ev_id = resolve_evidence_id(item)
        if ev_id and ev_id not in seen:
            seen.add(ev_id)
            ordered.append(ev_id)
    return ordered
