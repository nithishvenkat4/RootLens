"""Thread-safe SQLite persistence layer for RootLens AI (READ-ONLY / NO SECRETS).

Shared by both Streamlit (app.py) and FastAPI (api.py) via DATABASE_PATH.

Stores:
- incidents & investigation reports
- evidence_items & anomalies
- approval_packages & approval_decisions
- append-only, SHA-256 hash-chained audit_events (tamper-evident, NOT externally immutable)

Never stores API keys or credentials.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_DB_PATH = os.getenv("DATABASE_PATH", "rootlens.db")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def compute_audit_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash linking an audit entry to its predecessor."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "event_id": payload.get("event_id", ""),
            "timestamp": payload.get("timestamp", ""),
            "incident_id": payload.get("incident_id", ""),
            "package_id": payload.get("package_id", ""),
            "agent": payload.get("agent", ""),
            "operation": payload.get("operation", ""),
            "source": payload.get("source", ""),
            "data_source": payload.get("data_source", ""),
            "detail": payload.get("detail", ""),
            "category": payload.get("category", ""),
            "read_only": bool(payload.get("read_only", True)),
            "execution_enabled": bool(payload.get("execution_enabled", False)),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class RootLensStore:
    """Thread-safe SQLite repository shared between Streamlit and FastAPI."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = str(db_path if db_path is not None else os.getenv("DATABASE_PATH", DEFAULT_DB_PATH))
        self.db_path = resolved
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            parent = Path(self.db_path).parent
            if str(parent) not in ("", "."):
                parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        applied_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS incidents (
                        incident_id TEXT PRIMARY KEY,
                        detected_at TEXT NOT NULL,
                        data_source TEXT NOT NULL,
                        source_identity TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        root_cause TEXT NOT NULL,
                        confidence_score REAL NOT NULL,
                        ai_mode TEXT NOT NULL,
                        report_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS evidence_items (
                        pk INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id TEXT NOT NULL,
                        evidence_id TEXT NOT NULL,
                        source_type TEXT NOT NULL,
                        service TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        observation_hash TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        UNIQUE(incident_id, evidence_id),
                        FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                    );

                    CREATE TABLE IF NOT EXISTS anomalies (
                        pk INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id TEXT NOT NULL,
                        anomaly_id TEXT NOT NULL,
                        service TEXT NOT NULL,
                        metric TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        detection_method TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        UNIQUE(incident_id, anomaly_id),
                        FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                    );

                    CREATE TABLE IF NOT EXISTS approval_packages (
                        approval_package_id TEXT PRIMARY KEY,
                        incident_id TEXT NOT NULL,
                        data_source TEXT NOT NULL,
                        approval_status TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        package_complete INTEGER NOT NULL,
                        execution_enabled INTEGER NOT NULL CHECK(execution_enabled = 0),
                        package_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS approval_decisions (
                        pk INTEGER PRIMARY KEY AUTOINCREMENT,
                        approval_package_id TEXT NOT NULL,
                        incident_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        previous_status TEXT NOT NULL,
                        new_status TEXT NOT NULL,
                        reviewer TEXT NOT NULL,
                        reviewer_auth_status TEXT NOT NULL,
                        notes TEXT NOT NULL,
                        execution_triggered INTEGER NOT NULL CHECK(execution_triggered = 0),
                        FOREIGN KEY(approval_package_id) REFERENCES approval_packages(approval_package_id)
                    );

                    CREATE TABLE IF NOT EXISTS audit_events (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT UNIQUE NOT NULL,
                        timestamp TEXT NOT NULL,
                        incident_id TEXT NOT NULL,
                        package_id TEXT NOT NULL,
                        agent TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        source TEXT NOT NULL,
                        data_source TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        category TEXT NOT NULL,
                        read_only INTEGER NOT NULL CHECK(read_only = 1),
                        execution_enabled INTEGER NOT NULL CHECK(execution_enabled = 0),
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    );
                    """
                )
                row = conn.execute(
                    "SELECT version FROM schema_migrations WHERE version = ?",
                    (SCHEMA_VERSION,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (SCHEMA_VERSION, _utc_now()),
                    )
                conn.commit()

    # ---- Incidents, Evidence & Anomalies -----------------------------------

    def save_incident(self, report: dict[str, Any]) -> dict[str, Any]:
        inc_id = str(report["incident_id"])
        data_source = str(report.get("data_source", "simulator"))
        source_identity = str(report.get("source_identity", data_source))
        now = _utc_now()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO incidents (
                        incident_id, detected_at, data_source, source_identity,
                        severity, root_cause, confidence_score, ai_mode,
                        report_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc_id,
                        str(report.get("detected_at", now)),
                        data_source,
                        source_identity,
                        str(report.get("severity", "INFO")),
                        str(report.get("root_cause", "")),
                        float(report.get("confidence_score", 0.0)),
                        str(report.get("ai_mode", "Local fallback")),
                        json.dumps(report, ensure_ascii=False, default=str),
                        now,
                    ),
                )
                for ev in report.get("evidence_register", []):
                    if not isinstance(ev, dict):
                        continue
                    ev_id = str(ev.get("evidence_id") or ev.get("id") or "")
                    if not ev_id:
                        continue
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO evidence_items (
                            incident_id, evidence_id, source_type, service,
                            timestamp, observation_hash, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            inc_id,
                            ev_id,
                            str(ev.get("source_type") or ev.get("source") or "unknown"),
                            str(ev.get("service") or ""),
                            str(ev.get("timestamp") or now),
                            str(ev.get("observation_hash") or ""),
                            json.dumps(ev, ensure_ascii=False, default=str),
                        ),
                    )
                for an in report.get("anomalies", []):
                    if not isinstance(an, dict):
                        continue
                    an_id = str(an.get("anomaly_id") or uuid.uuid4().hex[:10])
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO anomalies (
                            incident_id, anomaly_id, service, metric,
                            severity, detection_method, timestamp, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            inc_id,
                            an_id,
                            str(an.get("service") or ""),
                            str(an.get("metric") or ""),
                            str(an.get("severity") or "INFO"),
                            str(an.get("detection_method") or "threshold"),
                            str(an.get("timestamp") or now),
                            json.dumps(an, ensure_ascii=False, default=str),
                        ),
                    )
                conn.commit()
        return report

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT report_json FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                return json.loads(row["report_json"]) if row else None

    def latest_incident(self, data_source: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            with self._connect() as conn:
                if data_source:
                    row = conn.execute(
                        "SELECT report_json FROM incidents WHERE data_source = ? ORDER BY rowid DESC LIMIT 1",
                        (data_source,),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT report_json FROM incidents ORDER BY rowid DESC LIMIT 1"
                    ).fetchone()
                return json.loads(row["report_json"]) if row else None

    def list_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT report_json FROM incidents ORDER BY rowid DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
                return [json.loads(r["report_json"]) for r in rows]

    # ---- Approval Packages & Decisions -------------------------------------

    def save_package(self, package: dict[str, Any]) -> dict[str, Any]:
        if package.get("execution_enabled") is not False:
            raise ValueError("Safety violation: execution_enabled must always remain False.")
        pkg_id = str(package["approval_package_id"])
        inc_id = str(package.get("incident_id", ""))
        data_source = str(
            package.get("data_source")
            or package.get("incident_summary", {}).get("data_source")
            or "unknown"
        )
        status = str(package.get("approval_status", "PENDING_HUMAN_APPROVAL"))
        risk_level = str(package.get("risk_assessment", {}).get("risk_level", "Medium"))
        complete = 1 if package.get("package_completeness", {}).get("complete", False) else 0
        now = _utc_now()
        stored = dict(package)
        stored["execution_enabled"] = False
        stored["read_only_verified"] = True
        payload = json.dumps(stored, ensure_ascii=False, default=str)

        with self._lock:
            with self._connect() as conn:
                existing = conn.execute(
                    "SELECT created_at FROM approval_packages WHERE approval_package_id = ?",
                    (pkg_id,),
                ).fetchone()
                created_at = existing["created_at"] if existing else now
                conn.execute(
                    """
                    INSERT OR REPLACE INTO approval_packages (
                        approval_package_id, incident_id, data_source, approval_status,
                        risk_level, package_complete, execution_enabled,
                        package_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (
                        pkg_id,
                        inc_id,
                        data_source,
                        status,
                        risk_level,
                        complete,
                        payload,
                        created_at,
                        now,
                    ),
                )
                conn.commit()
        return stored

    def get_package(self, package_id: str) -> dict[str, Any] | None:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT package_json FROM approval_packages WHERE approval_package_id = ?",
                    (package_id,),
                ).fetchone()
                return json.loads(row["package_json"]) if row else None

    def latest_package(self, data_source: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            with self._connect() as conn:
                if data_source:
                    row = conn.execute(
                        "SELECT package_json FROM approval_packages WHERE data_source = ? ORDER BY updated_at DESC, rowid DESC LIMIT 1",
                        (data_source,),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT package_json FROM approval_packages ORDER BY updated_at DESC, rowid DESC LIMIT 1"
                    ).fetchone()
                return json.loads(row["package_json"]) if row else None

    def list_packages(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT package_json FROM approval_packages ORDER BY updated_at DESC, rowid DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
                return [json.loads(r["package_json"]) for r in rows]

    def record_decision_row(
        self,
        approval_package_id: str,
        incident_id: str,
        timestamp: str,
        previous_status: str,
        new_status: str,
        reviewer: str,
        reviewer_auth_status: str,
        notes: str,
    ) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO approval_decisions (
                        approval_package_id, incident_id, timestamp,
                        previous_status, new_status, reviewer,
                        reviewer_auth_status, notes, execution_triggered
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        approval_package_id,
                        incident_id,
                        timestamp,
                        previous_status,
                        new_status,
                        reviewer,
                        reviewer_auth_status,
                        notes,
                    ),
                )
                conn.commit()

    def record_decision_atomic(
        self,
        *,
        package: dict[str, Any],
        previous_status: str,
        new_status: str,
        reviewer: str,
        reviewer_auth_status: str,
        notes: str,
        timestamp: str,
        audit_event_id: str | None = None,
        audit_detail: str = "",
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Atomically persist updated package, decision record, and hash-chained audit entry."""
        if package.get("execution_enabled") is not False:
            raise ValueError("Safety violation: execution_enabled must always remain False.")
        pkg_id = str(package["approval_package_id"])
        inc_id = str(package.get("incident_id", ""))
        data_source = str(
            package.get("data_source")
            or package.get("incident_summary", {}).get("data_source")
            or "unknown"
        )
        risk_level = str(package.get("risk_assessment", {}).get("risk_level", "Medium"))
        complete = 1 if package.get("package_completeness", {}).get("complete", False) else 0
        stored = dict(package)
        stored["execution_enabled"] = False
        stored["read_only_verified"] = True
        payload = json.dumps(stored, ensure_ascii=False, default=str)

        with self._lock:
            with self._connect() as conn:
                existing = conn.execute(
                    "SELECT created_at FROM approval_packages WHERE approval_package_id = ?",
                    (pkg_id,),
                ).fetchone()
                created_at = existing["created_at"] if existing else timestamp
                conn.execute(
                    """
                    INSERT OR REPLACE INTO approval_packages (
                        approval_package_id, incident_id, data_source, approval_status,
                        risk_level, package_complete, execution_enabled,
                        package_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (
                        pkg_id,
                        inc_id,
                        data_source,
                        new_status,
                        risk_level,
                        complete,
                        payload,
                        created_at,
                        timestamp,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO approval_decisions (
                        approval_package_id, incident_id, timestamp,
                        previous_status, new_status, reviewer,
                        reviewer_auth_status, notes, execution_triggered
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        pkg_id,
                        inc_id,
                        timestamp,
                        previous_status,
                        new_status,
                        reviewer,
                        reviewer_auth_status,
                        notes,
                    ),
                )
                audit_record = None
                if audit_event_id:
                    prev_row = conn.execute(
                        "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    prev_hash = str(prev_row["entry_hash"]) if prev_row else "GENESIS"
                    audit_record = {
                        "event_id": audit_event_id,
                        "timestamp": timestamp,
                        "incident_id": inc_id,
                        "package_id": pkg_id,
                        "agent": "Human Approval Gate",
                        "operation": "human_decision_recorded",
                        "source": "approval_package",
                        "data_source": data_source,
                        "detail": audit_detail,
                        "category": "decision",
                        "read_only": True,
                        "execution_enabled": False,
                    }
                    entry_hash = compute_audit_hash(prev_hash, audit_record)
                    audit_record["prev_hash"] = prev_hash
                    audit_record["entry_hash"] = entry_hash
                    conn.execute(
                        """
                        INSERT INTO audit_events (
                            event_id, timestamp, incident_id, package_id,
                            agent, operation, source, data_source,
                            detail, category, read_only, execution_enabled,
                            prev_hash, entry_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
                        """,
                        (
                            audit_event_id,
                            timestamp,
                            inc_id,
                            pkg_id,
                            "Human Approval Gate",
                            "human_decision_recorded",
                            "approval_package",
                            data_source,
                            audit_detail,
                            "decision",
                            prev_hash,
                            entry_hash,
                        ),
                    )
                conn.commit()
        return stored, audit_record

    def list_decisions(self, package_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                if package_id:
                    rows = conn.execute(
                        "SELECT * FROM approval_decisions WHERE approval_package_id = ? ORDER BY pk ASC",
                        (package_id,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM approval_decisions ORDER BY pk ASC"
                    ).fetchall()
                return [dict(r) for r in rows]

    # ---- Append-only Hash-Chained Audit Trail ------------------------------

    def append_audit(
        self,
        *,
        event_id: str,
        timestamp: str,
        incident_id: str,
        package_id: str,
        agent: str,
        operation: str,
        source: str,
        data_source: str,
        detail: str,
        category: str,
    ) -> dict[str, Any]:
        if category == "execution":
            raise ValueError("Execution operations are permanently disabled in RootLens AI.")
        with self._lock:
            with self._connect() as conn:
                prev_row = conn.execute(
                    "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(prev_row["entry_hash"]) if prev_row else "GENESIS"
                record = {
                    "event_id": event_id,
                    "timestamp": timestamp,
                    "incident_id": incident_id,
                    "package_id": package_id,
                    "agent": agent,
                    "operation": operation,
                    "source": source,
                    "data_source": data_source,
                    "detail": detail,
                    "category": category,
                    "read_only": True,
                    "execution_enabled": False,
                }
                entry_hash = compute_audit_hash(prev_hash, record)
                record["prev_hash"] = prev_hash
                record["entry_hash"] = entry_hash
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        event_id, timestamp, incident_id, package_id,
                        agent, operation, source, data_source,
                        detail, category, read_only, execution_enabled,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
                    """,
                    (
                        event_id,
                        timestamp,
                        incident_id,
                        package_id,
                        agent,
                        operation,
                        source,
                        data_source,
                        detail,
                        category,
                        prev_hash,
                        entry_hash,
                    ),
                )
                conn.commit()
                return record

    def list_audit(self, limit: int = 2000) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY seq ASC LIMIT ?",
                    (max(1, min(limit, 10000)),),
                ).fetchall()
                out = []
                for r in rows:
                    item = dict(r)
                    item["read_only"] = bool(item["read_only"])
                    item["execution_enabled"] = bool(item["execution_enabled"])
                    out.append(item)
                return out

    def verify_audit_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash chain integrity across stored audit events."""
        rows = self.list_audit(limit=10000)
        expected_prev = "GENESIS"
        for idx, row in enumerate(rows):
            if row.get("prev_hash") != expected_prev:
                return {
                    "valid": False,
                    "checked": len(rows),
                    "broken_at_index": idx,
                    "event_id": row.get("event_id"),
                    "reason": "prev_hash mismatch",
                    "note": "Tamper-evident local hash chain (not externally immutable).",
                }
            recomputed = compute_audit_hash(expected_prev, row)
            if row.get("entry_hash") != recomputed:
                return {
                    "valid": False,
                    "checked": len(rows),
                    "broken_at_index": idx,
                    "event_id": row.get("event_id"),
                    "reason": "entry_hash mismatch",
                    "note": "Tamper-evident local hash chain (not externally immutable).",
                }
            expected_prev = recomputed
        return {
            "valid": True,
            "checked": len(rows),
            "broken_at_index": None,
            "event_id": None,
            "reason": "ok",
            "note": "Tamper-evident local hash chain verified (not externally immutable).",
        }
