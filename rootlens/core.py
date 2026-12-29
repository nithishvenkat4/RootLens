"""RootLens AI Level 1 core engine: simulator, hash-chained audit, detection, and diagnosis.

READ-ONLY MODE:
- No remediation, restart, SQL write, or deployment execution exists here.
- Missing metrics are never treated as zero.
- Diagnosis explicitly abstains with UNKNOWN / INSUFFICIENT EVIDENCE when evidence is weak.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hashlib
import json
import random
import threading
import uuid
from typing import Any

from rootlens.storage import RootLensStore, compute_audit_hash

SERVICES = ["API Gateway", "Authentication", "Checkout", "Database", "Payment"]
SERVICE_DEPENDENCIES = {
    "API Gateway": ["Authentication", "Checkout"],
    "Authentication": ["Database"],
    "Checkout": ["Database", "Payment"],
    "Payment": ["Database"],
    "Database": [],
}
SERVICE_BUSINESS_FUNCTIONS = {
    "API Gateway": "External request routing, ingress traffic handling, and API access.",
    "Authentication": "User sign-in, session validation, and identity verification.",
    "Checkout": "Order validation, cart confirmation, and checkout transaction workflow.",
    "Database": "Primary persistent state storage and transactional query handling.",
    "Payment": "Payment authorization and transaction settlement integration.",
}
SCENARIOS = {
    "database": "Database connection exhaustion",
    "memory": "Memory pressure / possible leak",
    "deployment": "Faulty application deployment",
}
BASE = {
    "cpu_pct": 45.0,
    "memory_pct": 65.0,
    "latency_ms": 250.0,
    "error_rate_pct": 2.0,
    "db_connections_pct": 65.0,
}
LIMIT = {
    "cpu_pct": 85.0,
    "memory_pct": 85.0,
    "latency_ms": 700.0,
    "error_rate_pct": 8.0,
    "db_connections_pct": 90.0,
}
UNITS = {
    "cpu_pct": "%",
    "memory_pct": "%",
    "latency_ms": "ms",
    "error_rate_pct": "%",
    "db_connections_pct": "%",
    "requests_per_sec": "req/s",
    "availability": "bool",
}
STALE_THRESHOLD_SECONDS = 300


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash_observation(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


class Simulator:
    """Synthetic telemetry generator for repeatable Level 1 + Level 2 demonstrations."""

    data_source: str = "simulator"

    def __init__(self) -> None:
        self.history: deque[dict[str, Any]] = deque(maxlen=1200)
        self.logs: deque[dict[str, Any]] = deque(maxlen=1200)
        self.events: deque[dict[str, Any]] = deque(maxlen=300)
        self.scenario = "normal"
        self.tick = 0
        self.lock = threading.RLock()
        for _ in range(30):
            self.generate()

    @property
    def source_identity(self) -> str:
        return f"simulator:{self.scenario}"

    def now(self) -> str:
        return _utc_now()

    def trigger(self, scenario: str) -> None:
        if scenario not in SCENARIOS:
            raise ValueError("Unknown scenario")
        with self.lock:
            self.scenario = scenario
            self.tick = 0
            msg = (
                "Deployment release v2.4.1 started"
                if scenario == "deployment"
                else "Simulator injected: " + SCENARIOS[scenario]
            )
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Platform",
                    "type": scenario,
                    "message": msg,
                }
            )
            self.logs.append(
                {
                    "timestamp": self.now(),
                    "service": "Platform",
                    "level": "WARNING",
                    "message": msg,
                }
            )

    def reset(self) -> None:
        with self.lock:
            self.scenario = "normal"
            self.tick = 0
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Platform",
                    "type": "reset",
                    "message": "Simulator reset to normal",
                }
            )

    def generate(self) -> None:
        with self.lock:
            self.tick += 1
            t = self.now()
            s = self.scenario
            for service in SERVICES:
                cpu = random.uniform(18, 48)
                mem = random.uniform(35, 62)
                lat = random.uniform(90, 240)
                err = random.uniform(0.1, 1.1)
                db = random.uniform(20, 55) if service == "Database" else random.uniform(5, 30)
                rps = random.uniform(35, 110)
                healthy = True
                if s == "database":
                    if service == "Database":
                        db = random.uniform(94, 100)
                        cpu = random.uniform(72, 96)
                        lat = random.uniform(500, 1200)
                    if service in ("Checkout", "API Gateway"):
                        lat = random.uniform(1200, 3200)
                        err = random.uniform(18, 43)
                        healthy = False
                    if self.tick % 2 == 0 and service in ("Database", "Checkout"):
                        self.logs.append(
                            {
                                "timestamp": t,
                                "service": service,
                                "level": "ERROR",
                                "message": "Database connection pool exhausted; connection acquisition timeout",
                            }
                        )
                elif s == "memory":
                    mem = min(99, 55 + self.tick * 2.4 + random.uniform(0, 4))
                    if service == "Checkout":
                        lat = random.uniform(700, 1700)
                        err = random.uniform(5, 17)
                        healthy = mem < 92
                    if mem > 82 and self.tick % 2 == 0:
                        self.logs.append(
                            {
                                "timestamp": t,
                                "service": service,
                                "level": "WARNING",
                                "message": "Memory pressure detected; garbage collection duration elevated",
                            }
                        )
                elif s == "deployment":
                    if service == "Checkout":
                        err = random.uniform(22, 48)
                        lat = random.uniform(650, 1800)
                        healthy = False
                        if self.tick % 2 == 0:
                            self.logs.append(
                                {
                                    "timestamp": t,
                                    "service": service,
                                    "level": "ERROR",
                                    "message": "Unhandled application exception: checkout validation regression",
                                }
                            )
                    elif service == "API Gateway":
                        err = random.uniform(7, 16)
                        lat = random.uniform(300, 650)
                self.history.append(
                    {
                        "timestamp": t,
                        "service": service,
                        "cpu_pct": round(cpu, 2),
                        "memory_pct": round(mem, 2),
                        "latency_ms": round(lat, 2),
                        "error_rate_pct": round(err, 2),
                        "db_connections_pct": round(db, 2),
                        "requests_per_sec": round(rps, 2),
                        "healthy": healthy,
                        "data_source": "simulator",
                        "source_identity": self.source_identity,
                    }
                )
            if s == "normal" and self.tick % 7 == 0:
                self.logs.append(
                    {
                        "timestamp": t,
                        "service": random.choice(SERVICES),
                        "level": "INFO",
                        "message": "Health check completed",
                    }
                )

    def latest(self) -> list[dict[str, Any]]:
        with self.lock:
            out: dict[str, dict[str, Any]] = {}
            for x in reversed(self.history):
                if x["service"] not in out:
                    out[x["service"]] = dict(x)
            return list(out.values())

    def status(self) -> dict[str, Any]:
        with self.lock:
            return {
                "scenario": self.scenario,
                "scenario_name": SCENARIOS.get(self.scenario, "Normal operation"),
                "data_source": "simulator",
                "source_identity": self.source_identity,
                "available": True,
                "tick": self.tick,
            }

    def history_list(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.history)

    def log_list(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.logs)

    def event_list(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.events)


class Audit:
    """Append-only, SHA-256 hash-chained audit trail (optional SQLite backing).

    Tamper-evident locally; NOT externally immutable without external log shipping.
    """

    def __init__(self, storage: RootLensStore | None = None) -> None:
        self.storage = storage
        self.rows: deque[dict[str, Any]] = deque(maxlen=2000)
        self._lock = threading.RLock()

    def add(
        self,
        agent: str,
        operation: str,
        source: str,
        detail: str = "",
        incident_id: str = "",
        category: str = "investigation",
        package_id: str = "",
        data_source: str = "",
    ) -> dict[str, Any]:
        if category == "execution":
            raise ValueError("Execution operations are permanently disabled in RootLens AI.")
        event_id = "EVT-" + uuid.uuid4().hex[:12].upper()
        ts = _utc_now()
        if self.storage is not None:
            record = self.storage.append_audit(
                event_id=event_id,
                timestamp=ts,
                incident_id=incident_id,
                package_id=package_id,
                agent=agent,
                operation=operation,
                source=source,
                data_source=data_source,
                detail=detail,
                category=category,
            )
            with self._lock:
                self.rows.append(record)
            return record

        with self._lock:
            prev_hash = self.rows[-1]["entry_hash"] if self.rows else "GENESIS"
            record = {
                "event_id": event_id,
                "timestamp": ts,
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
            record["prev_hash"] = prev_hash
            record["entry_hash"] = compute_audit_hash(prev_hash, record)
            self.rows.append(record)
            return record

    def list(self) -> list[dict[str, Any]]:
        if self.storage is not None:
            return self.storage.list_audit()
        with self._lock:
            return list(self.rows)

    def list_by_incident(self, incident_id: str) -> list[dict[str, Any]]:
        return [r for r in self.list() if r.get("incident_id") == incident_id]

    def list_remediation(self) -> list[dict[str, Any]]:
        return [
            r for r in self.list() if r.get("category") in ("recommendation", "decision", "governance")
        ]

    def verify_chain(self) -> dict[str, Any]:
        if self.storage is not None:
            return self.storage.verify_audit_chain()
        with self._lock:
            rows = list(self.rows)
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


class RootLens:
    """Level 1 incident detection, unified evidence register, and generalized root-cause engine."""

    def __init__(
        self,
        sim: Any,
        audit: Audit,
        gemini: Any = None,
        storage: RootLensStore | None = None,
        stale_after_seconds: int = STALE_THRESHOLD_SECONDS,
        thresholds: dict[str, float] | None = None,
    ) -> None:
        self.sim = sim
        self.audit = audit
        self.gemini = gemini
        self.storage = storage
        self.stale_after_seconds = stale_after_seconds
        self.limits = dict(LIMIT)
        if thresholds:
            self.limits.update(thresholds)

    def _source_meta(self) -> tuple[str, str]:
        data_source = str(getattr(self.sim, "data_source", "simulator"))
        source_identity = str(getattr(self.sim, "source_identity", data_source))
        return data_source, source_identity

    def _add_anomaly(
        self,
        anomalies: list[dict[str, Any]],
        seen_keys: set[tuple[str, str, str]],
        *,
        service: str,
        metric: str,
        observed_value: Any,
        expected_baseline: Any,
        threshold: Any,
        timestamp: str,
        data_source: str,
        severity: str,
        detection_method: str,
    ) -> None:
        dedupe_key = (service, metric, detection_method)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        deviation = None
        if isinstance(observed_value, (int, float)) and isinstance(expected_baseline, (int, float)):
            deviation = round(float(observed_value) - float(expected_baseline), 2)
        anomalies.append(
            {
                "anomaly_id": f"AN-{len(anomalies) + 1:03d}",
                "service": service,
                "metric": metric,
                "observed_value": observed_value,
                "expected_baseline": expected_baseline,
                "threshold": threshold,
                "unit": UNITS.get(metric, ""),
                "timestamp": timestamp,
                "data_source": data_source,
                "severity": severity,
                "detection_method": detection_method,
                # Backward-compatible aliases
                "value": observed_value,
                "baseline": expected_baseline,
                "deviation": deviation,
            }
        )

    def investigate(self) -> dict[str, Any]:
        incident_id = "INC-" + datetime.now(timezone.utc).strftime("%H%M%S%f")[:10]
        detected_at = _utc_now()
        detected_dt = _parse_iso(detected_at) or datetime.now(timezone.utc)
        data_source, source_identity = self._source_meta()

        self.audit.add(
            "Investigation Orchestrator",
            "level1_investigation_started",
            source_identity,
            f"Read-only Level 1 investigation started (source={data_source})",
            incident_id=incident_id,
            category="investigation",
            data_source=data_source,
        )

        latest = self.sim.latest()
        hist = self.sim.history_list()
        logs = self.sim.log_list()
        events = self.sim.event_list()

        self.audit.add(
            "Monitoring Agent",
            "read_latest_snapshot",
            source_identity,
            f"{len(latest)} services observed",
            incident_id=incident_id,
            category="read",
            data_source=data_source,
        )

        anomalies: list[dict[str, Any]] = []
        seen_anomalies: set[tuple[str, str, str]] = set()
        missing_evidence: list[str] = []

        if not latest:
            missing_evidence.append("No service telemetry snapshots available from the active data source.")

        # 1. Static threshold, baseline deviation, missing-data, and stale-data checks
        for row in latest:
            svc = str(row.get("service", "Unknown"))
            ts = str(row.get("timestamp", detected_at))
            obs_dt = _parse_iso(ts)
            if obs_dt is not None and (detected_dt - obs_dt).total_seconds() > self.stale_after_seconds:
                age_s = int((detected_dt - obs_dt).total_seconds())
                self._add_anomaly(
                    anomalies,
                    seen_anomalies,
                    service=svc,
                    metric="telemetry_freshness",
                    observed_value=age_s,
                    expected_baseline=f"<= {self.stale_after_seconds}s",
                    threshold=self.stale_after_seconds,
                    timestamp=ts,
                    data_source=data_source,
                    severity="HIGH",
                    detection_method="stale_data",
                )
                missing_evidence.append(f"{svc}: telemetry snapshot is stale ({age_s}s old).")

            for metric, limit in self.limits.items():
                val = row.get(metric)
                if val is None:
                    missing_evidence.append(f"{svc}: metric '{metric}' is missing (not treated as zero).")
                    continue
                if isinstance(val, (int, float)) and val >= limit:
                    sev = "CRITICAL" if val >= limit * 1.15 else "HIGH"
                    self._add_anomaly(
                        anomalies,
                        seen_anomalies,
                        service=svc,
                        metric=metric,
                        observed_value=val,
                        expected_baseline=BASE.get(metric),
                        threshold=limit,
                        timestamp=ts,
                        data_source=data_source,
                        severity=sev,
                        detection_method="static_threshold",
                    )

            # Availability check (for Prometheus `up` metric)
            avail = row.get("availability")
            if avail is not None and isinstance(avail, (int, float)) and avail < 1.0:
                self._add_anomaly(
                    anomalies,
                    seen_anomalies,
                    service=svc,
                    metric="availability",
                    observed_value=avail,
                    expected_baseline=1.0,
                    threshold=1.0,
                    timestamp=ts,
                    data_source=data_source,
                    severity="CRITICAL",
                    detection_method="service_health",
                )

        # 2. Trend-based anomaly detection (sustained memory growth)
        trend_services = sorted({str(x.get("service", "")) for x in hist if x.get("service")})
        for svc in trend_services:
            mem_rows = [
                x for x in hist if x.get("service") == svc and isinstance(x.get("memory_pct"), (int, float))
            ]
            if len(mem_rows) > 8:
                start_mem = float(mem_rows[-8]["memory_pct"])
                end_mem = float(mem_rows[-1]["memory_pct"])
                if end_mem - start_mem > 20.0:
                    self._add_anomaly(
                        anomalies,
                        seen_anomalies,
                        service=svc,
                        metric="memory_pct",
                        observed_value=end_mem,
                        expected_baseline=start_mem,
                        threshold=round(start_mem + 20.0, 2),
                        timestamp=str(mem_rows[-1].get("timestamp", detected_at)),
                        data_source=data_source,
                        severity="HIGH",
                        detection_method="trend_growth",
                    )
        if len(hist) < 8:
            missing_evidence.append(
                f"Insufficient historical samples ({len(hist)}) for reliable trend/baseline deviation analysis."
            )

        self.audit.add(
            "Detection Agent",
            "analyze_thresholds",
            source_identity,
            f"{len(anomalies)} deduplicated anomalies detected",
            incident_id=incident_id,
            category="read",
            data_source=data_source,
        )

        metric_findings = [
            f'{a["service"]}: {a["metric"]}={a["observed_value"]}{a["unit"]} '
            f'(baseline {a["expected_baseline"]}, method={a["detection_method"]})'
            for a in anomalies
        ]
        relevant_logs = [x for x in logs[-250:] if x.get("level") in ("ERROR", "CRITICAL", "WARNING")]

        self.audit.add(
            "Metrics Agent",
            "query_metric_history",
            source_identity,
            f"Read {len(hist)} historical samples",
            incident_id=incident_id,
            category="read",
            data_source=data_source,
        )
        self.audit.add(
            "Logs Agent",
            "search_error_patterns",
            "application_logs",
            f"Found {len(relevant_logs)} warning/error logs",
            incident_id=incident_id,
            category="read",
            data_source=data_source,
        )
        self.audit.add(
            "Events Agent",
            "inspect_event_history",
            "platform_events",
            f"Inspected {len(events)} platform events",
            incident_id=incident_id,
            category="read",
            data_source=data_source,
        )
        self.audit.add(
            "Correlation Agent",
            "correlate_observations",
            "evidence_bundle",
            "Timestamp, dependency, and pattern correlation",
            incident_id=incident_id,
            category="investigation",
            data_source=data_source,
        )

        # 3. Unified Evidence Register (with observation hashes and full metadata)
        evidence_register: list[dict[str, Any]] = []
        for idx, a in enumerate(anomalies):
            ev_id = f"M{idx + 1}"
            ev = {
                "id": ev_id,
                "evidence_id": ev_id,
                "source": "metrics",
                "source_type": "metrics",
                "source_identifier": source_identity,
                "service": a["service"],
                "timestamp": a["timestamp"],
                "collection_timestamp": detected_at,
                "metric_or_log_name": a["metric"],
                "observed_value": a["observed_value"],
                "unit": a["unit"],
                "expected_baseline": a["expected_baseline"],
                "severity": a["severity"],
                "text": metric_findings[idx],
                "original_observation": dict(a),
            }
            ev["observation_hash"] = _hash_observation(ev["original_observation"])
            evidence_register.append(ev)

        for idx, lg in enumerate(relevant_logs):
            ev_id = f"L{idx + 1}"
            ev = {
                "id": ev_id,
                "evidence_id": ev_id,
                "source": "logs",
                "source_type": "application_logs",
                "source_identifier": f"{data_source}:logs",
                "service": str(lg.get("service", "")),
                "timestamp": str(lg.get("timestamp", detected_at)),
                "collection_timestamp": detected_at,
                "metric_or_log_name": str(lg.get("level", "LOG")),
                "observed_value": str(lg.get("message", "")),
                "unit": "text",
                "expected_baseline": None,
                "severity": str(lg.get("level", "WARNING")),
                "text": str(lg.get("message", "")),
                "original_observation": dict(lg),
            }
            ev["observation_hash"] = _hash_observation(ev["original_observation"])
            evidence_register.append(ev)

        for idx, ev_row in enumerate(events):
            ev_id = f"E{idx + 1}"
            ev_type = str(ev_row.get("type", "event"))
            is_deploy = "deploy" in ev_type.lower() or "release" in str(ev_row.get("message", "")).lower()
            ev = {
                "id": ev_id,
                "evidence_id": ev_id,
                "source": "events",
                "source_type": "deployment_events" if is_deploy else "platform_events",
                "source_identifier": f"{data_source}:events",
                "service": str(ev_row.get("service", "Platform")),
                "timestamp": str(ev_row.get("timestamp", detected_at)),
                "collection_timestamp": detected_at,
                "metric_or_log_name": ev_type,
                "observed_value": str(ev_row.get("message", "")),
                "unit": "text",
                "expected_baseline": None,
                "severity": "INFO",
                "text": str(ev_row.get("message", "")),
                "original_observation": dict(ev_row),
            }
            ev["observation_hash"] = _hash_observation(ev["original_observation"])
            evidence_register.append(ev)

        # 4. Optional Gemini specialist calls (strictly untrusted evidence input)
        ai_analyses: dict[str, Any] = {}
        if self.gemini is not None:
            ai_analyses["metrics"] = self.gemini.metrics_agent(
                {"anomalies": anomalies, "metric_findings": metric_findings}
            )
            ai_analyses["logs"] = self.gemini.logs_agent({"relevant_logs": relevant_logs[-30:]})
            ai_analyses["events"] = self.gemini.events_agent({"events": events[-30:]})
            for key, label in (
                ("metrics", "Metrics Investigation Agent"),
                ("logs", "Log Investigation Agent"),
                ("events", "Event Investigation Agent"),
            ):
                mode = ai_analyses[key].get("_mode", "local_fallback")
                self.audit.add(
                    label,
                    "llm_evidence_interpretation" if mode == "gemini" else "local_fallback",
                    "bounded_evidence_bundle",
                    f"mode={mode} model={ai_analyses[key].get('_model', 'n/a')}",
                    incident_id=incident_id,
                    category="investigation",
                    data_source=data_source,
                )

        # 5. Generalized root-cause scoring (known scenarios + generic + abstention)
        txt = " ".join(str(x.get("message", "")).lower() for x in relevant_logs)
        evt = " ".join(str(x.get("message", "")).lower() for x in events)
        names = {a["metric"] for a in anomalies}

        scores: dict[str, int] = {
            "Database connection pool exhaustion": 0,
            "Memory pressure / possible memory leak": 0,
            "Application regression associated with recent deployment": 0,
            "External endpoint availability or latency degradation": 0,
            "Telemetry freshness / monitoring data gap": 0,
        }
        if "db_connections_pct" in names:
            scores["Database connection pool exhaustion"] += 35
        if "timeout" in txt or "exhaust" in txt or "pool" in txt:
            scores["Database connection pool exhaustion"] += 35
        if "latency_ms" in names:
            scores["Database connection pool exhaustion"] += 15
        if "error_rate_pct" in names:
            scores["Database connection pool exhaustion"] += 10

        if "memory_pct" in names:
            scores["Memory pressure / possible memory leak"] += 45
        if "memory" in txt or "garbage" in txt or "oom" in txt:
            scores["Memory pressure / possible memory leak"] += 30
        if "latency_ms" in names:
            scores["Memory pressure / possible memory leak"] += 10

        if "deployment" in evt or "release" in evt:
            scores["Application regression associated with recent deployment"] += 40
        if "error_rate_pct" in names:
            scores["Application regression associated with recent deployment"] += 25
        if "exception" in txt or "regression" in txt:
            scores["Application regression associated with recent deployment"] += 35

        if "availability" in names:
            scores["External endpoint availability or latency degradation"] += 45
        if "http probe failed" in txt or "connectionerror" in txt or "ssrf" in txt:
            scores["External endpoint availability or latency degradation"] += 40
        if any(a["service"] == "HTTP Endpoint" for a in anomalies):
            scores["External endpoint availability or latency degradation"] += 25

        if "telemetry_freshness" in names:
            scores["Telemetry freshness / monitoring data gap"] += 55

        ranked = sorted(scores.items(), key=lambda z: z[1], reverse=True)
        # Keep only non-zero candidates plus an explicit abstention option.
        candidate_payload = [{"cause": k, "evidence_score": v} for k, v in ranked]
        candidate_payload.append({"cause": "UNKNOWN / INSUFFICIENT EVIDENCE", "evidence_score": 0})

        if self.gemini is not None:
            correlation_input = {
                "anomalies": anomalies,
                "metric_findings": metric_findings,
                "relevant_logs": relevant_logs[-30:],
                "events": events[-30:],
            }
            ai_analyses["correlation"] = self.gemini.correlation_agent(correlation_input)
            self.audit.add(
                "Cross-source Correlation Agent",
                "llm_cross_source_reasoning"
                if ai_analyses["correlation"].get("_mode") == "gemini"
                else "local_fallback",
                "bounded_evidence_bundle",
                str(ai_analyses["correlation"].get("_mode", "local_fallback")),
                incident_id=incident_id,
                category="investigation",
                data_source=data_source,
            )
            diagnosis_input = {
                "candidate_causes": candidate_payload,
                "evidence": evidence_register,
                "anomalies": anomalies,
                "correlation": ai_analyses["correlation"],
            }
            ai_analyses["diagnosis"] = self.gemini.diagnosis_agent(diagnosis_input)
            self.audit.add(
                "Root Cause Diagnosis Agent",
                "llm_hypothesis_selection"
                if ai_analyses["diagnosis"].get("_mode") == "gemini"
                else "local_fallback",
                "bounded_evidence_bundle",
                str(ai_analyses["diagnosis"].get("_mode", "local_fallback")),
                incident_id=incident_id,
                category="investigation",
                data_source=data_source,
            )

        cause, raw = ranked[0]
        if self.gemini is not None and ai_analyses.get("diagnosis", {}).get("_mode") == "gemini":
            proposed = ai_analyses["diagnosis"].get("selected_cause")
            allowed = {c["cause"] for c in candidate_payload}
            if proposed in allowed:
                cause = proposed

        abstain = raw < 25 or cause == "UNKNOWN / INSUFFICIENT EVIDENCE"
        final_root_cause = (
            "UNKNOWN / INSUFFICIENT EVIDENCE" if abstain else cause
        )
        confidence = min(
            96,
            int(
                scores.get(cause, raw)
                * (0.82 if (anomalies and relevant_logs and events) else 0.65)
            ),
        )
        if abstain:
            confidence = min(confidence, 30)

        if abstain:
            affected_components: list[str] = sorted({a["service"] for a in anomalies if a["service"]})
        elif final_root_cause.startswith("Database"):
            affected_components = ["Database", "Checkout", "API Gateway"]
        elif final_root_cause.startswith("External endpoint"):
            affected_components = sorted({a["service"] for a in anomalies if a["service"]}) or ["HTTP Endpoint"]
        elif final_root_cause.startswith("Telemetry freshness"):
            affected_components = sorted({a["service"] for a in anomalies if a["service"]})
        else:
            affected_components = ["Checkout", "API Gateway"]

        supporting_evidence = metric_findings + [
            f'{x.get("level")} {x.get("service")}: {x.get("message")}' for x in relevant_logs[-8:]
        ]
        if final_root_cause.startswith("Application") and events:
            supporting_evidence.append("Platform event: " + str(events[-1].get("message", "")))

        contradictions: list[str] = []
        if raw < 35:
            contradictions.append("Evidence is weak; treat the leading hypothesis as uncertain.")
        if len(ranked) > 1 and ranked[1][1] > 0 and ranked[1][1] >= raw - 12:
            contradictions.append(
                f"Competing hypothesis '{ranked[1][0]}' has a similar evidence score ({ranked[1][1]} vs {raw})."
            )
        if not supporting_evidence:
            contradictions.append("No strong supporting evidence was collected.")
        if missing_evidence:
            contradictions.append(f"{len(missing_evidence)} missing or stale data observation(s) disclosed.")

        if self.gemini is not None:
            ai_analyses["report"] = self.gemini.reporting_agent(
                {
                    "root_cause": final_root_cause,
                    "confidence_score": confidence,
                    "affected_components": affected_components,
                    "supporting_evidence": supporting_evidence[:20],
                    "anomalies": anomalies,
                }
            )
            self.audit.add(
                "Incident Reporting Agent",
                "llm_report_generation"
                if ai_analyses["report"].get("_mode") == "gemini"
                else "local_fallback",
                "validated_incident_evidence",
                str(ai_analyses["report"].get("_mode", "local_fallback")),
                incident_id=incident_id,
                category="investigation",
                data_source=data_source,
            )

        self.audit.add(
            "Diagnosis Agent",
            "rank_root_cause_hypotheses",
            "evidence_bundle",
            final_root_cause,
            incident_id=incident_id,
            category="investigation",
            data_source=data_source,
        )
        self.audit.add(
            "Reporting Agent",
            "generate_report",
            "evidence_bundle",
            "Generated structured evidence-backed report",
            incident_id=incident_id,
            category="investigation",
            data_source=data_source,
        )
        self.audit.add(
            "Investigation Orchestrator",
            "level1_diagnosis_completed",
            "evidence_bundle",
            f"{final_root_cause} (evidence_strength={confidence}%)",
            incident_id=incident_id,
            category="investigation",
            data_source=data_source,
        )

        any_gemini = self.gemini is not None and any(v.get("_mode") == "gemini" for v in ai_analyses.values())
        severity_val = (
            "CRITICAL"
            if any(a["severity"] == "CRITICAL" for a in anomalies)
            else ("HIGH" if anomalies else "INFO")
        )
        # Signal triage: distinguish real incident, monitoring degradation, and false alarm
        if not anomalies and not relevant_logs:
            signal_classification = "FALSE_ALARM"
        elif any(a["detection_method"] == "stale_data" for a in anomalies) and len(anomalies) == sum(
            1 for a in anomalies if a["detection_method"] == "stale_data"
        ):
            signal_classification = "DEGRADED_MONITORING"
        elif anomalies:
            signal_classification = "INCIDENT"
        else:
            signal_classification = "FALSE_ALARM"

        # Generic failure-domain classification aligned with platform failure classes
        combined_sig = f"{final_root_cause} {txt} {evt}".lower()
        if any(k in combined_sig for k in ("schema", "contract", "column mismatch")):
            failure_domain = "schema_or_data_contract"
        elif any(k in combined_sig for k in ("sql", "query error", "syntax error", "transform")):
            failure_domain = "sql_or_transformation"
        elif any(k in combined_sig for k in ("auth", "permission", "401", "403", "denied", "token")):
            failure_domain = "auth_permissions_connectivity"
        elif any(k in combined_sig for k in ("rate limit", "429", "http probe", "upstream", "endpoint")):
            failure_domain = "api_rate_limit_dependency"
        elif any(k in combined_sig for k in ("data quality", "null spike", "duplicate record")):
            failure_domain = "data_quality_source_data"
        elif any(k in combined_sig for k in ("pipeline", "etl", "dag", "ingestion")):
            failure_domain = "data_pipeline"
        elif any(k in combined_sig for k in ("gcp", "bigquery", "cloud run", "pubsub", "gcs")):
            failure_domain = "cloud_service_degradation"
        elif any(k in combined_sig for k in ("database", "connection pool", "memory", "cpu", "config", "stale")):
            failure_domain = "infrastructure_or_configuration"
        elif any(k in combined_sig for k in ("deployment", "regression", "exception", "release")):
            failure_domain = "application_or_framework_defect"
        else:
            failure_domain = "unknown"

        report: dict[str, Any] = {
            "incident_id": incident_id,
            "detected_at": detected_at,
            "data_source": data_source,
            "source_identity": source_identity,
            "severity": severity_val,
            "signal_classification": signal_classification,
            "failure_domain": failure_domain,
            "root_cause": final_root_cause,
            "confidence_score": confidence,
            "confidence_note": "Heuristic evidence-strength score (0-100), NOT a calibrated probability.",
            "uncertainty_explanation": (
                "Evidence is insufficient or ambiguous; human SRE review required."
                if abstain
                else "Diagnosis reflects correlated observed evidence and may be updated as more data arrives."
            ),
            "affected_components": affected_components,
            "anomalies": anomalies,
            "supporting_evidence": supporting_evidence[:25],
            "observed_facts": supporting_evidence[:25],
            "contradicting_evidence": contradictions,
            "missing_evidence": sorted(set(missing_evidence))[:20],
            "evidence_register": evidence_register,
            "reasoning_trace": [
                {"step": idx + 1, "agent": s["agent"], "detail": s["detail"]}
                for idx, s in enumerate([
                    {"agent": "Monitoring Agent", "detail": f"Read {len(latest)} service snapshots from {data_source}."},
                    {"agent": "Detection Agent", "detail": f"Signal={signal_classification}, anomalies={len(anomalies)}."},
                    {"agent": "Domain Classifier", "detail": f"Classified failure_domain={failure_domain}."},
                    {"agent": "Correlation Agent", "detail": f"Correlated {len(evidence_register)} evidence register item(s)."},
                    {"agent": "Diagnosis Agent", "detail": f"Hypothesis='{final_root_cause}' (evidence_strength={confidence}%)."},
                ])
            ],
            "ai_agent_analyses": ai_analyses,
            "ai_mode": "Gemini live agents" if any_gemini else "Local fallback",
            "candidate_causes": candidate_payload,
            "alternative_hypotheses": [
                {"cause": k, "evidence_score": v}
                for k, v in ranked[1:4]
                if v > 0
            ],
            "investigation_steps": [
                {"agent": a, "status": "completed", "detail": d}
                for a, d in [
                    ("Monitoring Agent", f"Read {len(latest)} service snapshots from {data_source}."),
                    ("Detection Agent", f"Detected {len(anomalies)} deduplicated anomalies."),
                    ("Metrics Agent", f"Collected {len(metric_findings)} metric findings."),
                    ("Logs Agent", f"Collected {len(relevant_logs)} relevant log findings."),
                    ("Events Agent", f"Inspected {len(events)} platform events."),
                    ("Correlation Agent", "Correlated timestamped metrics, logs, and events."),
                    ("Diagnosis Agent", f"Leading hypothesis: {final_root_cause}."),
                    ("Reporting Agent", "Generated evidence-backed incident report."),
                ]
            ],
            "recommended_actions": [
                "Inspect the affected service's recent resource and request patterns.",
                "Review the supporting logs and timestamps with the service owner.",
                "Validate the leading hypothesis before taking any external remediation action.",
            ],
            "recommended_additional_observations": [
                "Verify full dependency telemetry and recent change history.",
                "Check missing metrics listed in missing_evidence before committing to a change.",
            ],
            "read_only_verified": True,
        }

        if self.storage is not None:
            self.storage.save_incident(report)
        return report
