"""Read-only Prometheus HTTP API data source for RootLens AI.

Uses GET requests only against the configured PROMETHEUS_URL.
Environment configuration:
- PROMETHEUS_URL=
- PROMETHEUS_TIMEOUT=5
- PROMETHEUS_VERIFY_TLS=true

Safety & honesty guarantees:
- Never hardcodes production endpoints.
- Never silently substitutes simulated telemetry when Prometheus is unavailable.
- Never treats missing metrics as zero (preserved as None).
- Records query timestamps and source identity on every observation.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import os
import threading
from typing import Any

import requests

from rootlens.gemini_agents import redact_secret

DEFAULT_PROMQL_QUERIES: dict[str, str] = {
    "cpu_pct": '100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)',
    "memory_pct": '(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100',
    "latency_ms": 'histogram_quantile(0.95, sum by (le, job) (rate(http_request_duration_seconds_bucket[5m]))) * 1000',
    "error_rate_pct": '(sum by (job) (rate(http_requests_total{status=~"5.."}[5m])) / sum by (job) (rate(http_requests_total[5m]))) * 100',
    "requests_per_sec": 'sum by (job) (rate(http_requests_total[5m]))',
    "db_connections_pct": '(pg_stat_activity_count / pg_settings_max_connections) * 100',
    "availability": 'up',
}


class PrometheusSource:
    """Read-only Prometheus HTTP GET adapter compatible with RootLens."""

    data_source: str = "prometheus"

    def __init__(
        self,
        url: str | None = None,
        timeout_s: float | None = None,
        verify_tls: bool | None = None,
        queries: dict[str, str] | None = None,
    ) -> None:
        raw_url = url if url is not None else os.getenv("PROMETHEUS_URL", "")
        self.url = raw_url.strip().rstrip("/")
        raw_timeout = timeout_s if timeout_s is not None else float(os.getenv("PROMETHEUS_TIMEOUT", "5"))
        self.timeout_s = max(0.5, min(float(raw_timeout), 30.0))
        if verify_tls is None:
            env_tls = os.getenv("PROMETHEUS_VERIFY_TLS", "true").strip().lower()
            self.verify_tls = env_tls not in ("0", "false", "no")
        else:
            self.verify_tls = bool(verify_tls)
        self.queries = dict(queries or DEFAULT_PROMQL_QUERIES)

        self.history: deque[dict[str, Any]] = deque(maxlen=1200)
        self.logs: deque[dict[str, Any]] = deque(maxlen=1200)
        self.events: deque[dict[str, Any]] = deque(maxlen=300)
        self.lock = threading.RLock()
        self.tick = 0
        self.available = False
        self.last_error = ""
        self.last_query_at: str | None = None
        self.missing_metrics: list[str] = []

        if not self.url:
            self.last_error = "PROMETHEUS_URL is not configured."
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Prometheus",
                    "type": "source_unconfigured",
                    "message": "Prometheus live monitoring unavailable: PROMETHEUS_URL is not configured.",
                }
            )
        else:
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Prometheus",
                    "type": "source_configured",
                    "message": f"Prometheus read-only source configured (verify_tls={self.verify_tls})",
                }
            )

    @property
    def source_identity(self) -> str:
        return f"prometheus:{self.url}" if self.url else "prometheus:unconfigured"

    def now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def configure(self, url: str, timeout_s: float | None = None, verify_tls: bool | None = None) -> None:
        with self.lock:
            self.url = (url or "").strip().rstrip("/")
            if timeout_s is not None:
                self.timeout_s = max(0.5, min(float(timeout_s), 30.0))
            if verify_tls is not None:
                self.verify_tls = bool(verify_tls)
            self.available = False
            self.last_error = "" if self.url else "PROMETHEUS_URL is not configured."
            self.missing_metrics = []
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Prometheus",
                    "type": "source_reconfigured",
                    "message": (
                        f"Prometheus target updated (configured={bool(self.url)}, verify_tls={self.verify_tls})"
                    ),
                }
            )

    def reset(self) -> None:
        with self.lock:
            self.history.clear()
            self.logs.clear()
            self.events.clear()
            self.missing_metrics = []
            self.tick = 0
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Prometheus",
                    "type": "reset",
                    "message": "Prometheus observation buffer cleared",
                }
            )

    def _instant_query(self, promql: str) -> list[dict[str, Any]]:
        endpoint = f"{self.url}/api/v1/query"
        resp = requests.get(
            endpoint,
            params={"query": promql},
            timeout=self.timeout_s,
            verify=self.verify_tls,
            headers={"User-Agent": "RootLensAI/2.0 (Read-Only Prometheus Client)"},
        )
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("status") != "success":
            raise ValueError(f"Prometheus query failed: {payload.get('error', 'unknown error')}")
        return payload.get("data", {}).get("result", [])

    def generate(self) -> None:
        now_ts = self.now()
        with self.lock:
            self.last_query_at = now_ts
            self.tick += 1
            if not self.url:
                self.available = False
                self.last_error = "PROMETHEUS_URL is not configured."
                return

        per_service: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        any_success = False
        first_error = ""

        for metric_name, promql in self.queries.items():
            try:
                results = self._instant_query(promql)
                any_success = True
                if not results:
                    missing.append(metric_name)
                    continue
                for sample in results:
                    metric_labels = sample.get("metric", {})
                    svc = str(
                        metric_labels.get("service")
                        or metric_labels.get("job")
                        or metric_labels.get("instance")
                        or "prometheus-target"
                    )
                    value_pair = sample.get("value")
                    if not isinstance(value_pair, list) or len(value_pair) < 2:
                        continue
                    obs_epoch = float(value_pair[0])
                    obs_val = float(value_pair[1])
                    obs_ts = datetime.fromtimestamp(obs_epoch, tz=timezone.utc).isoformat(timespec="seconds")
                    entry = per_service.setdefault(
                        svc,
                        {
                            "timestamp": obs_ts,
                            "collection_timestamp": now_ts,
                            "service": svc,
                            "cpu_pct": None,
                            "memory_pct": None,
                            "latency_ms": None,
                            "error_rate_pct": None,
                            "db_connections_pct": None,
                            "requests_per_sec": None,
                            "availability": None,
                            "healthy": True,
                            "data_source": "prometheus",
                            "source_identity": self.source_identity,
                        },
                    )
                    entry[metric_name] = round(obs_val, 3)
            except (requests.RequestException, ValueError, TypeError) as exc:
                if not first_error:
                    first_error = redact_secret(f"{type(exc).__name__}: {exc}")
                missing.append(metric_name)

        with self.lock:
            if not any_success:
                self.available = False
                self.last_error = first_error or "Prometheus server unreachable."
                self.missing_metrics = sorted(set(missing))
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "Prometheus",
                        "level": "ERROR",
                        "message": f"Prometheus unavailable: {self.last_error}",
                    }
                )
                return

            self.available = True
            self.last_error = ""
            self.missing_metrics = sorted(set(missing))
            for svc, row in per_service.items():
                avail = row.get("availability")
                err = row.get("error_rate_pct")
                cpu = row.get("cpu_pct")
                mem = row.get("memory_pct")
                lat = row.get("latency_ms")
                row["healthy"] = not (
                    (avail is not None and avail < 1.0)
                    or (err is not None and err >= 8.0)
                    or (cpu is not None and cpu >= 85.0)
                    or (mem is not None and mem >= 85.0)
                    or (lat is not None and lat >= 700.0)
                )
                self.history.append(row)

            if self.missing_metrics:
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "Prometheus",
                        "level": "WARNING",
                        "message": (
                            f"Prometheus returned partial data; missing metrics: {', '.join(self.missing_metrics)}"
                        ),
                    }
                )

    def latest(self) -> list[dict[str, Any]]:
        with self.lock:
            out: dict[str, dict[str, Any]] = {}
            for row in reversed(self.history):
                if row["service"] not in out:
                    out[row["service"]] = dict(row)
            return list(out.values())

    def status(self) -> dict[str, Any]:
        with self.lock:
            return {
                "scenario": "prometheus",
                "scenario_name": "Prometheus live monitoring (read-only HTTP GET)",
                "data_source": "prometheus",
                "source_identity": self.source_identity,
                "configured": bool(self.url),
                "available": self.available,
                "last_error": self.last_error,
                "last_query_at": self.last_query_at,
                "missing_metrics": list(self.missing_metrics),
                "verify_tls": self.verify_tls,
                "timeout_s": self.timeout_s,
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
