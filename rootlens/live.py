"""Read-only live telemetry collector for RootLens AI.

Collects:
- Real local host CPU and memory metrics via psutil.
- Real HTTP probe latency, status code, and rolling error rate for a user-configured URL.

Strictly read-only: performs HTTP GET health probes and local OS reads only.
Never mutates external services, local configuration, or infrastructure.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import threading
import time
from urllib.parse import urlparse

import psutil
import requests

DEFAULT_PROBE_URL = "https://www.githubstatus.com/api/v2/status.json"
LIVE_SERVICES = ["Local Host", "HTTP Endpoint"]


def _validate_probe_url(url: str) -> str:
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Probe URL must start with http:// or https:// and include a hostname.")
    return cleaned


class LiveTelemetry:
    """Drop-in read-only live data source compatible with RootLens."""

    def __init__(self, probe_url: str = DEFAULT_PROBE_URL, timeout_s: float = 4.0) -> None:
        self.history: deque[dict] = deque(maxlen=1200)
        self.logs: deque[dict] = deque(maxlen=1200)
        self.events: deque[dict] = deque(maxlen=300)
        self._probe_outcomes: deque[tuple[float, bool]] = deque(maxlen=20)
        self.lock = threading.RLock()
        self.timeout_s = timeout_s
        self.tick = 0
        self.probe_url = _validate_probe_url(probe_url)
        self._last_probe_ok: bool | None = None
        self.last_probe: dict = {}

        # Prime psutil cpu_percent so the next reading is meaningful (non-blocking).
        psutil.cpu_percent(interval=None)
        self.events.append(
            {
                "timestamp": self.now(),
                "service": "Platform",
                "type": "live_source_started",
                "message": f"Live read-only telemetry started (psutil + HTTP probe to {self.probe_url})",
            }
        )
        self.generate()

    def now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def set_probe_url(self, url: str) -> None:
        validated = _validate_probe_url(url)
        with self.lock:
            if validated != self.probe_url:
                self.probe_url = validated
                self._probe_outcomes.clear()
                self._last_probe_ok = None
                self.events.append(
                    {
                        "timestamp": self.now(),
                        "service": "Platform",
                        "type": "probe_target_updated",
                        "message": f"HTTP probe target updated to {validated}",
                    }
                )
                self.logs.append(
                    {
                        "timestamp": self.now(),
                        "service": "HTTP Endpoint",
                        "level": "INFO",
                        "message": f"Switched live HTTP probe target to {validated}",
                    }
                )

    def reset(self) -> None:
        with self.lock:
            self.history.clear()
            self.logs.clear()
            self.events.clear()
            self._probe_outcomes.clear()
            self._last_probe_ok = None
            self.tick = 0
            self.events.append(
                {
                    "timestamp": self.now(),
                    "service": "Platform",
                    "type": "reset",
                    "message": "Live telemetry history cleared",
                }
            )
        self.generate()

    def _probe_endpoint(self) -> dict:
        url = self.probe_url
        start = time.perf_counter()
        status_code: int | None = None
        error_msg = ""
        ok = False
        try:
            resp = requests.get(
                url,
                timeout=self.timeout_s,
                headers={"User-Agent": "RootLensAI/2.0 (Read-Only Monitor)"},
                allow_redirects=True,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            status_code = resp.status_code
            ok = 200 <= status_code < 400
            if not ok:
                error_msg = f"HTTP {status_code} {resp.reason}".strip()
        except requests.RequestException as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            error_msg = f"{type(exc).__name__}: {exc}"

        return {
            "url": url,
            "ok": ok,
            "status_code": status_code,
            "latency_ms": round(elapsed_ms, 2),
            "error": error_msg,
        }

    def generate(self) -> None:
        now_ts = self.now()
        now_mono = time.monotonic()

        cpu_pct = round(float(psutil.cpu_percent(interval=None)), 2)
        mem_pct = round(float(psutil.virtual_memory().percent), 2)
        probe = self._probe_endpoint()

        with self.lock:
            self.tick += 1
            self._probe_outcomes.append((now_mono, bool(probe["ok"])))
            total = len(self._probe_outcomes)
            failures = sum(1 for _, ok in self._probe_outcomes if not ok)
            error_rate_pct = round((failures / total) * 100.0, 2) if total else 0.0

            if total >= 2:
                window_s = max(self._probe_outcomes[-1][0] - self._probe_outcomes[0][0], 0.5)
                rps = round((total - 1) / window_s, 2)
            else:
                rps = 0.0

            host_healthy = cpu_pct < 85.0 and mem_pct < 85.0
            endpoint_healthy = bool(probe["ok"]) and probe["latency_ms"] < 700.0

            # Real local host metrics (network latency / DB pool are not host CPU/RAM metrics).
            self.history.append(
                {
                    "timestamp": now_ts,
                    "service": "Local Host",
                    "cpu_pct": cpu_pct,
                    "memory_pct": mem_pct,
                    "latency_ms": 0.0,
                    "error_rate_pct": 0.0,
                    "db_connections_pct": 0.0,
                    "requests_per_sec": 0.0,
                    "healthy": host_healthy,
                }
            )
            # Real HTTP probe metrics (remote CPU/RAM/DB pool are not exposed by HTTP probes).
            self.history.append(
                {
                    "timestamp": now_ts,
                    "service": "HTTP Endpoint",
                    "cpu_pct": 0.0,
                    "memory_pct": 0.0,
                    "latency_ms": probe["latency_ms"],
                    "error_rate_pct": error_rate_pct,
                    "db_connections_pct": 0.0,
                    "requests_per_sec": rps,
                    "healthy": endpoint_healthy,
                }
            )

            self.last_probe = {
                **probe,
                "timestamp": now_ts,
                "error_rate_pct": error_rate_pct,
            }

            # Emit real logs/events for host pressure
            if cpu_pct >= 85.0:
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "Local Host",
                        "level": "WARNING",
                        "message": f"High local CPU utilization detected: {cpu_pct:.1f}%",
                    }
                )
            if mem_pct >= 85.0:
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "Local Host",
                        "level": "WARNING",
                        "message": f"Memory pressure detected on local host: {mem_pct:.1f}% used",
                    }
                )

            # Emit real logs/events for HTTP probe outcome
            if not probe["ok"]:
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "HTTP Endpoint",
                        "level": "ERROR",
                        "message": f"HTTP probe failed for {probe['url']} ({probe['error']}) in {probe['latency_ms']:.0f} ms",
                    }
                )
                if self._last_probe_ok is not False:
                    self.events.append(
                        {
                            "timestamp": now_ts,
                            "service": "HTTP Endpoint",
                            "type": "probe_error",
                            "message": f"Endpoint became unhealthy: {probe['error']}",
                        }
                    )
            elif probe["latency_ms"] >= 700.0:
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "HTTP Endpoint",
                        "level": "WARNING",
                        "message": f"Elevated HTTP latency for {probe['url']}: {probe['latency_ms']:.0f} ms (HTTP {probe['status_code']})",
                    }
                )
            else:
                if self._last_probe_ok is False:
                    self.events.append(
                        {
                            "timestamp": now_ts,
                            "service": "HTTP Endpoint",
                            "type": "probe_recovered",
                            "message": f"Endpoint recovered: HTTP {probe['status_code']} in {probe['latency_ms']:.0f} ms",
                        }
                    )
                self.logs.append(
                    {
                        "timestamp": now_ts,
                        "service": "HTTP Endpoint",
                        "level": "INFO",
                        "message": f"HTTP {probe['status_code']} OK from {probe['url']} in {probe['latency_ms']:.0f} ms",
                    }
                )

            self._last_probe_ok = bool(probe["ok"])

    def latest(self) -> list[dict]:
        with self.lock:
            out: dict[str, dict] = {}
            for row in reversed(self.history):
                if row["service"] not in out:
                    out[row["service"]] = dict(row)
            return list(out.values())

    def status(self) -> dict:
        with self.lock:
            return {
                "scenario": "live",
                "scenario_name": "Live telemetry (psutil + HTTP probe)",
                "tick": self.tick,
                "probe_url": self.probe_url,
                "last_probe": dict(self.last_probe),
            }

    def history_list(self) -> list[dict]:
        with self.lock:
            return list(self.history)

    def log_list(self) -> list[dict]:
        with self.lock:
            return list(self.logs)

    def event_list(self) -> list[dict]:
        with self.lock:
            return list(self.events)
