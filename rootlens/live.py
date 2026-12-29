"""Read-only live telemetry collector for RootLens AI with SSRF defenses.

Collects:
- Real local host CPU and memory metrics via psutil.
- Real HTTP GET probe latency, status code, and rolling error rate for a
  validated, non-internal public URL.

Security controls:
- Strict http/https scheme validation (rejects credentials in URL).
- Optional destination host allowlist (LIVE_PROBE_ALLOWLIST env var).
- Blocks loopback, private (RFC1918), link-local, multicast, reserved,
  unspecified, and cloud metadata IPs/hostnames.
- DNS resolution validation before every request and every redirect hop.
- Manual redirect validation (allow_redirects=False, max 3 hops).
- Bounded request timeout and response-size limit (64 KiB).
- Secret/credential redaction in logs, events, and errors.

Strictly read-only: performs HTTP GET health probes and local OS reads only.
Never mutates external services, local configuration, or infrastructure.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import ipaddress
import os
import socket
import threading
import time
from urllib.parse import urljoin, urlparse

import psutil
import requests

from rootlens.gemini_agents import redact_secret

DEFAULT_PROBE_URL = "https://www.githubstatus.com/api/v2/status.json"
LIVE_SERVICES = ["Local Host", "HTTP Endpoint"]
MAX_RESPONSE_BYTES = 64 * 1024
MAX_REDIRECTS = 3

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "169.254.169.254",
    "fd00:ec2::254",
}

METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
NAT64_WELL_KNOWN_PREFIX = ipaddress.ip_network("64:ff9b::/96")


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_disallowed_ip(ip_obj.ipv4_mapped)
    # Handle NAT64 well-known prefix (RFC 6052: 64:ff9b::/96) by validating the embedded IPv4
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in NAT64_WELL_KNOWN_PREFIX:
        embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        return _is_disallowed_ip(embedded_v4)
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    for net in METADATA_NETWORKS:
        if ip_obj in net:
            return True
    return False


def _load_allowlist() -> set[str]:
    raw = os.getenv("LIVE_PROBE_ALLOWLIST", "").strip()
    if not raw:
        return set()
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _sanitize_url_for_display(url: str) -> str:
    """Strip query secrets/userinfo when logging URLs."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or ""
    return redact_secret(f"{parsed.scheme}://{host}{port}{path}")


def validate_probe_url(
    url: str,
    *,
    resolve_dns: bool = True,
    allowlist: set[str] | None = None,
) -> str:
    """Validate an HTTP probe URL against SSRF and internal-network access risks."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Probe URL must not be empty.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("SSRF blocked: probe URL must use http:// or https://.")
    if parsed.username or parsed.password:
        raise ValueError("SSRF blocked: embedded credentials in probe URL are not allowed.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("SSRF blocked: probe URL must include a valid hostname.")
    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".internal"):
        raise ValueError(f"SSRF blocked: destination host '{host}' is not allowed.")

    effective_allowlist = allowlist if allowlist is not None else _load_allowlist()
    if effective_allowlist and host not in effective_allowlist:
        raise ValueError(
            f"SSRF blocked: destination host '{host}' is not in LIVE_PROBE_ALLOWLIST."
        )

    # Direct IP literal check
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_disallowed_ip(literal_ip):
            raise ValueError(f"SSRF blocked: IP address '{host}' is private, loopback, or reserved.")
        return cleaned

    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"DNS resolution failed for host '{host}': {redact_secret(str(exc))}")
        if not infos:
            raise ValueError(f"DNS resolution returned no addresses for host '{host}'.")
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_disallowed_ip(ip_obj):
                raise ValueError(
                    f"SSRF blocked: host '{host}' resolved to disallowed IP '{ip_str}'."
                )

    return cleaned


class LiveTelemetry:
    """Drop-in read-only live data source compatible with RootLens."""

    data_source: str = "live"

    def __init__(
        self,
        probe_url: str = DEFAULT_PROBE_URL,
        timeout_s: float = 4.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        probe_on_init: bool = True,
    ) -> None:
        self.history: deque[dict] = deque(maxlen=1200)
        self.logs: deque[dict] = deque(maxlen=1200)
        self.events: deque[dict] = deque(maxlen=300)
        self._probe_outcomes: deque[tuple[float, bool]] = deque(maxlen=20)
        self.lock = threading.RLock()
        self.timeout_s = max(0.5, min(float(timeout_s), 15.0))
        self.max_response_bytes = max(1024, min(int(max_response_bytes), 1024 * 1024))
        self.tick = 0
        self.probe_url = validate_probe_url(probe_url, resolve_dns=probe_on_init)
        self._last_probe_ok: bool | None = None
        self.last_probe: dict = {}

        # Prime psutil cpu_percent so the next reading is meaningful (non-blocking).
        psutil.cpu_percent(interval=None)
        self.events.append(
            {
                "timestamp": self.now(),
                "service": "Platform",
                "type": "live_source_started",
                "message": (
                    "Live read-only telemetry started (psutil + SSRF-hardened HTTP GET probe to "
                    f"{_sanitize_url_for_display(self.probe_url)})"
                ),
            }
        )
        if probe_on_init:
            self.generate()

    @property
    def source_identity(self) -> str:
        return f"live:{_sanitize_url_for_display(self.probe_url)}"

    def now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def set_probe_url(self, url: str) -> None:
        validated = validate_probe_url(url, resolve_dns=True)
        with self.lock:
            if validated != self.probe_url:
                self.probe_url = validated
                self._probe_outcomes.clear()
                self._last_probe_ok = None
                safe_url = _sanitize_url_for_display(validated)
                self.events.append(
                    {
                        "timestamp": self.now(),
                        "service": "Platform",
                        "type": "probe_target_updated",
                        "message": f"HTTP probe target updated to {safe_url}",
                    }
                )
                self.logs.append(
                    {
                        "timestamp": self.now(),
                        "service": "HTTP Endpoint",
                        "level": "INFO",
                        "message": f"Switched live HTTP probe target to {safe_url}",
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

    def _safe_get(self, url: str) -> tuple[int, str, int]:
        """Perform an SSRF-validated GET with manual redirect checks and size cap."""
        current_url = url
        for hop in range(MAX_REDIRECTS + 1):
            validate_probe_url(current_url, resolve_dns=True)
            with requests.get(
                current_url,
                timeout=self.timeout_s,
                headers={"User-Agent": "RootLensAI/2.0 (Read-Only Monitor)"},
                allow_redirects=False,
                stream=True,
            ) as resp:
                status_code = resp.status_code
                reason = resp.reason or ""
                if status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location")
                    if not location:
                        return status_code, "Redirect missing Location header", 0
                    if hop >= MAX_REDIRECTS:
                        raise ValueError(f"SSRF blocked: exceeded max redirect limit ({MAX_REDIRECTS}).")
                    next_url = urljoin(current_url, location)
                    validate_probe_url(next_url, resolve_dns=True)
                    current_url = next_url
                    continue

                bytes_read = 0
                for chunk in resp.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    bytes_read += len(chunk)
                    if bytes_read > self.max_response_bytes:
                        raise ValueError(
                            f"Response exceeded safety cap ({self.max_response_bytes} bytes)."
                        )
                return status_code, reason, bytes_read
        raise ValueError("Exceeded maximum redirects.")

    def _probe_endpoint(self) -> dict:
        url = self.probe_url
        safe_url = _sanitize_url_for_display(url)
        start = time.perf_counter()
        status_code: int | None = None
        error_msg = ""
        bytes_read = 0
        ok = False
        try:
            status_code, reason, bytes_read = self._safe_get(url)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            ok = 200 <= status_code < 400
            if not ok:
                error_msg = f"HTTP {status_code} {reason}".strip()
        except ValueError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            error_msg = redact_secret(str(exc))
        except requests.RequestException as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            error_msg = redact_secret(f"{type(exc).__name__}: {exc}")

        return {
            "url": safe_url,
            "ok": ok,
            "status_code": status_code,
            "latency_ms": round(elapsed_ms, 2),
            "bytes_read": bytes_read,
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

            # Missing/inapplicable metrics are explicitly None (never fabricated as 0).
            self.history.append(
                {
                    "timestamp": now_ts,
                    "service": "Local Host",
                    "cpu_pct": cpu_pct,
                    "memory_pct": mem_pct,
                    "latency_ms": None,
                    "error_rate_pct": None,
                    "db_connections_pct": None,
                    "requests_per_sec": None,
                    "healthy": host_healthy,
                    "data_source": "live",
                    "source_identity": "live:psutil",
                }
            )
            self.history.append(
                {
                    "timestamp": now_ts,
                    "service": "HTTP Endpoint",
                    "cpu_pct": None,
                    "memory_pct": None,
                    "latency_ms": probe["latency_ms"],
                    "error_rate_pct": error_rate_pct,
                    "db_connections_pct": None,
                    "requests_per_sec": rps,
                    "healthy": endpoint_healthy,
                    "data_source": "live",
                    "source_identity": self.source_identity,
                }
            )

            self.last_probe = {
                **probe,
                "timestamp": now_ts,
                "error_rate_pct": error_rate_pct,
            }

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
                "scenario_name": "Live telemetry (psutil + SSRF-hardened HTTP probe)",
                "data_source": "live",
                "source_identity": self.source_identity,
                "tick": self.tick,
                "probe_url": _sanitize_url_for_display(self.probe_url),
                "last_probe": dict(self.last_probe),
                "available": True,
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
