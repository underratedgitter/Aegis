"""Telemetry collection from Prometheus, Loki, and local logs."""

from __future__ import annotations

import base64
import json
import logging
import math
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from aegis.breaker import CircuitBreaker
from aegis.errors import error_summary, redact_urls
from aegis.external_sources import CloudWatchSource, DatadogSource
from aegis.models import MetricSnapshot, SLOSnapshot, TelemetryStatus
from aegis.selfmetrics import BACKEND_ERRORS
from aegis.slo import at_window

if TYPE_CHECKING:
    from aegis.settings import Settings

logger = logging.getLogger(__name__)

# Every outbound call has explicit connect and read timeouts.
CONNECT_TIMEOUT_SECONDS = 1.0
READ_TIMEOUT_SECONDS = 3.0
LOKI_TIMEOUT_SECONDS = 1.0
# How far back a Loki log query looks, and the longest line kept from it.
LOKI_LOG_LOOKBACK_SECONDS = 3600
LOG_LINE_MAX_CHARS = 4000

# Prometheus queries are idempotent reads, so transient failures are retried with
# exponential backoff. Attempts are bounded so a hung server cannot stall callers.
QUERY_ATTEMPTS = 3
RETRY_BACKOFF_SECONDS = 0.25
RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})

# After a query exhausts its retries (or Loki fails a readiness check), further calls fail
# fast for this long instead of each spending the full timeout on a backend that is down.
BREAKER_FAILURES = 1
BREAKER_COOLDOWN_SECONDS = 10.0


def query_source(telemetry: Any, source: str, query: str) -> dict[str, Any]:
    """Read one query from its source. Prometheus goes through `prometheus_query` alone."""
    if source == "prometheus":
        result: dict[str, Any] = telemetry.prometheus_query(query)
        return result
    external: dict[str, Any] = telemetry.external_query(source, query)
    return external


def _auth_headers(token: str, username: str, password: str) -> dict[str, str]:
    """The Authorization header for a bearer token or a username and password, if either is set."""
    if token:
        return {"Authorization": f"Bearer {token}"}
    if username:
        basic = base64.b64encode(f"{username}:{password}".encode()).decode()
        return {"Authorization": f"Basic {basic}"}
    return {}


class Telemetry:
    """Collects and queries telemetry data from various sources."""

    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        self.settings = settings
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(READ_TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS),
            limits=httpx.Limits(
                max_connections=10,
                max_keepalive_connections=5,
                keepalive_expiry=30,
            ),
        )
        # Only the sources that have credentials; a signal naming another is refused at startup.
        self._sources: dict[str, DatadogSource | CloudWatchSource] = {}
        if settings.datadog_api_key:
            self._sources["datadog"] = DatadogSource(settings, self._client)
        if settings.cloudwatch_access_key_id:
            self._sources["cloudwatch"] = CloudWatchSource(settings, self._client)
        self.prometheus_breaker = CircuitBreaker(
            "prometheus", BREAKER_FAILURES, BREAKER_COOLDOWN_SECONDS
        )
        self.loki_breaker = CircuitBreaker("loki", BREAKER_FAILURES, BREAKER_COOLDOWN_SECONDS)
        # Whether the last Prometheus outage was already logged, so each outage warns once.
        self._prometheus_down = False
        self._outage_lock = threading.Lock()
        # Each backend gets only its own credentials.
        self._prometheus_headers = _auth_headers(
            settings.prometheus_bearer_token, settings.prometheus_username, settings.prometheus_password
        )
        self._loki_headers = _auth_headers(
            settings.loki_bearer_token, settings.loki_username, settings.loki_password
        )
        if settings.loki_tenant_id:
            self._loki_headers["X-Scope-OrgID"] = settings.loki_tenant_id

    def _get_once(self, url: str, params: dict[str, str]) -> httpx.Response:
        response = self._client.get(url, params=params, headers=self._prometheus_headers)
        response.raise_for_status()
        return response

    def _get_with_retry(self, url: str, params: dict[str, str]) -> httpx.Response:
        """GET with bounded retries for transport errors and transient HTTP statuses."""
        for attempt in range(QUERY_ATTEMPTS - 1):
            try:
                return self._get_once(url, params)
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                if not self._is_outage(exc):
                    raise
            time.sleep(RETRY_BACKOFF_SECONDS * 2**attempt)
        return self._get_once(url, params)

    def prometheus_query(self, query: str) -> dict[str, Any]:
        """Execute a PromQL query against Prometheus."""
        if not self.prometheus_breaker.allow():
            return {
                "query": query,
                "value": None,
                "error": "Prometheus unavailable: recent queries failed, retrying shortly",
                "source": "prometheus",
            }
        try:
            response = self._get_with_retry(
                f"{self.settings.prometheus_url.rstrip('/')}/api/v1/query", {"query": query}
            )
            self.prometheus_breaker.record_success()
            self._note_prometheus_reachable()
            payload = response.json()
            if payload.get("status") != "success":
                return {
                    "query": query,
                    "value": None,
                    "error": payload.get("error", "query failed"),
                }
            result = payload.get("data", {}).get("result", [])
            value = None
            if result:
                raw = result[0].get("value", [None, None])[1]
                value = float(raw) if raw is not None else None
                # NaN/Inf (e.g. histogram_quantile with no traffic) mean "no data" and are not JSON-safe.
                if value is not None and not math.isfinite(value):
                    value = None
            return {"query": query, "value": value, "series": result, "source": "prometheus"}
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            BACKEND_ERRORS.labels("prometheus").inc()
            summary = error_summary(exc)
            if self._is_outage(exc) or isinstance(exc, httpx.InvalidURL):
                self._note_prometheus_outage(exc)
                self.prometheus_breaker.record_failure(summary)
            else:
                logger.warning("Prometheus query failed: %s", exc)
                # A 4xx for a bad query still proves the server is answering.
                self.prometheus_breaker.record_success()
                self._note_prometheus_reachable()
            return {"query": query, "value": None, "error": f"HTTP error: {summary}", "source": "prometheus"}
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            BACKEND_ERRORS.labels("prometheus").inc()
            logger.warning("Prometheus response could not be parsed: %s", exc)
            return {
                "query": query,
                "value": None,
                "error": f"Parse error: {error_summary(exc)}",
                "source": "prometheus",
            }

    def external_query(self, source: str, query: str) -> dict[str, Any]:
        """Run a query against a configured non-Prometheus source; the answer has the same shape."""
        backend = self._sources.get(source)
        if backend is None:
            return {"query": query, "value": None, "error": f"{source} is not configured", "source": source}
        return backend.query(query)

    def _note_prometheus_outage(self, exc: Exception) -> None:
        """Warn once per outage, naming the setting to check; the breaker keeps later calls quiet."""
        with self._outage_lock:
            first = not self._prometheus_down
            self._prometheus_down = True
        if first:
            logger.warning(
                "Prometheus unreachable, check PROMETHEUS_URL (%s): %s",
                redact_urls(self.settings.prometheus_url),
                redact_urls(str(exc)),
            )

    def _note_prometheus_reachable(self) -> None:
        with self._outage_lock:
            recovered = self._prometheus_down
            self._prometheus_down = False
        if recovered:
            logger.info("Prometheus is reachable again")

    @staticmethod
    def _is_outage(exc: Exception) -> bool:
        """True for failures that say the server is unreachable or unhealthy, not that the query is bad."""
        if isinstance(exc, httpx.HTTPStatusError):
            return exc.response.status_code in RETRYABLE_STATUS_CODES
        return isinstance(exc, httpx.TransportError)

    def metric_snapshot(self) -> list[MetricSnapshot]:
        """Get a snapshot of the catalog's named metrics."""
        catalog = self.settings.catalog
        snapshots = []
        sources = catalog.snapshot_sources
        for name, query in catalog.snapshot_queries.items():
            signal = catalog.signal(name)
            snapshots.append(
                MetricSnapshot(
                    name=name,
                    title=signal.title if signal else None,
                    threshold=signal.threshold if signal else None,
                    direction=signal.direction if signal else None,
                    **query_source(self, sources.get(name, "prometheus"), query),
                )
            )
        return snapshots

    def slo_snapshot(self) -> SLOSnapshot | None:
        """The catalog's availability SLO right now, or None when it defines none."""
        slo = self.settings.catalog.slo
        if slo is None:
            return None
        target = self.settings.slo_target
        window = self.settings.slo_window
        total = self.prometheus_query(at_window(slo.requests_query, window)).get("value")
        errors = self.prometheus_query(at_window(slo.errors_query, window)).get("value")
        if not total:
            return SLOSnapshot(
                name=slo.name,
                target=target,
                actual=None,
                error_budget_remaining=None,
                window=window,
            )
        error_rate = (errors or 0.0) / total
        actual = max(0.0, 1.0 - error_rate)
        budget_consumed = error_rate / (1.0 - target)
        return SLOSnapshot(
            name=slo.name,
            target=target,
            actual=actual,
            error_budget_remaining=max(0.0, 1.0 - budget_consumed),
            burn_rate=round(budget_consumed, 2),
            window=window,
        )

    @staticmethod
    def _tail_lines(path: Path, limit: int, chunk_size: int = 65536) -> list[str]:
        """
        Read the last `limit` lines of a file without loading the whole file.

        Log files grow for as long as the demo runs, so reading the tail keeps
        memory flat regardless of file size.
        """
        try:
            with path.open("rb") as handle:
                handle.seek(0, 2)
                end = handle.tell()
                buffer = b""
                # Read backwards until enough newlines are buffered, or the file starts.
                while end > 0 and buffer.count(b"\n") <= limit:
                    step = min(chunk_size, end)
                    end -= step
                    handle.seek(end)
                    buffer = handle.read(step) + buffer
        except OSError:
            return []
        return buffer.decode("utf-8", errors="replace").splitlines()[-limit:]

    def recent_logs(self, service: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        """Recent logs, newest first: from Loki for catalog services with a selector, else local files.

        `service` is only ever looked up in the catalog; it is never put into a query.
        """
        selectors = self.settings.catalog.log_selectors
        # Continue with the catalog's own copy of the name: the caller's value is request input.
        for name, selector in selectors.items():
            if name == service:
                return self._loki_logs(name, selector, limit)
        logs = self._file_logs(service, limit)
        if service is None:
            for name, selector in selectors.items():
                logs += self._loki_logs(name, selector, limit)
        logs.sort(key=lambda item: str(item.get("ts", "")), reverse=True)
        return logs[:limit]

    def _loki_logs(self, service: str, selector: str, limit: int) -> list[dict[str, Any]]:
        """One service's newest lines from Loki; an outage or bad answer yields none."""
        if not self.loki_breaker.allow():
            return []
        end = time.time_ns()
        params = {
            "query": selector,
            "limit": str(limit),
            "direction": "backward",
            "start": str(end - LOKI_LOG_LOOKBACK_SECONDS * 1_000_000_000),
            "end": str(end),
        }
        try:
            response = self._client.get(
                f"{self.settings.loki_url.rstrip('/')}/loki/api/v1/query_range",
                params=params,
                headers=self._loki_headers,
            )
            response.raise_for_status()
            streams = response.json()["data"]["result"]
            entries = [
                self._log_entry(service, int(stamp), line)
                for stream in streams
                for stamp, line in stream["values"]
            ]
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            BACKEND_ERRORS.labels("loki").inc()
            logger.warning("Loki log query for %s failed: %s", service, exc)
            if self._is_outage(exc) or isinstance(exc, httpx.InvalidURL):
                self.loki_breaker.record_failure(error_summary(exc))
            return []
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            BACKEND_ERRORS.labels("loki").inc()
            logger.warning("Loki answer for %s could not be parsed: %s", service, exc)
            return []
        self.loki_breaker.record_success()
        entries.sort(key=lambda item: str(item.get("ts", "")), reverse=True)
        return entries[:limit]

    @staticmethod
    def _log_entry(service: str, stamp_ns: int, line: str) -> dict[str, Any]:
        """A Loki line as a log entry: a JSON object keeps its fields, anything else is the message.

        Loki's timestamp replaces the line's own (loggers write epoch numbers, strings or
        nothing), and `msg` (zap, logrus, pino) counts as the message.
        """
        text = str(line)[:LOG_LINE_MAX_CHARS]
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        entry: dict[str, Any] = parsed if isinstance(parsed, dict) else {}
        message = entry.get("message", entry.get("msg"))
        entry["message"] = message if isinstance(message, str) else text
        entry["ts"] = datetime.fromtimestamp(stamp_ns / 1e9, UTC).isoformat()
        entry["service"] = service
        return entry

    def _file_logs(self, service: str | None, limit: int) -> list[dict[str, Any]]:
        """Recent structured JSON logs from the local files in AEGIS_LOG_DIR."""
        try:
            files = sorted(
                Path(self.settings.log_dir).glob("*.jsonl"),
                key=lambda path: path.stat().st_mtime,
            )
        except OSError:
            return []
        logs: list[dict[str, Any]] = []
        for path in files:
            if service and path.stem != service:
                continue
            lines = self._tail_lines(path, limit)
            for line in lines:
                try:
                    item = json.loads(line)
                    if not service or item.get("service") == service:
                        logs.append(item)
                except json.JSONDecodeError:
                    continue
        logs.sort(key=lambda item: item.get("ts", ""), reverse=True)
        return logs[:limit]

    def loki_status(self) -> TelemetryStatus:
        """Check if Loki is available and ready."""
        if not self.loki_breaker.allow():
            return TelemetryStatus(
                available=False, error="Loki unavailable: recent checks failed, retrying shortly"
            )
        try:
            response = self._client.get(
                f"{self.settings.loki_url.rstrip('/')}/ready",
                headers=self._loki_headers,
                timeout=httpx.Timeout(LOKI_TIMEOUT_SECONDS),
            )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            BACKEND_ERRORS.labels("loki").inc()
            logger.warning("Loki readiness check failed: %s", exc)
            summary = error_summary(exc)
            self.loki_breaker.record_failure(summary)
            return TelemetryStatus(available=False, error=summary)
        if response.status_code >= 500:
            BACKEND_ERRORS.labels("loki").inc()
            self.loki_breaker.record_failure(f"HTTP {response.status_code}")
        else:
            self.loki_breaker.record_success()
        return TelemetryStatus(
            available=response.is_success,
            status_code=response.status_code,
        )

    def close(self) -> None:
        """Close the HTTP client."""
        self._client.close()
