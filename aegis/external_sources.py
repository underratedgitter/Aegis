"""Datadog and Amazon CloudWatch as telemetry sources for catalog signals.

Each source answers one query with the same shape as `Telemetry.prometheus_query`: a value
for the newest data point, or an error. An empty answer has no value and no error, and a
failed call has an error, so a source that is down is never read as a healthy zero. Credentials
only ever go in request headers, and neither the keys nor the remote error text are returned
or logged.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

import httpx

from aegis.breaker import CircuitBreaker
from aegis.errors import error_summary
from aegis.selfmetrics import BACKEND_ERRORS

if TYPE_CHECKING:
    from aegis.settings import Settings

logger = logging.getLogger(__name__)

# Datadog aggregates over a few minutes; CloudWatch publishes standard metrics with a delay.
DATADOG_LOOKBACK_SECONDS = 300
CLOUDWATCH_LOOKBACK_SECONDS = 900
CLOUDWATCH_PERIOD_SECONDS = 60
CLOUDWATCH_TARGET = "GraniteServiceVersion20100801.GetMetricData"
CLOUDWATCH_FAILED_STATUSES = frozenset({"InternalError", "Forbidden"})
# After an outage, further reads fail fast for this long instead of each waiting out the timeout.
BREAKER_FAILURES = 1
BREAKER_COOLDOWN_SECONDS = 10.0


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def sigv4_authorization(
    *,
    method: str,
    host: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
) -> str:
    """The AWS Signature Version 4 Authorization value for a request without a query string.

    `headers` holds every header to sign, including X-Amz-Date; Host is added here.
    """
    signed = {name.lower(): " ".join(value.split()) for name, value in headers.items()}
    signed["host"] = host
    names = sorted(signed)
    amz_date = signed["x-amz-date"]
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    canonical = "\n".join(
        [
            method,
            quote(path, safe="/"),
            "",
            "".join(f"{name}:{signed[name]}\n" for name in names),
            ";".join(names),
            _sha256(body),
        ]
    )
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _sha256(canonical.encode("utf-8"))])
    key = _hmac(("AWS4" + secret_key).encode("utf-8"), amz_date[:8])
    for part in (region, service, "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={';'.join(names)}, Signature={signature}"
    )


def _finite(raw: Any) -> float | None:
    """A reading as a float; None for a missing point, NaN or infinity (no data, not JSON-safe)."""
    if raw is None:
        return None
    value = float(raw)
    return value if math.isfinite(value) else None


class _Source:
    """One external backend: a breaker, and the shared result and error handling."""

    name = ""

    def __init__(self, client: httpx.Client):
        self._client = client
        self._breaker = CircuitBreaker(self.name, BREAKER_FAILURES, BREAKER_COOLDOWN_SECONDS)

    def query(self, query: str) -> dict[str, Any]:
        """Read one query; any failure is an error result and never a value."""
        if not self._breaker.allow():
            return self._error(query, f"{self.name} unavailable: recent queries failed, retrying shortly")
        try:
            value, series = self._read(query)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            BACKEND_ERRORS.labels(self.name).inc()
            logger.warning("%s query failed: %s", self.name, error_summary(exc))
            if self._is_outage(exc):
                self._breaker.record_failure(error_summary(exc))
            else:
                # An HTTP 4xx (a bad key or query) still proves the service is answering.
                self._breaker.record_success()
            return self._error(query, f"HTTP error: {error_summary(exc)}")
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            BACKEND_ERRORS.labels(self.name).inc()
            logger.warning("%s answer could not be used: %s", self.name, error_summary(exc))
            self._breaker.record_success()
            return self._error(query, f"Parse error: {error_summary(exc)}")
        self._breaker.record_success()
        return {"query": query, "value": value, "series": series, "source": self.name}

    def _read(self, query: str) -> tuple[float | None, list[dict[str, Any]]]:
        raise NotImplementedError

    def _error(self, query: str, message: str) -> dict[str, Any]:
        return {"query": query, "value": None, "error": message, "source": self.name}

    @staticmethod
    def _is_outage(exc: Exception) -> bool:
        if isinstance(exc, httpx.HTTPStatusError):
            return exc.response.status_code == 429 or exc.response.status_code >= 500
        return isinstance(exc, (httpx.TransportError, httpx.InvalidURL))


class DatadogSource(_Source):
    """A Datadog metrics query (https://docs.datadoghq.com/api/latest/metrics/#query-timeseries-points)."""

    name = "datadog"

    def __init__(self, settings: Settings, client: httpx.Client):
        super().__init__(client)
        self._url = settings.datadog_url.rstrip("/")
        self._headers = {
            "DD-API-KEY": settings.datadog_api_key,
            "DD-APPLICATION-KEY": settings.datadog_app_key,
        }

    def _read(self, query: str) -> tuple[float | None, list[dict[str, Any]]]:
        now = int(time.time())
        response = self._client.get(
            f"{self._url}/api/v1/query",
            params={"from": str(now - DATADOG_LOOKBACK_SECONDS), "to": str(now), "query": query},
            headers=self._headers,
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("status") != "ok":
            raise ValueError("Datadog rejected the query")
        series: list[dict[str, Any]] = []
        for item in payload.get("series") or []:
            points = [point for point in item.get("pointlist") or [] if point[1] is not None]
            if points:
                stamp, raw = points[-1]
                series.append({"metric": {"scope": str(item.get("scope", ""))}, "value": [stamp / 1000, raw]})
        # Like Prometheus, the first series is the reading; aggregate in the query.
        return (_finite(series[0]["value"][1]) if series else None), series


class CloudWatchSource(_Source):
    """A CloudWatch Metrics Insights query, signed with the configured access key."""

    name = "cloudwatch"

    def __init__(self, settings: Settings, client: httpx.Client):
        super().__init__(client)
        self._region = settings.cloudwatch_region
        self._url = settings.cloudwatch_url or f"https://monitoring.{self._region}.amazonaws.com/"
        self._access_key = settings.cloudwatch_access_key_id
        self._secret_key = settings.cloudwatch_secret_access_key
        self._session_token = settings.cloudwatch_session_token

    def _read(self, query: str) -> tuple[float | None, list[dict[str, Any]]]:
        now = time.time()
        body = json.dumps(
            {
                "MetricDataQueries": [
                    {"Id": "q", "Expression": query, "Period": CLOUDWATCH_PERIOD_SECONDS, "ReturnData": True}
                ],
                "StartTime": int(now) - CLOUDWATCH_LOOKBACK_SECONDS,
                "EndTime": int(now),
                "ScanBy": "TimestampDescending",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/x-amz-json-1.0",
            "X-Amz-Target": CLOUDWATCH_TARGET,
            "X-Amz-Date": datetime.fromtimestamp(now, UTC).strftime("%Y%m%dT%H%M%SZ"),
        }
        if self._session_token:
            headers["X-Amz-Security-Token"] = self._session_token
        parts = urlsplit(self._url)
        headers["Authorization"] = sigv4_authorization(
            method="POST",
            host=parts.netloc,
            path=parts.path or "/",
            headers=headers,
            body=body,
            region=self._region,
            service="monitoring",
            access_key=self._access_key,
            secret_key=self._secret_key,
        )
        response = self._client.post(self._url, content=body, headers=headers)
        response.raise_for_status()
        results = response.json()["MetricDataResults"]
        if any(result.get("StatusCode") in CLOUDWATCH_FAILED_STATUSES for result in results):
            raise ValueError("CloudWatch could not read the query")
        # Newest first, so the first value of the first series is the reading.
        series: list[dict[str, Any]] = [
            {"metric": {"label": str(result.get("Label", ""))}, "value": [result["Timestamps"][0], result["Values"][0]]}
            for result in results
            if result.get("Values")
        ]
        return (_finite(series[0]["value"][1]) if series else None), series
