"""
Canonical PromQL used by Aegis.

The alert rules and the metric snapshot previously carried their own copies of
these strings. Keeping one definition means a query can be corrected in a single
place instead of drifting between detection and display.
"""

from __future__ import annotations

from typing import Final

# Other modules import these; several are not used in this one.
__all__ = [
    "API_ROUTES",
    "CHECKOUT_CPU_BURN",
    "CHECKOUT_DOWN",
    "CHECKOUT_ERRORS",
    "CHECKOUT_ERROR_RATE",
    "CHECKOUT_P95_LATENCY",
    "CHECKOUT_REQUESTS",
    "CHECKOUT_SLO_BURN_RATE",
    "DEPENDENCY_ERROR_THRESHOLD",
    "INVENTORY_DEPENDENCY_ERRORS",
    "SLO_BURN_THRESHOLD",
    "SLO_BURN_WINDOW",
    "SLO_MIN_REQUEST_RATE",
    "SLO_TARGET",
    "SNAPSHOT_QUERIES",
    "build_slo_burn_rate",
]

# Only API routes count: Prometheus scrapes /metrics and Docker probes /healthz every few
# seconds, and those fast successes would dilute the error rate and pull p95 down.
API_ROUTES: Final = 'route=~"/api/.*"'

CHECKOUT_ERROR_RATE: Final = (
    f'sum(rate(aegis_http_requests_total{{service="checkout",{API_ROUTES},status=~"5.."}}[2m])) '
    f'/ clamp_min(sum(rate(aegis_http_requests_total{{service="checkout",{API_ROUTES}}}[2m])), 0.001)'
)

CHECKOUT_P95_LATENCY: Final = (
    "histogram_quantile(0.95, sum(rate(aegis_http_request_duration_seconds_bucket"
    f'{{service="checkout",{API_ROUTES}}}[2m])) by (le))'
)

INVENTORY_DEPENDENCY_ERRORS: Final = (
    'sum(rate(aegis_dependency_errors_total{service="checkout",dependency="inventory"}[2m]))'
)

# 0 while every checkout target answers its scrape, 1 when one stops. It is inverted so that
# 0 is the healthy reading, like the other alert signals, and it is absent only when
# Prometheus has no checkout target at all.
CHECKOUT_DOWN: Final = '1 - min(up{job="checkout"})'

CHECKOUT_CPU_BURN: Final = 'aegis_cpu_burn_active{service="checkout"}'

# $window is filled in per use: the SLO card's window, and each burn-rate window (aegis/slo.py).
CHECKOUT_REQUESTS: Final = (
    f'sum(increase(aegis_http_requests_total{{service="checkout",{API_ROUTES}}}[$window]))'
)

CHECKOUT_ERRORS: Final = (
    f'sum(increase(aegis_http_requests_total{{service="checkout",{API_ROUTES},status=~"5.."}}[$window]))'
)

# Checkout availability SLO defaults; Settings can override the target and windows.
SLO_TARGET: Final = 0.995
# Fast burn: 6x the sustainable error rate over a short window, with a traffic floor
# so one error on a nearly idle service cannot look like a budget emergency.
SLO_BURN_WINDOW: Final = "2m"
SLO_BURN_THRESHOLD: Final = 6.0
SLO_MIN_REQUEST_RATE: Final = 0.5


def build_slo_burn_rate(target: float = SLO_TARGET, window: str = SLO_BURN_WINDOW) -> str:
    """PromQL for the error-budget burn rate at `target` availability over `window`."""
    error_budget = f"{1.0 - target:.10g}"
    return (
        f'sum(rate(aegis_http_requests_total{{service="checkout",{API_ROUTES},status=~"5.."}}'
        f'[{window}])) '
        f'/ clamp_min(sum(rate(aegis_http_requests_total{{service="checkout",{API_ROUTES}}}'
        f'[{window}])), {SLO_MIN_REQUEST_RATE}) '
        f'/ {error_budget}'
    )


CHECKOUT_SLO_BURN_RATE: Final = build_slo_burn_rate()

# Above this rate, checkout symptoms are attributed to the inventory dependency
# rather than to checkout itself.
DEPENDENCY_ERROR_THRESHOLD: Final = 0.05

SNAPSHOT_QUERIES: Final[dict[str, str]] = {
    "checkout_error_rate": CHECKOUT_ERROR_RATE,
    "checkout_p95_latency": CHECKOUT_P95_LATENCY,
    "inventory_dependency_errors": INVENTORY_DEPENDENCY_ERRORS,
    "checkout_cpu_burn": CHECKOUT_CPU_BURN,
    "checkout_slo_burn_rate": CHECKOUT_SLO_BURN_RATE,
}
