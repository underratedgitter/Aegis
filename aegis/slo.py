"""Multiwindow, multi-burn-rate SLO alerts (Google SRE Workbook, "Alerting on SLOs").

A burn rate of 1 spends exactly the error budget over the SLO period. Each alert needs both
its windows over the burn rate: the long one shows that a meaningful share of the budget is
gone, the short one (1/12 of it) that it is still being spent, so the alert stops soon after
the errors do.

Prometheus evaluates the windows as recording rules (`python -m aegis.slo_main` writes the
file); the engine only compares the recorded ratios with the burn rate. The recorded ratios do
not depend on the SLO target, so changing AEGIS_SLO_TARGET needs no new rules file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Final

from aegis.models import Severity
from aegis.queries import SLO_MIN_REQUEST_RATE

# Stands for the window in the catalog's SLO queries, e.g. increase(requests_total[$window]).
WINDOW_TOKEN: Final = "$window"

WINDOW_SECONDS: Final = {"5m": 300, "30m": 1800, "1h": 3600, "6h": 21600, "3d": 259200}

# The oldest data in a window must be at least this share of the window old. Otherwise ten
# minutes of history would be read as three days, and one short fault would look like days
# of overspending.
MIN_HISTORY: Final = 0.75

RULE_INTERVAL: Final = "30s"


@dataclass(frozen=True)
class BurnAlert:
    """Fires while the budget burns faster than `factor` over both windows."""

    name: str
    long: str
    short: str
    factor: float
    severity: Severity


# For a 30-day SLO: 2% of the budget in 1h and 5% in 6h page, 10% in 3d is a ticket.
BURN_ALERTS: Final = (
    BurnAlert("slo_burn_1h", "1h", "5m", 14.4, Severity.HIGH),
    BurnAlert("slo_burn_6h", "6h", "30m", 6.0, Severity.HIGH),
    BurnAlert("slo_burn_3d", "3d", "6h", 1.0, Severity.MEDIUM),
)


def at_window(query: str, window: str) -> str:
    """The SLO query over one window."""
    return query.replace(WINDOW_TOKEN, window)


def _recorded(slo: str, window: str) -> str:
    return f"aegis:slo_error_ratio:{window}{{slo={json.dumps(slo, ensure_ascii=False)}}}"


def burn_rate_query(slo: str, alert: BurnAlert, target: float) -> str:
    """PromQL for the lower of the alert's two burn rates; empty while either is not recorded."""
    long, short = _recorded(slo, alert.long), _recorded(slo, alert.short)
    return f"(({long} <= {short}) or ({short} < {long})) / {1.0 - target:.10g}"


def _error_ratio(requests: str, errors: str, window: str) -> str:
    """The share of failed requests over `window`, 0 with no errors, traffic or history."""
    seconds = WINDOW_SECONDS[window]
    return f"""(
  sum(
{at_window(errors, window)}
  )
  / clamp_min(
    sum(
{at_window(requests, window)}
    ),
    {SLO_MIN_REQUEST_RATE * seconds:.10g}
  )
  and on() (
    time() - min_over_time(timestamp(sum(
{at_window(requests, "5m")}
    ))[{window}:{seconds // 12}s]) >= {MIN_HISTORY * seconds:.10g}
  )
)
or vector(0)"""


def recording_rules(slo: str, requests: str, errors: str) -> str:
    """The Prometheus rule groups, as YAML, that record the SLO's error ratio per window."""
    lines = ["groups:", "  - name: aegis-slo", f"    interval: {RULE_INTERVAL}", "    rules:"]
    for window in WINDOW_SECONDS:
        lines += [
            f"      - record: aegis:slo_error_ratio:{window}",
            "        expr: |-",
            *(f"          {line}" for line in _error_ratio(requests, errors, window).splitlines()),
            "        labels:",
            f"          slo: {json.dumps(slo, ensure_ascii=False)}",
        ]
    return "\n".join(lines) + "\n"
