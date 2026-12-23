"""Anomaly scores for time series metrics: robust and seasonal, with a rolling Z-score fallback."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from math import copysign, isfinite, sqrt
from statistics import mean, median
from typing import TYPE_CHECKING, Final

from aegis.models import AnomalyResult

if TYPE_CHECKING:
    from collections.abc import Collection

# Squaring a value beyond this overflows a float, so it cannot be a real reading.
MAX_MAGNITUDE = 1e100

# A baseline whose spread is below this fraction of its level is flat: the spread is
# floating-point noise, and dividing by it would turn a rounding error into an alert.
FLAT_TOLERANCE = 1e-9

# Scales the median absolute deviation of normally distributed data to its standard deviation.
MAD_SCALE: Final = 0.6745

SEASON_SECONDS: Final = {"day": 86_400, "week": 604_800}

# Seasonal history keeps one reading per slot, for this many seasons.
SLOT_SECONDS: Final = 900
SEASONS_KEPT: Final = 4

# The usual value at a time of day (or week) is the median over this many slots either side of
# it, so one season of history already gives it several readings.
SLOTS_AROUND: Final = 2


@dataclass
class RollingZScoreDetector:
    """
    Detects anomalies using rolling Z-score on time series data.

    Attributes:
        window: Number of samples to keep in the rolling window.
        minimum_samples: Minimum samples before anomaly detection activates.
        z_threshold: Z-score threshold for anomaly flagging.
        samples: Rolling sample history per key.

    Raises:
        ValueError: If the window cannot hold the minimum samples, fewer than two
            samples are required (one sample has no spread), or the threshold is
            not positive.
    """

    window: int = 30
    minimum_samples: int = 5
    z_threshold: float = 3.0
    samples: dict[str, deque[float]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.minimum_samples < 2:
            raise ValueError("minimum_samples must be at least 2")
        if self.window < self.minimum_samples:
            raise ValueError("window must hold at least minimum_samples samples")
        if self.z_threshold <= 0:
            raise ValueError("z_threshold must be positive")

    def observe(self, key: str, value: float) -> AnomalyResult:
        """
        Observe a new value and check for anomalies.

        Args:
            key: Identifier for the time series.
            value: The new observation value.

        Returns:
            AnomalyResult with value, baseline, z-score, and anomaly flag.
        """
        if not isfinite(value) or abs(value) > MAX_MAGNITUDE:
            # One NaN or infinity would poison the mean and stddev for a whole window.
            return AnomalyResult(value=value, baseline=None, z_score=None, anomalous=False)

        history = self.samples.setdefault(key, deque(maxlen=self.window))
        baseline: float | None = None
        z_score: float | None = None
        anomalous = False
        stored = value

        if len(history) >= self.minimum_samples:
            baseline = mean(history)
            variance = mean((sample - baseline) ** 2 for sample in history)
            stddev = sqrt(variance)

            tolerance = FLAT_TOLERANCE * max(1.0, abs(baseline))
            if stddev > tolerance:
                z_score = abs(value - baseline) / stddev
                anomalous = z_score >= self.z_threshold
                if anomalous:
                    # Remember an outlier at the threshold, not at its full size: a huge
                    # spike would otherwise inflate the spread and mask the next real one.
                    stored = baseline + copysign(self.z_threshold * stddev, value - baseline)
            else:
                # A flat baseline is still useful: a materially different value is an outlier.
                anomalous = abs(value - baseline) > tolerance
                z_score = float("inf") if anomalous else 0.0

        history.append(stored)
        return AnomalyResult(
            value=value,
            baseline=baseline,
            z_score=z_score,
            anomalous=anomalous,
        )


def _spread(readings: Collection[float]) -> tuple[float, float]:
    """The median, and the median absolute deviation from it."""
    center = median(readings)
    return center, median(abs(reading - center) for reading in readings)


def _same_time(history: dict[int, float], slot: int, season: int, seasons: range) -> list[float]:
    """The other readings around the slot's time of day (or week), `seasons` away from it."""
    nearby = (
        slot + away * season + offset
        for away in seasons
        for offset in range(-SLOTS_AROUND, SLOTS_AROUND + 1)
    )
    return [history[other] for other in nearby if other != slot and other in history]


@dataclass
class _Residuals:
    """The spread of what is left of a season's readings without the seasonal part."""

    slot: int
    center: float
    mad: float


@dataclass
class RobustZScoreDetector:
    """
    Scores a value as 0.6745 * |x - median| / MAD, which an outage in the history barely moves.

    A key with a season is compared with the same time in past seasons: the median of those
    readings is taken out, and what remains is scored against what remained in the past (the
    idea of MEDIFF, arXiv 2008.09245). Until one season has been seen, and whenever the MAD is
    zero because over half the readings are equal, `fallback` scores the value instead.

    Attributes:
        window: Number of recent samples a key without a season is scored against.
        minimum_samples: Minimum samples before anomaly detection activates.
        z_threshold: Score from which a value is flagged.
        samples: Recent samples per key.
    """

    window: int = 30
    minimum_samples: int = 5
    z_threshold: float = 3.0
    samples: dict[str, deque[float]] = field(default_factory=dict)
    fallback: RollingZScoreDetector = field(init=False)
    _seasons: dict[str, dict[int, float]] = field(default_factory=dict, init=False)
    _residuals: dict[str, _Residuals] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.fallback = RollingZScoreDetector(self.window, self.minimum_samples, self.z_threshold)

    def observe(self, key: str, value: float, *, at: float, season: str | None = None) -> AnomalyResult:
        """
        Observe a new value and check for anomalies.

        Args:
            key: Identifier for the time series.
            value: The new observation value.
            at: When it was observed, in seconds since the epoch.
            season: "day" or "week" for a signal that repeats daily or weekly.

        Returns:
            AnomalyResult with value, baseline, z-score, and anomaly flag.
        """
        rolling = self.fallback.observe(key, value)
        if not isfinite(value) or abs(value) > MAX_MAGNITUDE:
            return rolling
        if season is None:
            history = self.samples.setdefault(key, deque(maxlen=self.window))
            robust = self._score(value, *_spread(history)) if len(history) >= self.minimum_samples else None
            history.append(value)
        else:
            robust = self._score_seasonal(key, value, int(at // SLOT_SECONDS), SEASON_SECONDS[season] // SLOT_SECONDS)
        return robust or rolling

    def _score(self, value: float, baseline: float, mad: float) -> AnomalyResult | None:
        """The robust score; None when the spread is only floating-point noise."""
        if mad <= FLAT_TOLERANCE * max(1.0, abs(baseline)):
            return None
        z_score = MAD_SCALE * abs(value - baseline) / mad
        return AnomalyResult(
            value=value, baseline=baseline, z_score=z_score, anomalous=z_score >= self.z_threshold
        )

    def _score_seasonal(self, key: str, value: float, slot: int, season: int) -> AnomalyResult | None:
        history = self._seasons.setdefault(key, {})
        for old in [s for s in history if s <= slot - SEASONS_KEPT * season]:
            del history[old]
        result = None
        usual = _same_time(history, slot, season, range(-SEASONS_KEPT, 0))
        if usual and min(history) <= slot - season:
            residuals = self._residuals.get(key)
            if residuals is None or residuals.slot != slot:
                # Only once per slot: a week of slots is too many to redo on every poll.
                all_seasons = range(-SEASONS_KEPT, SEASONS_KEPT + 1)
                center, mad = _spread(
                    [
                        reading - median(others)
                        for past, reading in history.items()
                        if (others := _same_time(history, past, season, all_seasons))
                    ]
                )
                residuals = self._residuals[key] = _Residuals(slot, center, mad)
            result = self._score(value, median(usual) + residuals.center, residuals.mad)
        history.setdefault(slot, value)
        return result
