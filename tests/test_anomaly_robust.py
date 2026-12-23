"""The robust and seasonal anomaly score, and the engine's use of it."""

import math
import random

import pytest

from aegis.anomaly import RobustZScoreDetector, RollingZScoreDetector
from aegis.catalog import CatalogError, load_catalog
from aegis.incidents import IncidentEngine
from aegis.settings import Settings
from aegis.storage import Store

SLOT = 900
DAY = 86_400

CATALOG = """
[[services]]
name = "shop"
liveness = "shop_down"

[[signals]]
name = "shop_down"
title = "Shop down"
severity = "high"
query = "up"
threshold = 1
direction = "lt"
service = "shop"
cause = "service:shop"

[[signals]]
name = "orders"
title = "Orders"
severity = "high"
query = "orders"
threshold = 1000
service = "shop"
cause = "service:shop"
season = "day"

[[causes]]
key = "service:shop"
hypothesis = "The shop is failing."
"""


def _traffic(at, noise):
    """Quiet at midnight UTC (100), busy at noon (900), with a little noise."""
    return 500 - 400 * math.cos(2 * math.pi * at / DAY) + noise.uniform(-10, 10)


def _after(days, *, start=0, season="day", change=lambda at, value: value):
    """A detector that has seen traffic until day `days`, one reading per slot."""
    detector, noise = RobustZScoreDetector(), random.Random(1)
    for at in range(start * DAY, int(days * DAY), SLOT):
        detector.observe("orders", change(at, _traffic(at, noise)), at=at, season=season)
    return detector


def test_the_score_is_the_scaled_distance_from_the_median():
    detector = RobustZScoreDetector()
    for value in (1.0, 2.0, 3.0, 4.0, 5.0):
        detector.observe("m", value, at=0)

    result = detector.observe("m", 9.0, at=0)

    assert result.baseline == 3.0
    assert result.z_score == pytest.approx(0.6745 * 6)
    assert result.anomalous is True


def test_an_outage_in_the_history_does_not_hide_the_next_anomaly():
    readings = [1.0 + (index % 5) * 0.02 for index in range(20)] + [5.0] * 8
    robust, rolling = RobustZScoreDetector(), RollingZScoreDetector()
    for value in readings:
        robust.observe("m", value, at=0)
        rolling.observe("m", value)

    assert rolling.observe("m", 1.3).anomalous is False
    assert robust.observe("m", 1.3, at=0).anomalous is True
    assert robust.observe("m", 1.04, at=0).anomalous is False


def test_mostly_equal_readings_are_scored_by_the_rolling_detector():
    robust, rolling = RobustZScoreDetector(), RollingZScoreDetector()
    for value in [0.0] * 20 + [1.0, 0.0, 2.0]:
        robust.observe("m", value, at=0)
        rolling.observe("m", value)

    assert robust.observe("m", 1.0, at=0) == rolling.observe("m", 1.0)


@pytest.mark.parametrize("season", [None, "day"])
@pytest.mark.parametrize("bad", [math.nan, math.inf, 1e200])
def test_unusable_readings_are_ignored(season, bad):
    detector = _after(1.5, season=season)
    expected = _after(1.5, season=season).observe("orders", 500.0, at=1.5 * DAY, season=season)

    assert detector.observe("orders", bad, at=1.5 * DAY, season=season).z_score is None
    assert detector.observe("orders", 500.0, at=1.5 * DAY, season=season) == expected


@pytest.mark.parametrize("days", [1, 2, 5])
def test_a_seasonal_signal_is_compared_with_the_same_time_of_day(days):
    detector = _after(days)

    midnight, noon = days * DAY, days * DAY + DAY // 2
    assert detector.observe("orders", 105.0, at=midnight, season="day").anomalous is False
    assert detector.observe("orders", 895.0, at=midnight, season="day").anomalous is True
    assert detector.observe("orders", 895.0, at=noon, season="day").anomalous is False
    assert detector.observe("orders", 105.0, at=noon, season="day").anomalous is True


def test_a_weekly_signal_tells_the_weekend_from_a_working_day():
    def quiet_weekend(at, value):
        return value / 10 if at // DAY % 7 >= 5 else value

    detector = _after(12, start=5, season="week", change=quiet_weekend)

    saturday_noon = 12 * DAY + DAY // 2
    assert detector.observe("orders", 90.0, at=saturday_noon, season="week").anomalous is False
    assert detector.observe("orders", 900.0, at=saturday_noon, season="week").anomalous is True


def test_less_than_one_season_of_history_uses_the_rolling_detector():
    rolling, noise = RollingZScoreDetector(), random.Random(1)
    for at in range(0, DAY - SLOT, SLOT):
        rolling.observe("orders", _traffic(at, noise))
    detector = _after(1 - SLOT / DAY)

    assert detector.observe("orders", 700.0, at=DAY - SLOT, season="day") == rolling.observe("orders", 700.0)


def test_an_outage_yesterday_does_not_make_the_same_reading_normal_today():
    def outage(at, value):
        return 0.0 if 2 * DAY + DAY // 3 <= at < 2 * DAY + 2 * DAY // 3 else value

    detector = _after(3, change=outage)

    noon = 3 * DAY + DAY // 2
    assert detector.observe("orders", 0.0, at=noon, season="day").anomalous is True
    assert detector.observe("orders", 895.0, at=noon, season="day").anomalous is False


def test_a_running_outage_does_not_become_its_own_baseline():
    detector = _after(2.25)

    results = [
        detector.observe("orders", 0.0, at=2.25 * DAY + second, season="day") for second in range(0, 6 * 3600, 60)
    ]

    assert all(result.anomalous for result in results)


def _catalog(tmp_path, text):
    path = tmp_path / "catalog.toml"
    path.write_text(text)
    return str(path)


def test_the_engine_scores_a_seasonal_signal_against_past_days(tmp_path, monkeypatch):
    class Shop:
        value = 0.0

        def prometheus_query(self, query):
            return {"value": 1.0 if query == "up" else self.value}

        def metric_snapshot(self):
            return []

        def recent_logs(self, service=None, limit=30):
            return []

    shop, noise, now = Shop(), random.Random(1), 0.0
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"), runbook_dir="runbooks", detection_cycles=1,
        catalog_path=_catalog(tmp_path, CATALOG),
    )
    engine = IncidentEngine(settings, Store(settings.db_path), shop)
    engine._spawn_investigation = lambda incident_id: None
    monkeypatch.setattr("aegis.incidents.time.time", lambda: now)
    for now in range(0, 2 * DAY, SLOT):
        shop.value = _traffic(now, noise)
        engine.run_once()

    now, shop.value = 2 * DAY, 1100.0
    evidence = engine.run_once()[0]["data"]["latest_evidence"]

    assert evidence["baseline"] == pytest.approx(100, abs=30)
    assert evidence["z_score"] > 3


def test_an_unknown_season_is_rejected(tmp_path):
    with pytest.raises(CatalogError, match="season"):
        load_catalog(_catalog(tmp_path, CATALOG.replace('"day"', '"month"')))
