"""The dashboard overview must not scan every incident's JSON or recompute on every poll."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from aegis import control_plane, storage
from aegis.control_plane import app, store
from aegis.storage import Store


def _plan(db, sql, params=()):
    return " | ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql, params))


@pytest.fixture
def local(tmp_path):
    return Store(str(tmp_path / "aegis.db"))


def _add(local, incident_id, status="open", root="service:x", investigated=False):
    data = {"investigation": {"hypothesis": "h"}} if investigated else {"evidence": []}
    local.db.execute(
        "INSERT INTO incidents(id,title,severity,status,root_cause_key,first_seen,last_seen,data_json)"
        " VALUES(?,?,?,?,?,?,?,?)",
        (incident_id, "t", "high", status, root, "2026-01-01", "2026-01-02", json.dumps(data)),
    )
    local.db.commit()


class TestIndexedQueries:
    def test_investigated_count_is_answered_from_an_index_not_a_json_scan(self, local):
        plan = _plan(local.db, storage._INVESTIGATED_COUNT_SQL)

        assert "USING INDEX incidents_investigated_idx" in plan

    def test_finding_the_active_incident_for_a_root_uses_the_root_cause_index(self, local):
        plan = _plan(local.db, storage._FIND_ACTIVE_BY_ROOT_SQL, ("service:x",))

        assert "incidents_root_cause_idx" in plan

    def test_the_count_tracks_every_way_an_investigation_is_written_or_removed(self, local):
        _add(local, "a")
        _add(local, "b", investigated=True)
        assert local.investigated_count() == 1

        local.merge_incident("a", {"investigation": {"hypothesis": "new"}})
        assert local.investigated_count() == 2

        local.update_incident("b", data={"evidence": []})
        assert local.investigated_count() == 1

        local.db.execute("DELETE FROM incidents WHERE id = 'a'")
        local.db.commit()
        assert local.investigated_count() == 0


@pytest.fixture
def overview_client(monkeypatch):
    """The shared control plane with its backends stubbed and live-call counters."""
    calls = {"prometheus": 0, "durations": 0}

    def prometheus(query):
        calls["prometheus"] += 1
        return {"value": 1.0}

    original = store.resolved_durations

    def durations():
        calls["durations"] += 1
        return original()

    monkeypatch.setattr(control_plane.telemetry, "prometheus_query", prometheus)
    monkeypatch.setattr(
        control_plane.telemetry, "loki_status", lambda: control_plane.TelemetryStatus(available=True)
    )
    monkeypatch.setattr(store, "resolved_durations", durations)
    control_plane._overview_cache.clear()
    client = TestClient(app)
    client.calls = calls
    yield client
    control_plane._overview_cache.clear()


class TestOverviewCache:
    def test_polls_within_one_poll_interval_share_one_computation(self, overview_client):
        first = overview_client.get("/api/overview").json()
        after_first = dict(overview_client.calls)
        again = overview_client.get("/api/overview").json()

        assert again == first
        assert after_first["durations"] == 1 and after_first["prometheus"] >= 1
        assert overview_client.calls == after_first  # nothing was recomputed or re-queried

    def test_a_write_to_the_store_is_visible_on_the_next_poll(self, overview_client):
        before = overview_client.get("/api/overview").json()["open_incidents"]
        store.upsert_incident("cache-new", "Fresh", "high", "service:cache-new", {"n": 1})
        try:
            after = overview_client.get("/api/overview").json()["open_incidents"]
        finally:
            store.db.execute("DELETE FROM incidents WHERE id = 'cache-new'")
            store.db.commit()

        assert after == before + 1

    def test_the_answer_is_recomputed_once_the_poll_interval_has_passed(
        self, overview_client, monkeypatch
    ):
        overview_client.get("/api/overview")
        real = time.monotonic
        later = control_plane.settings.poll_seconds + 1
        monkeypatch.setattr(control_plane.time, "monotonic", lambda: real() + later)

        overview_client.get("/api/overview")

        assert overview_client.calls["durations"] == 2

    def test_an_answer_that_took_longer_than_the_interval_to_build_is_still_cached(
        self, overview_client, monkeypatch
    ):
        real_monotonic, real_build = time.monotonic, control_plane._build_overview
        skew = [0.0]
        builds = []

        def slow_build():
            builds.append(1)
            skew[0] += control_plane.settings.poll_seconds + 1  # a hung backend ate the interval
            return real_build()

        monkeypatch.setattr(control_plane.time, "monotonic", lambda: real_monotonic() + skew[0])
        monkeypatch.setattr(control_plane, "_build_overview", slow_build)

        overview_client.get("/api/overview")
        overview_client.get("/api/overview")

        assert builds == [1]

    def test_the_cache_sits_behind_authentication(self, overview_client, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "a-key")
        overview_client.get("/api/overview", headers={"Authorization": "Bearer a-key"})

        assert overview_client.get("/api/overview").status_code == 401
