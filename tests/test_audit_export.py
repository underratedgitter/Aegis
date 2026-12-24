"""Audit downloads through the API against both storage backends."""

import csv
import io
import sqlite3

import pytest
from fastapi.testclient import TestClient

from aegis import control_plane, storage


@pytest.fixture
def api(store, monkeypatch):
    monkeypatch.setattr(control_plane, "store", store)
    monkeypatch.setattr(control_plane, "API_KEY", "test-admin")
    return TestClient(control_plane.app, headers={"Authorization": "Bearer test-admin"})


def test_export_filters_and_pages_without_exporting_its_own_event(api, store, monkeypatch):
    with monkeypatch.context() as clock:
        clock.setattr(storage, "utc_now", lambda: "2025-04-01T23:59:59+00:00")
        store.add_audit("outside")
        clock.setattr(storage, "utc_now", lambda: "2025-04-02T00:00:00+00:00")
        for n in range(205):
            store.add_audit("approve", {"incident_id": f"inc-{n}", "principal": "reviewer"})
        clock.setattr(storage, "utc_now", lambda: "2025-04-03T00:00:00+00:00")
        store.add_audit("outside")
    url = "/api/audit/export"
    result = api.get(url + "?since=2025-04-02&until=2025-04-02").json()
    assert result["count"] == 205
    assert [entry["incident_id"] for entry in result["entries"]] == [f"inc-{n}" for n in reversed(range(205))]
    assert result["entries"][0]["principal"] == "reviewer"
    assert api.get(url).json()["count"] == 208
    assert api.get("/api/audit?action=audit_export").json()["total"] == 2
    for query in ("since=2025-02-30", "since=2025-04-03&until=2025-04-01", "format=xml"):
        assert api.get(f"{url}?{query}").status_code == 422


def test_export_omits_secrets_and_quotes_spreadsheet_formulas(api, store):
    secret = "aegis_" + "x" * 43
    for prefix in ("=", "+", "-", "@", " \t=", "\r", "\n"):
        store.add_audit("resolve", {
            "principal": secret, "incident_id": prefix + "1", "approver": "+operator",
            "note": "private-note", "nested": {"key": secret},
        }, request_id=secret)
    for fmt in ("csv", "json"):
        response = api.get(f"/api/audit/export?format={fmt}")
        assert response.status_code == 200
        assert secret not in response.text and "private-note" not in response.text
        if fmt == "csv":
            rows = list(csv.DictReader(io.StringIO(response.text, newline="")))
            assert len(rows) == 7
            assert all(row["incident_id"].startswith("'") and row["approver"] == "'+operator" for row in rows)


def test_no_download_if_the_export_event_cannot_be_saved(api, store, monkeypatch):
    def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError("private database error")

    monkeypatch.setattr(store, "add_audit", unavailable)
    response = api.get("/api/audit/export")
    assert response.status_code == 503
    assert "private database error" not in response.text
