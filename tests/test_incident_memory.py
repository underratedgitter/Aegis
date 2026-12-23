"""Incident memory: a new root cause finds a related past fix by the words they share."""

import pytest

from aegis.agent import AgentInvestigator
from aegis.memory import rank
from aegis.settings import Settings
from aegis.storage import Store, utc_now


class NoTelemetry:
    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=20):
        return []


@pytest.fixture
def store(tmp_path):
    store = Store(str(tmp_path / "aegis.db"))
    yield store
    store.close()


def _finish(store, incident_id, title, root, hypothesis, *, note=None, fault=None, status="resolved"):
    store.upsert_incident(incident_id, title, "high", root, {"rule": title.lower().replace(" ", "_")})
    data = {"investigation": {"hypothesis": hypothesis, "confidence": "high"}}
    if note:
        data["resolution"] = {"note": note}
    if fault:
        data["recommendation"] = {"action": "clear_fault", "target": "inventory", "parameters": {"fault": fault}}
        data["remediation"] = {"verification": {"state": "verified"}}
    store.merge_incident(incident_id, data)
    if status:
        store.update_incident(incident_id, status=status, resolved_at=utc_now())


def _history(store):
    _finish(store, "pool", "Payments timeouts", "service:payments",
            "The database connection pool is exhausted.", note="Raised the pool size.")
    _finish(store, "disk", "Disk filling", "service:search", "Old indexes were never deleted.")
    _finish(store, "cert", "TLS handshake failures", "service:gateway", "The certificate expired.")


def _now(store, title="Orders timeouts", root="service:orders"):
    store.upsert_incident("now", title, "high", root, {"rule": "orders_timeouts"})
    store.merge_incident("now", {"investigation": {"hypothesis": "Requests wait for a database connection."}})


def _found(store, root="service:orders", limit=5):
    return [item["id"] for item in store.similar_incidents(root, "now", limit)]


def test_a_new_root_cause_finds_a_related_past_fix(store):
    _history(store)
    _now(store)

    found = store.similar_incidents("service:orders", "now", 5)

    assert [item["id"] for item in found] == ["pool"]
    assert found[0]["root_cause_key"] == "service:payments"
    assert found[0]["resolution_note"] == "Raised the pool size."


def test_the_same_root_cause_comes_before_better_matching_text(store):
    _history(store)
    _finish(store, "same", "Something else", "service:orders", "A bad deploy.")
    _now(store)

    assert _found(store) == ["same", "pool"]
    assert _found(store, limit=1) == ["same"]


def test_sharing_only_the_kind_of_root_cause_and_one_word_is_not_related(store):
    _finish(store, "other", "Search latency", "service:search", "Slow disk.")
    store.upsert_incident("now", "Orders latency", "high", "service:orders", {"rule": "orders_p95"})

    assert _found(store) == []


@pytest.mark.parametrize("status", [None, "investigating"])
def test_unfinished_incidents_are_not_memories(store, status):
    _finish(store, "active", "Payments timeouts", "service:payments",
            "Requests wait for a database connection.", status=status)
    _now(store)

    assert _found(store) == []


def test_an_incident_can_be_found_by_how_it_was_fixed(store):
    _history(store)
    _now(store, title="Pool size alert", root="service:billing")

    assert _found(store, "service:billing")[0] == "pool"


def test_the_investigation_says_when_a_memory_has_another_root_cause(tmp_path):
    settings = Settings(db_path=str(tmp_path / "db.sqlite"), log_dir=str(tmp_path / "logs"), runbook_dir="runbooks")
    store = Store(settings.db_path)
    _finish(store, "dep", "Checkout dependency errors", "dependency:inventory",
            "Checkout calls to inventory fail.", fault="dependency")
    store.upsert_incident("now", "Checkout error rate", "high", "service:checkout", {"rule": "checkout_error_rate"})

    result = AgentInvestigator(settings, store, NoTelemetry()).investigate("now")

    memory = [item["detail"] for item in result["evidence"] if item["source"] == "incident_memory"]
    assert len(memory) == 1
    assert memory[0].startswith("Related incident with another root cause, dependency:inventory,")
    assert "clear_fault on inventory (dependency); verification=verified" in memory[0]


def test_rank_puts_rarer_and_more_shared_words_first():
    documents = [
        "checkout errors after a deploy",
        "checkout errors: connection pool exhausted",
        "checkout latency from a cold cache",
    ]

    assert rank("Checkout error, pool exhausted", documents) == [1, 0]


@pytest.mark.parametrize("query", ["", "the of and", "checkout", "unrelated words only"])
def test_one_shared_word_or_none_is_not_a_match(query):
    assert rank(query, ["checkout errors after the deploy", ""]) == []
    assert rank(query, []) == []
