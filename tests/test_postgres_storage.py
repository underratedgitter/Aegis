"""The Store contract on SQLite and on PostgreSQL, and what is specific to PostgreSQL.

The PostgreSQL cases run when AEGIS_TEST_DATABASE_URL names a database (see conftest.py).
"""

import json
import threading

import pytest

from aegis.models import ExecutionState
from aegis.storage import INTEGRITY_ERRORS, MIGRATIONS

psycopg = pytest.importorskip("psycopg")

from aegis.pg_storage import PostgresStore  # noqa: E402


def evidence(rule="latency", **extra):
    return {"rule": rule, "service": "checkout", **extra}


def claim(store, key="k1", target="checkout", **limits):
    return store.claim_execution(
        key, "inc-1", "clear_fault", target, {"fault": "latency"}, "alice",
        max_per_window=limits.get("max_per_window", 5), window_seconds=60,
    )


class TestIncidents:
    def test_an_incident_is_created_then_merged_and_its_severity_only_rises(self, store):
        _first, created = store.upsert_incident("inc-1", "Slow", "medium", "svc:a", evidence())
        again, created_again = store.upsert_incident("inc-2", "Down", "critical", "svc:a", evidence("down"))

        assert (created, created_again) == (True, False)
        assert again["id"] == "inc-1"
        assert again["severity"] == "critical"
        assert again["title"] == "Down"
        assert [e["rule"] for e in again["data"]["evidence"]] == ["latency", "down"]
        assert [e["kind"] for e in store.events("inc-1")] == ["detected", "severity_raised", "signal"]

    def test_the_status_moves_once_from_the_expected_one(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())

        assert store.transition_status("inc-1", "open", "investigating") is True
        assert store.transition_status("inc-1", "open", "investigating") is False
        assert store.get_incident("inc-1")["status"] == "investigating"

    def test_merge_keeps_unnamed_keys_and_honours_only_if_status(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())

        assert store.merge_incident("inc-1", {"x": 1}, only_if_status=["closed"]) is None
        merged = store.merge_incident("inc-1", {"x": 1}, status="approved")

        assert merged["status"] == "approved"
        assert merged["data"]["x"] == 1
        assert merged["data"]["latest_evidence"]["rule"] == "latency"

    def test_listing_orders_open_work_first_and_filters_and_pages(self, store):
        for index, (status, severity) in enumerate(
            [("resolved", "low"), ("open", "high"), ("investigating", "high")]
        ):
            store.upsert_incident(f"inc-{index}", f"Checkout_{index} 50%", severity, f"svc:{index}", evidence())
            store.update_incident(f"inc-{index}", status=status)

        rows, total = store.query_incidents()
        assert (total, [r["status"] for r in rows]) == (3, ["open", "investigating", "resolved"])
        assert store.query_incidents(severity="low")[1] == 1
        assert store.query_incidents(status="open")[0][0]["id"] == "inc-1"
        # LIKE wildcards in the search are literal.
        assert store.query_incidents(search="_1 50%")[1] == 1
        assert store.query_incidents(search="CHECKOUT_")[1] == 3
        assert store.query_incidents(search="%")[1] == 3
        assert store.query_incidents(search="x%y")[1] == 0
        page, _ = store.query_incidents(offset=2, limit=1)
        assert [r["id"] for r in page] == ["inc-0"]
        assert [i["id"] for i in store.list_incidents(limit=2)] == ["inc-1", "inc-2"]
        assert {i["id"] for i in store.active_incidents()} == {"inc-1", "inc-2"}

    def test_a_summary_carries_the_verification_state_and_the_runbooks_cited(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())
        store.merge_incident(
            "inc-1",
            {
                "investigation": {
                    "hypothesis": "bad deploy",
                    "evidence": [
                        {"source": "runbook", "label": "latency.md"},
                        {"source": "runbook", "label": "latency.md"},
                        {"source": "metrics", "label": "p99"},
                    ],
                },
                "remediation": {"verification": {"state": "verified"}},
            },
        )
        store.upsert_incident("inc-2", "Plain", "low", "svc:b", evidence())

        rows = {r["id"]: r for r in store.query_incidents()[0]}

        assert rows["inc-1"]["data"] == {
            "remediation": {"verification": {"state": "verified"}},
            "investigation": {"evidence": [{"source": "runbook", "label": "latency.md"}]},
        }
        assert rows["inc-2"]["data"] == {}
        assert store.investigated_count() == 1

    def test_similar_incidents_are_the_finished_ones_with_the_same_root(self, store):
        for index in range(3):
            store.upsert_incident(f"old-{index}", "Slow", "high", "svc:a", evidence())
            store.merge_incident(
                f"old-{index}",
                {
                    "investigation": {"hypothesis": f"h{index}", "confidence": 0.5 + index / 10},
                    "recommendation": {
                        "action": "clear_fault", "target": "checkout", "parameters": {"fault": "latency"},
                    },
                    "remediation": {"verification": {"state": "verified"}},
                    "resolution": {"note": "fixed"},
                },
                status="resolved",
                resolved_at=f"2026-01-0{index + 1}T00:00:00+00:00",
            )
        store.upsert_incident("now", "Slow", "high", "svc:a", evidence())

        found = store.similar_incidents("svc:a", "now", limit=2)

        assert [f["id"] for f in found] == ["old-2", "old-1"]
        assert found[0]["hypothesis"] == "h2"
        assert found[0]["confidence"] == pytest.approx(0.7)
        assert (found[0]["action"], found[0]["target"], found[0]["fault"]) == (
            "clear_fault", "checkout", "latency",
        )
        assert (found[0]["verification"], found[0]["resolution_note"]) == ("verified", "fixed")

    def test_a_related_incident_with_another_root_is_found_by_its_text(self, store):
        for incident_id, title, root in (
            ("pool", "Payments database timeouts", "svc:payments"),
            ("disk", "Disk filling", "svc:search"),
            ("now", "Orders database timeouts", "svc:orders"),
        ):
            store.upsert_incident(incident_id, title, "high", root, {"rule": incident_id})
        for incident_id in ("pool", "disk"):
            store.update_incident(incident_id, status="resolved", resolved_at="2026-01-01T00:00:00+00:00")

        assert [f["id"] for f in store.similar_incidents("svc:orders", "now")] == ["pool"]

    def test_every_incident_is_exported_oldest_first_in_batches(self, store):
        for index in range(5):
            store.upsert_incident(f"inc-{index}", "t", "low", f"svc:{index}", evidence())

        assert [i["id"] for i in store.iter_incidents(batch_size=2)] == [f"inc-{i}" for i in range(5)]

    def test_events_are_paged_backwards_and_counted(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())
        for index in range(5):
            store.add_event("inc-1", "note", f"n{index}", {"i": index})

        latest = store.events("inc-1", limit=3)
        earlier = store.events("inc-1", limit=3, before_id=latest[0]["id"])

        assert [e["message"] for e in latest] == ["n2", "n3", "n4"]
        assert [e["message"] for e in earlier] == ["Incident detected: Slow", "n0", "n1"]
        assert latest[0]["data"] == {"i": 2}
        assert store.count_events("inc-1") == 6
        assert store.event_counts(["note", "detected"]) == {"note": 5, "detected": 1}
        assert store.incident_status_counts() == {"open": 1}

    def test_a_nul_character_in_evidence_does_not_break_listing(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence(line="bad\x00line"))
        store.upsert_incident("inc-2", "Slow", "high", "svc:b", evidence())

        assert store.query_incidents()[1] == 2
        assert store.investigated_count() == 0

    def test_resolved_durations_and_pruning(self, store):
        store.upsert_incident("old", "t", "low", "svc:a", evidence())
        store.merge_incident("old", status="resolved", resolved_at="2020-01-01T00:00:30+00:00")
        store.update_incident("old", last_seen="2020-01-01T00:00:00+00:00")
        store.db.execute("UPDATE incidents SET first_seen = ? WHERE id = 'old'", ("2020-01-01T00:00:00+00:00",))
        store.db.commit()
        store.upsert_incident("live", "t", "low", "svc:b", evidence())

        assert store.resolved_durations() == [30.0]
        assert store.prune(older_than_days=30) == {"incidents": 1, "events": 1, "executions": 0}
        assert [i["id"] for i in store.active_incidents()] == ["live"]


class TestExecutions:
    def test_a_key_is_claimed_once_and_the_target_is_busy_meanwhile(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())

        assert claim(store)[0] == "claimed"
        assert claim(store)[0] == "existing"
        outcome, other = claim(store, key="k2")

        assert (outcome, other["idempotency_key"]) == ("target_busy", "k1")
        assert store.get_execution("k1")["state"] == ExecutionState.IN_FLIGHT
        assert store.get_execution("k1")["parameters"] == {"fault": "latency"}

    def test_a_failed_claim_can_be_retried_and_a_finished_one_cannot(self, store):
        assert claim(store)[0] == "claimed"
        store.finish_execution("k1", ExecutionState.FAILED.value, 3, {"error": "boom"})

        assert store.get_execution("k1")["detail"] == {"error": "boom"}
        assert claim(store)[0] == "claimed"
        store.finish_execution("k1", ExecutionState.SUCCEEDED.value, 1, {"ok": True})
        assert claim(store)[0] == "existing"
        assert [e["idempotency_key"] for e in store.executions("inc-1")] == ["k1"]

    def test_the_rate_limit_counts_executions_in_the_window(self, store):
        assert claim(store, "k1", max_per_window=1)[0] == "claimed"
        store.finish_execution("k1", ExecutionState.SUCCEEDED.value, 1, {})

        outcome, oldest = claim(store, "k2", max_per_window=1)

        assert (outcome, oldest["idempotency_key"]) == ("rate_limited", "k1")

    def test_the_database_allows_one_in_flight_execution_per_target(self, store):
        assert claim(store)[0] == "claimed"

        with pytest.raises(INTEGRITY_ERRORS):
            store.db.execute(
                "INSERT INTO remediation_executions(idempotency_key,incident_id,action,target,"
                "approver,state,started_at) VALUES('k9','inc-1','a','checkout','bob','in_flight','t')"
            )
        store.db.rollback()
        # The failed statement left the connection usable.
        assert store.get_execution("k1") is not None

    def test_executions_interrupted_by_a_crash_are_recovered(self, store):
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())
        store.update_incident("inc-1", status="executing")
        claim(store)

        assert store.recover_interrupted_executions() == ["inc-1"]

        assert store.get_incident("inc-1")["status"] == "approved"
        assert store.get_execution("k1")["state"] == ExecutionState.UNKNOWN
        assert store.events("inc-1")[-1]["kind"] == "recovery"


class TestPrincipalsAndAudit:
    def test_principal_names_are_unique_ignoring_case_and_listed_that_way(self, store):
        created = store.create_principal("Bob", "viewer", "hash-b")
        store.create_principal("alice", "admin", "hash-a")

        assert created["name"] == "Bob"
        assert created["disabled"] is False
        for name, token in (("BOB", "other"), ("carol", "hash-b")):
            with pytest.raises(INTEGRITY_ERRORS):
                store.create_principal(name, "viewer", token)
        assert [p["name"] for p in store.list_principals()] == ["alice", "Bob"]
        assert store.principal_by_token_hash("hash-b") == {"id": created["id"], "name": "Bob", "role": "viewer"}

        assert store.set_principal_disabled(created["id"], True)["disabled"] is True
        assert store.principal_by_token_hash("hash-b") is None
        assert store.rotate_principal_token(created["id"], "hash-c")["name"] == "Bob"
        assert store.set_principal_disabled(9999, True) is None

    def test_audit_entries_filter_page_prune_and_forget_addresses(self, store):
        store.add_audit("approve", {"incident_id": "inc-1", "approver": "Alice"}, client_ip="203.0.113.9", request_id="r1")
        store.add_audit("login", {"principal": "alice"}, client_ip="203.0.113.9")
        store.add_audit("other", {"principal": "bob"}, client_ip="198.51.100.1")

        everything, total = store.audit_entries()
        only, only_total = store.audit_entries(action="approve", incident_id="inc-1", approver="Alice")

        assert total == 3
        assert [e["action"] for e in everything] == ["other", "login", "approve"]
        assert (only_total, only[0]["request_id"]) == (1, "r1")
        assert store.audit_entries(limit=1, offset=1)[0][0]["action"] == "login"
        assert store.erase_audit_identity("ALICE") == 2
        assert [e.get("client_ip") for e in store.audit_entries()[0]] == ["198.51.100.1", None, None]
        assert store.prune_audit(older_than_days=0) == 3


class TestNotifications:
    def test_pauses_and_windows_persist_per_destination(self, store):
        store.set_notification_paused("slack", True)
        store.set_notification_windows("webhook", "22:00-07:00")
        store.set_notification_paused("slack", False)
        store.set_notification_windows("webhook", None)
        store.set_notification_windows("slack", "01:00-02:00")

        assert store.notification_pauses() == {"slack": False, "webhook": False}
        assert store.notification_windows() == {"slack": "01:00-02:00"}

    def test_the_delivery_log_is_filtered_and_bounded(self, store):
        for index in range(205):
            store.record_notification_delivery(
                "slack" if index % 2 else "webhook", "detected", "sent", "inc-1", at=f"2026-01-01T00:00:{index % 60:02d}"
            )

        assert len(store.notification_deliveries(limit=500)) == 100
        assert {d["destination"] for d in store.notification_deliveries(destination="slack")} == {"slack"}
        assert store.notification_deliveries(result="failed") == []
        assert store.clear_notification_deliveries() == 200


class TestSchema:
    def test_reopening_keeps_the_data_and_never_reapplies_migrations(self, make_store):
        first = make_store()
        first.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())

        second = make_store()

        assert second.get_incident("inc-1")["title"] == "Slow"

    def test_a_schema_newer_than_the_build_is_refused(self, make_store):
        first = make_store()
        if isinstance(first, PostgresStore):
            first.db.execute("UPDATE aegis_schema SET version = ?", (len(MIGRATIONS) + 1,))
            first.db.commit()
        else:
            first.db.execute(f"PRAGMA user_version = {len(MIGRATIONS) + 1}")

        with pytest.raises(RuntimeError, match="newer than this build"):
            make_store()


class TestPostgres:
    def test_concurrent_starts_apply_each_migration_once(self, postgres_url):
        stores, errors = [], []

        def start():
            try:
                stores.append(PostgresStore(postgres_url))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=start) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert errors == []
        version = stores[0].db.execute("SELECT version FROM aegis_schema").fetchall()
        assert [row["version"] for row in version] == [len(MIGRATIONS)]
        for store in stores:
            store.close()

    def test_the_connection_is_reopened_after_the_server_drops_it(self, postgres_url):
        store = PostgresStore(postgres_url)
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())
        with psycopg.connect(postgres_url, autocommit=True) as admin:
            admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE application_name = 'aegis' AND pid <> pg_backend_pid()"
            )

        with pytest.raises(psycopg.Error):
            store.ping()
        store.ping()

        assert store.get_incident("inc-1")["title"] == "Slow"
        store.close()

    def test_a_failed_statement_does_not_poison_the_transaction(self, postgres_url):
        store = PostgresStore(postgres_url)

        with pytest.raises(psycopg.Error):
            store.db.execute("SELECT * FROM no_such_table")

        assert store.query_incidents() == ([], 0)
        store.close()

    def test_the_store_reports_size_and_counts_changes(self, postgres_url):
        store = PostgresStore(postgres_url)
        before = store.change_count

        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())

        assert store.size_bytes() > 0
        assert store.change_count > before
        after = store.change_count
        store.ping()
        assert store.change_count == after
        store.close()

    def test_an_idle_store_holds_no_open_transaction(self, postgres_url):
        store = PostgresStore(postgres_url)
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", evidence())
        store.query_incidents()
        store.get_incident("inc-1")

        with psycopg.connect(postgres_url, autocommit=True) as admin:
            states = admin.execute(
                "SELECT state FROM pg_stat_activity WHERE application_name = 'aegis'"
            ).fetchall()

        assert [row[0] for row in states] == ["idle"]
        store.close()

    def test_the_investigated_count_uses_the_partial_index(self, postgres_url):
        store = PostgresStore(postgres_url)
        store.db.execute("SET enable_seqscan = off")
        plan = " ".join(
            row[0] for row in store.db.execute("EXPLAIN " + store._investigated_count_sql).fetchall()
        )

        assert "incidents_investigated_idx" in plan
        store.close()

    def test_json_documents_round_trip_unchanged(self, postgres_url):
        store = PostgresStore(postgres_url)
        data = {"text": "é — \u2603 % ?", "nested": {"n": [1, 2.5, None, True]}}
        store.upsert_incident("inc-1", "Slow", "high", "svc:a", data)

        stored = store.get_incident("inc-1")["data"]["latest_evidence"]

        assert stored == data
        assert json.dumps(stored, sort_keys=True) == json.dumps(data, sort_keys=True)
        store.close()
