from aegis.storage import NOTIFICATION_HISTORY_LIMIT, Store, utc_now


def test_similar_incidents_returns_finished_incidents_with_the_same_root(tmp_path):
    store = Store(str(tmp_path / "aegis.db"))
    store.upsert_incident("inc-memory-old", "old", "high", "dependency:inventory", {"v": 1})
    store.merge_incident(
        "inc-memory-old",
        {
            "investigation": {"hypothesis": "Inventory failed before.", "confidence": "high"},
            "recommendation": {
                "action": "clear_fault",
                "target": "inventory",
                "parameters": {"fault": "dependency"},
            },
            "remediation": {"verification": {"state": "verified"}},
            "resolution": {"note": "Cleared by hand."},
        },
    )
    store.update_incident("inc-memory-old", status="resolved", resolved_at=utc_now())
    store.upsert_incident("inc-memory-new", "new", "high", "dependency:inventory", {"v": 2})
    store.upsert_incident("inc-memory-other", "other", "high", "service:checkout", {"v": 3})
    store.update_incident("inc-memory-other", status="resolved", resolved_at=utc_now())

    similar = store.similar_incidents("dependency:inventory", "inc-memory-new", 5)

    assert [item["id"] for item in similar] == ["inc-memory-old"]
    assert similar[0]["hypothesis"] == "Inventory failed before."
    assert similar[0]["action"] == "clear_fault"
    assert similar[0]["fault"] == "dependency"
    assert similar[0]["verification"] == "verified"
    assert similar[0]["resolution_note"] == "Cleared by hand."


def test_notification_pause_state_survives_a_reopen(tmp_path):
    path = str(tmp_path / "aegis.db")
    store = Store(path)
    store.set_notification_paused("slack", True)
    store.set_notification_paused("webhook", False)
    store.close()

    reopened = Store(path)
    try:
        assert reopened.notification_pauses() == {"slack": True, "webhook": False}
    finally:
        reopened.close()


def test_saved_quiet_windows_survive_a_reopen_and_can_be_cleared(tmp_path):
    path = str(tmp_path / "aegis.db")
    store = Store(path)
    store.set_notification_paused("slack", True)
    store.set_notification_windows("slack", "22:00-07:00")
    store.set_notification_windows("webhook", "")
    store.close()

    reopened = Store(path)
    try:
        assert reopened.notification_windows() == {"slack": "22:00-07:00", "webhook": ""}
        # Saving windows for a paused destination must not resume it.
        assert reopened.notification_pauses() == {"slack": True, "webhook": False}

        reopened.set_notification_windows("slack", None)
        assert reopened.notification_windows() == {"webhook": ""}
    finally:
        reopened.close()


def test_notification_history_is_newest_first_and_bounded(tmp_path):
    store = Store(str(tmp_path / "aegis.db"))
    try:
        for index in range(NOTIFICATION_HISTORY_LIMIT + 5):
            store.record_notification_delivery(
                "slack", "incident.opened", "delivered", f"inc-{index}"
            )

        newest = store.notification_deliveries(5)
        assert [row["incident_id"] for row in newest] == [
            f"inc-{index}" for index in range(NOTIFICATION_HISTORY_LIMIT + 4, NOTIFICATION_HISTORY_LIMIT - 1, -1)
        ]
        with store.lock:
            count = store.db.execute("SELECT COUNT(*) FROM notification_deliveries").fetchone()[0]
        assert count == NOTIFICATION_HISTORY_LIMIT
    finally:
        store.close()


def test_notification_history_can_be_filtered_by_destination_and_result(tmp_path):
    store = Store(str(tmp_path / "aegis.db"))
    try:
        store.record_notification_delivery(
            "slack", "incident.opened", "delivered", "inc-1", at="2026-01-01T00:00:00+00:00"
        )
        store.record_notification_delivery(
            "slack", "incident.opened", "failed", "inc-2", at="2026-01-02T00:00:00+00:00"
        )
        store.record_notification_delivery(
            "webhook", "incident.opened", "delivered", "inc-3", at="2026-01-03T00:00:00+00:00"
        )

        assert [
            row["incident_id"]
            for row in store.notification_deliveries(destination="slack")
        ] == ["inc-2", "inc-1"]
        assert [
            row["incident_id"]
            for row in store.notification_deliveries(result="delivered")
        ] == ["inc-3", "inc-1"]
        assert [
            row["incident_id"]
            for row in store.notification_deliveries(
                destination="slack", result="delivered"
            )
        ] == ["inc-1"]
        assert [
            row["incident_id"]
            for row in store.notification_deliveries(since="2026-01-02")
        ] == ["inc-3", "inc-2"]
        assert [
            row["incident_id"]
            for row in store.notification_deliveries(until="2026-01-02")
        ] == ["inc-2", "inc-1"]
        assert store.clear_notification_deliveries() == 3
        assert store.notification_deliveries() == []
        assert store.clear_notification_deliveries() == 0
    finally:
        store.close()


def test_same_root_cause_is_correlated_into_one_incident(tmp_path):
    # Interval 0 records an event for every update; throttling is covered in test_signal_events.py.
    store = Store(str(tmp_path / "aegis.db"), signal_event_interval=0)
    first, created = store.upsert_incident(
        "inc-a", "errors", "high", "dependency:inventory", {"value": 1}
    )
    second, created_again = store.upsert_incident(
        "inc-b", "latency", "medium", "dependency:inventory", {"value": 2}
    )
    assert created is True
    assert created_again is False
    assert first["id"] == second["id"] == "inc-a"
    assert len(store.events("inc-a")) == 2
    assert len(second["data"]["evidence"]) == 2
    assert second["data"]["latest_evidence"] == {"value": 2}
