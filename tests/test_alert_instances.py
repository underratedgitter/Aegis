"""Alert instance state in the store, on SQLite and PostgreSQL.

The PostgreSQL cases run when AEGIS_TEST_DATABASE_URL names a database (see conftest.py).
"""

import threading
from functools import partial

from aegis.alert_instances import identify
from aegis.storage import utc_now

ROOT = "alertmanager:PodCrashLooping:payments"
RESOLVABLE = {"open", "investigating"}


def instance(name, starts_at="2026-01-01T00:00:00Z"):
    return identify(f"fp-{name}", {"pod": name}, starts_at)


def fire(store, name, incident_id=None, **options):
    return store.record_alert(
        incident_id or f"inc-{name}", "Crash loop", "high", ROOT, {"source": "alertmanager"},
        instance(name, **options), reopen_seconds=300,
    )


def resolve(store, name, **options):
    return store.resolve_alert(ROOT, instance(name, **options), resolvable=RESOLVABLE)


def test_the_instance_state_survives_a_restart(make_store):
    first = make_store()
    fire(first, "a")
    fire(first, "b")
    resolve(first, "b")

    second = make_store()

    incident, outcome = resolve(second, "a")
    assert outcome == "resolved" and incident["status"] == "resolved"


def together(*steps):
    """Run the steps at the same moment and wait for them."""
    barrier = threading.Barrier(len(steps))

    def run(step):
        barrier.wait()
        step()

    threads = [threading.Thread(target=run, args=(step,)) for step in steps]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def test_a_resolution_concurrent_with_a_firing_never_loses_the_firing(make_store):
    one, two = make_store(), make_store()
    fire(one, "a")
    for round_number in range(20):
        name = f"b{round_number}"
        together(partial(resolve, one, "a"), partial(fire, two, name))

        active = one.find_active_by_root(ROOT)
        assert active is not None and active["data"]["alert_instances"][f"fp:fp-{name}"]["status"] == "firing"
        assert len(list(one.iter_incidents())) == 1
        fire(one, "a")
        resolve(one, name)


def test_concurrent_firings_of_many_instances_open_one_incident(make_store):
    stores = [make_store() for _ in range(4)]
    together(*(partial(fire, store, f"p{n}", f"inc-{n}") for n, store in enumerate(stores)))

    (incident,) = stores[0].iter_incidents()
    assert len(incident["data"]["alert_instances"]) == 4


def test_after_the_cooldown_a_new_incident_starts_with_only_its_own_instances(make_store):
    store = make_store()
    fire(store, "a")
    resolve(store, "a")
    store.update_incident("inc-a", resolved_at="2020-01-01T00:00:00+00:00")

    incident, outcome = fire(store, "b")

    assert outcome == "opened" and incident["id"] == "inc-b"
    assert list(incident["data"]["alert_instances"]) == ["fp:fp-b"]


def test_a_reopened_incident_from_an_earlier_release_is_left_to_a_person(make_store):
    """Its history holds the earlier episode, whose resolutions were already delivered."""
    store = make_store()
    for name in ("a", "b"):
        evidence = {"source": "alertmanager", "fingerprint": f"fp-{name}", "labels": {"pod": name}}
        store.upsert_incident("inc-old", "Crash loop", "high", ROOT, evidence)
    store.add_event("inc-old", "reopened", "Signal returned")

    incident, outcome = resolve(store, "b")

    assert outcome == "updated" and incident["data"]["alert_tracking_incomplete"]


def test_a_closed_incident_from_an_earlier_release_that_refires_is_left_to_a_person(make_store):
    store = make_store()
    evidence = {"source": "alertmanager", "fingerprint": "fp-b", "labels": {"pod": "b"}}
    store.upsert_incident("inc-old", "Crash loop", "high", ROOT, evidence)
    store.update_incident("inc-old", status="resolved", resolved_at=utc_now())

    fire(store, "a")
    incident, outcome = resolve(store, "a")

    assert outcome == "updated" and incident["data"]["alert_tracking_incomplete"]


def test_identity_uses_all_labels_without_a_fingerprint():
    many = {f"k{n:02}": "v" * 300 for n in range(30)}
    changed = {**many, "k29": "other"}

    assert identify("", many, "").key == identify("", dict(reversed(many.items())), "").key
    assert identify("", many, "").key != identify("", changed, "").key
    assert len(identify("", many, "").labels) == 8
    assert identify("abc", many, "0001-01-01T00:00:00Z").starts_at == ""
    assert identify("abc", many, "not a time").starts_at == ""
