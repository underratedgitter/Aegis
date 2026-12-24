"""More than one control-plane replica on one database: one leader, and no step done twice.

The same cases run on SQLite (several connections to one file) and, when AEGIS_TEST_DATABASE_URL
names a database, on PostgreSQL. Cases that need PostgreSQL's row and advisory locks run there only.
"""

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from approvals import approve_for_claim, finish, reserve

from aegis.leadership import LeaderElection
from aegis.models import ExecutionState
from aegis.settings import Settings
from aegis.storage import Store
from aegis.supervisor import SupervisedEngine

REPLICAS = 8
PARAMS = {"fault": "cpu"}


def on_postgres(make_store):
    return type(make_store()).__name__ == "PostgresStore"


@pytest.fixture
def postgres_only(make_store):
    if not on_postgres(make_store):
        pytest.skip("needs PostgreSQL's row and advisory locks")


def race(make_store, work, replicas=REPLICAS):
    """Run `work(store)` on its own store and thread per replica, all released at once."""
    stores = [make_store(signal_event_interval=0) for _ in range(replicas)]
    barrier = threading.Barrier(replicas)

    def run(store):
        barrier.wait(timeout=10)
        return work(store)

    with ThreadPoolExecutor(replicas) as pool:
        return stores, list(pool.map(run, stores))


def claim(store, key="k1", target="checkout", approval=None):
    return reserve(
        store, key, "inc-1", "clear_fault", target, {"fault": "latency"}, "alice",
        approval=approval, max_per_window=100, window_seconds=60,
    )[0]


class TestLease:
    def test_one_holder_at_a_time(self, store):
        assert store.acquire_lease("engine", "a", 30) is True
        assert store.acquire_lease("engine", "b", 30) is False
        assert store.lease_holder("engine") == "a"

    def test_the_holder_renews_its_own_lease(self, store):
        store.acquire_lease("engine", "a", 30)

        assert store.acquire_lease("engine", "a", 30) is True
        assert store.acquire_lease("engine", "b", 30) is False

    def test_a_lapsed_lease_is_taken_over(self, store):
        store.acquire_lease("engine", "a", -1)

        assert store.acquire_lease("engine", "b", 30) is True
        assert store.lease_holder("engine") == "b"
        assert store.acquire_lease("engine", "a", 30) is False

    def test_only_the_holder_releases_it(self, store):
        store.acquire_lease("engine", "a", 30)

        store.release_lease("engine", "b")
        assert store.lease_holder("engine") == "a"
        store.release_lease("engine", "a")

        assert store.lease_holder("engine") is None
        assert store.acquire_lease("engine", "b", 30) is True

    def test_a_lapsed_lease_reads_as_no_holder(self, store):
        store.acquire_lease("engine", "a", -1)

        assert store.lease_holder("engine") is None

    def test_replicas_racing_for_a_lease_elect_exactly_one(self, make_store):
        _, results = race(make_store, lambda store: store.acquire_lease("engine", f"r{id(store)}", 30))

        assert results.count(True) == 1

    def test_only_a_shared_database_elects_a_leader(self, make_store):
        assert make_store().shared is on_postgres(make_store)


class TestClaims:
    def test_replicas_claiming_one_key_get_one_claim(self, make_store):
        approval = approve_for_claim(make_store())
        stores, outcomes = race(make_store, lambda store: claim(store, approval=approval))

        assert outcomes.count("claimed") == 1
        assert set(outcomes) <= {"claimed", "existing", "target_busy"}
        assert len(stores[0].executions("inc-1")) == 1

    def test_replicas_claiming_different_keys_on_one_target_get_one_claim(self, make_store):
        approval = approve_for_claim(make_store())
        stores, outcomes = race(make_store, lambda store: claim(store, f"k{id(store)}", approval=approval))

        assert outcomes.count("claimed") == 1
        assert set(outcomes) <= {"claimed", "target_busy"}
        assert [e["state"] for e in stores[0].executions("inc-1")] == [ExecutionState.IN_FLIGHT]

    def test_replicas_retrying_one_failed_key_get_one_claim(self, make_store):
        first = make_store()
        assert claim(first) == "claimed"
        finish(first, "k1", ExecutionState.FAILED, 3, {"error": "boom"})
        approval = first.get_incident("inc-1")["data"]["approval"]

        _, outcomes = race(make_store, lambda store: claim(store, approval=approval))

        assert outcomes.count("claimed") == 1
        assert set(outcomes) <= {"claimed", "existing", "target_busy"}

    def test_the_loser_of_a_claim_race_gets_the_winners_row(self, make_store, monkeypatch):
        winner, loser = make_store(), make_store()
        for name in ("get_execution", "_in_flight"):
            real = getattr(loser, name)
            calls = []

            # The loser's checks ran just before the winner's claim landed: its first look sees nothing.
            def stale(*args, real=real, calls=calls):
                calls.append(1)
                return None if len(calls) == 1 else real(*args)

            monkeypatch.setattr(loser, name, stale)
        assert claim(winner) == "claimed"

        outcome, row = reserve(loser, "k1", target="checkout", approver="bob", owner="run-2")

        assert outcome == "existing"
        assert row["idempotency_key"] == "k1"
        assert len(winner.executions("inc-1")) == 1


class TestIncidents:
    def test_replicas_opening_one_incident_open_one(self, make_store, postgres_only):
        stores, results = race(
            make_store,
            lambda store: store.upsert_incident(
                f"inc-{id(store)}", "Slow", "high", "svc:a", {"rule": "latency"}
            )[1],
        )

        assert results.count(True) == 1
        assert len(stores[0].active_incidents()) == 1

    def test_concurrent_merges_keep_every_key(self, make_store, postgres_only):
        make_store().upsert_incident("inc-1", "Slow", "high", "svc:a", {"rule": "latency"})
        numbers = iter(range(REPLICAS))
        lock = threading.Lock()

        def merge(store):
            with lock:
                number = next(numbers)
            store.merge_incident("inc-1", {f"key{number}": number})

        stores, _ = race(make_store, merge)

        data = stores[0].get_incident("inc-1")["data"]
        assert {key for key in data if key.startswith("key")} == {f"key{n}" for n in range(REPLICAS)}


class TestFailoverRecovery:
    """A new leader finishes a crashed replica's work, never a live replica's."""

    def claimed(self, store, key="k1", incident="inc-1"):
        return reserve(store, key, incident, parameters=PARAMS)

    def age(self, store, seconds):
        old = (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()
        store.db.execute("UPDATE remediation_executions SET started_at = ?", (old,))
        store.db.commit()

    def cutoff(self, seconds=300):
        return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()

    def test_a_run_a_live_replica_is_executing_is_left_alone(self, make_store):
        a, b = make_store(), make_store()
        self.claimed(a)

        assert b.recover_interrupted_executions(stale_before=self.cutoff()) == []

        assert b.get_execution("k1")["state"] == ExecutionState.IN_FLIGHT
        assert b.get_incident("inc-1")["status"] == "executing"

    def test_a_run_a_crashed_replica_left_in_flight_is_recovered(self, make_store):
        a, b = make_store(), make_store()
        self.claimed(a)
        self.age(a, 600)

        assert b.recover_interrupted_executions(stale_before=self.cutoff()) == ["inc-1"]

        assert b.get_execution("k1")["state"] == ExecutionState.UNKNOWN
        assert b.get_incident("inc-1")["status"] == "approved"

    def test_only_the_stale_run_is_recovered_when_two_are_in_flight(self, make_store):
        a, b = make_store(), make_store()
        self.claimed(a, "old", "inc-old")
        self.age(a, 600)
        reserve(a, "new", "inc-new", target="checkout", parameters=PARAMS)

        assert b.recover_interrupted_executions(stale_before=self.cutoff()) == ["inc-old"]

        assert (b.get_execution("old")["state"], b.get_execution("new")["state"]) == (
            ExecutionState.UNKNOWN,
            ExecutionState.IN_FLIGHT,
        )

    def test_a_run_that_just_succeeded_is_not_recovered_from_under_its_replica(self, make_store):
        a, b = make_store(), make_store()
        self.claimed(a)
        # An earlier release wrote the result and the incident in two steps.
        a.db.execute(
            "UPDATE remediation_executions SET state = 'succeeded', finished_at = ?", (datetime.now(UTC).isoformat(),)
        )
        a.db.commit()

        assert b.recover_interrupted_executions(stale_before=self.cutoff()) == []

        assert b.get_incident("inc-1")["status"] == "executing"

    def test_a_crash_too_recent_to_take_over_at_the_promotion_is_recovered_later(self, replica):
        a, b = replica("a"), replica("b")
        self.claimed(a.store)
        b._on_lead = lambda: b.store.recover_interrupted_executions(stale_before=self.cutoff())
        b._supervise_cycle()
        assert b.store.get_incident("inc-1")["status"] == "executing"

        self.age(a.store, 600)
        b._supervise_cycle()

        assert b.store.get_incident("inc-1")["status"] == "approved"
        assert b.cycles == 2

    def test_a_promotion_runs_the_takeover_once_and_survives_its_failure(self, replica):
        a = replica("a")
        calls = []

        def takeover():
            calls.append(1)
            raise RuntimeError("takeover failed")

        a._on_promoted = takeover
        a._supervise_cycle()
        a._supervise_cycle()

        assert (len(calls), a.cycles) == (1, 2)

    def test_a_standby_that_lost_the_database_is_degraded_not_healthy(self, replica, monkeypatch):
        a = replica("a")
        a._supervise_cycle()

        def down(*args):
            raise sqlite3.OperationalError("database is gone")

        monkeypatch.setattr(a.store, "acquire_lease", down)
        a._supervise_cycle()

        assert a.status().consecutive_failures == 1
        assert a.status().last_error == "OperationalError"


class CountingEngine(SupervisedEngine):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cycles = 0
        self.resumed = 0
        self.delay = 0.0

    def run_once(self):
        self.cycles += 1
        time.sleep(self.delay)
        return []

    def _resume_interrupted_investigations(self):
        self.resumed += 1


class FakeTelemetry:
    def prometheus_query(self, query):
        return {"value": 0.0}


@pytest.fixture
def replica(make_store):
    """Builds control-plane replicas on one database; each has its own store connection."""
    built = []

    def build(name, ttl=30):
        store = make_store()
        engine = CountingEngine(
            Settings(), store, FakeTelemetry(), election=LeaderElection(store, ttl, holder=name)
        )
        built.append(engine)
        return engine

    return build


class TestElection:
    def test_only_the_leader_runs_cycles(self, replica):
        a, b = replica("a"), replica("b")

        a._supervise_cycle()
        b._supervise_cycle()
        a._supervise_cycle()

        assert (a.cycles, b.cycles) == (2, 0)
        assert (a.status().role, b.status().role) == ("leader", "standby")
        assert b.status().last_success_at is not None  # a standby heartbeats, so it is not stalled

    def test_a_standby_takes_over_when_the_leader_steps_down(self, replica):
        a, b = replica("a"), replica("b")
        a._supervise_cycle()
        b._supervise_cycle()

        a.election.release()
        b._supervise_cycle()
        a._supervise_cycle()

        assert (a.cycles, b.cycles) == (1, 1)
        assert (a.status().role, b.status().role) == ("standby", "leader")

    def test_a_standby_takes_over_when_the_lease_lapses(self, replica):
        a, b = replica("a", ttl=-1), replica("b")
        a._supervise_cycle()

        b._supervise_cycle()
        a._supervise_cycle()

        assert (a.cycles, b.cycles) == (1, 1)

    def test_a_leader_that_cannot_reach_the_database_stops_leading(self, replica, monkeypatch):
        a = replica("a")
        a._supervise_cycle()

        def down(*args):
            raise sqlite3.OperationalError("database is gone")

        monkeypatch.setattr(a.store, "acquire_lease", down)
        a._supervise_cycle()

        assert a.cycles == 1
        assert a.status().role == "standby"

    def test_interrupted_investigations_resume_once_when_a_replica_becomes_leader(self, replica):
        a = replica("a")

        a._supervise_cycle()
        a._supervise_cycle()

        assert a.resumed == 1

    def test_a_standby_does_not_resume_investigations(self, replica):
        a, b = replica("a"), replica("b")
        a._supervise_cycle()

        b._supervise_cycle()

        assert b.resumed == 0

    def test_stopping_releases_the_lease(self, replica):
        a = replica("a")
        a._supervise_cycle()

        a.stop(timeout=1)

        assert a.store.lease_holder("engine") is None

    def test_the_lease_is_kept_while_a_cycle_runs_long(self, replica, monkeypatch):
        a = replica("a")
        a.delay = 0.4
        a.election.renew_interval = 0.05
        renewals = []
        renew = a.election.renew
        monkeypatch.setattr(a.election, "renew", lambda: renewals.append(1) or renew())

        a._supervise_cycle()

        assert len(renewals) > 3

    def test_a_single_process_engine_runs_without_an_election(self, tmp_path):
        engine = CountingEngine(Settings(), Store(str(tmp_path / "a.db")), FakeTelemetry())

        engine._supervise_cycle()

        assert (engine.cycles, engine.status().role) == (1, "single")
