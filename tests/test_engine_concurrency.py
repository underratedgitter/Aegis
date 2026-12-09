"""Signals are read concurrently on a bounded pool, and investigations run on a capped one."""

import threading
import time

from aegis import incidents
from aegis.incidents import RULES, IncidentEngine
from aegis.queries import CHECKOUT_ERROR_RATE, INVENTORY_DEPENDENCY_ERRORS
from aegis.settings import Settings
from aegis.storage import Store

DELAY = 0.15


class SlowTelemetry:
    """Answers from a mapping after a delay, and records how many reads overlapped."""

    def __init__(self, answers=None, delay=DELAY):
        self.answers = answers or {}
        self.delay = delay
        self._lock = threading.Lock()
        self.in_flight = 0
        self.peak = 0

    def prometheus_query(self, query):
        with self._lock:
            self.in_flight += 1
            self.peak = max(self.peak, self.in_flight)
        try:
            time.sleep(self.delay)
            return self.answers.get(query, {"value": 0.0})
        finally:
            with self._lock:
                self.in_flight -= 1

    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=30):
        return []


def make_engine(tmp_path, telemetry):
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"), runbook_dir="runbooks", detection_cycles=1
    )
    store = Store(settings.db_path)
    engine = IncidentEngine(settings, store, telemetry)
    engine._investigate = lambda incident_id: None
    return engine, store


def test_signals_are_read_concurrently_within_the_pool_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(incidents, "READ_WORKERS", 3)
    telemetry = SlowTelemetry()
    engine, _ = make_engine(tmp_path, telemetry)

    started = time.monotonic()
    engine.run_once()
    elapsed = time.monotonic() - started

    assert len(RULES) > 3
    assert 1 < telemetry.peak <= 3
    assert elapsed < DELAY * len(RULES) * 0.75  # a serial pass would take DELAY * len(RULES)


def test_concurrent_reads_open_the_same_incidents_as_a_serial_pass(tmp_path, monkeypatch):
    answers = {
        CHECKOUT_ERROR_RATE: {"value": 0.9},
        INVENTORY_DEPENDENCY_ERRORS: {"value": 1.0},
    }

    def cycle(workers, name):
        monkeypatch.setattr(incidents, "READ_WORKERS", workers)
        directory = tmp_path / name
        directory.mkdir()
        engine, _ = make_engine(directory, SlowTelemetry(answers, delay=0.01))
        fired = engine.run_once()
        return (
            [(i["root_cause_key"], i["title"], i["severity"], i["data"]["evidence"][0]["value"]) for i in fired],
            engine.signal_states,
        )

    serial = cycle(1, "serial")
    concurrent = cycle(8, "concurrent")

    assert serial[0]  # something fired, so the comparison means something
    assert concurrent == serial


class BlockingInvestigations:
    """Replaces the engine's investigation; records overlap and holds each one until released."""

    def __init__(self):
        self.release = threading.Event()
        self._lock = threading.Lock()
        self.running = 0
        self.peak = 0
        self.started: list[str] = []
        self.finished: list[str] = []

    def __call__(self, incident_id):
        with self._lock:
            self.running += 1
            self.peak = max(self.peak, self.running)
            self.started.append(incident_id)
        self.release.wait(5)
        with self._lock:
            self.running -= 1
            self.finished.append(incident_id)


def wait_until(condition, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not condition():
        time.sleep(0.01)
    return condition()


def test_investigation_threads_are_capped_and_the_rest_wait(tmp_path, monkeypatch):
    monkeypatch.setattr(incidents, "MAX_INVESTIGATIONS", 2)
    engine, _ = make_engine(tmp_path, SlowTelemetry(delay=0))
    work = engine._investigate = BlockingInvestigations()  # type: ignore[method-assign]
    ids = [f"inc-{n}" for n in range(5)]

    for incident_id in ids:
        engine._spawn_investigation(incident_id)

    assert wait_until(lambda: work.running == 2)
    time.sleep(0.1)  # a third thread would have started by now
    assert work.peak == 2
    work.release.set()
    assert wait_until(lambda: len(work.finished) == len(ids))
    engine.stop()
    assert sorted(work.finished) == ids
    assert work.peak == 2


def test_investigation_workers_are_daemon_threads(tmp_path):
    # A non-daemon worker would hold the process open through a slow LLM call at shutdown.
    engine, _ = make_engine(tmp_path, SlowTelemetry(delay=0))
    work = engine._investigate = BlockingInvestigations()  # type: ignore[method-assign]
    engine._spawn_investigation("inc-1")
    assert wait_until(lambda: work.running == 1)

    workers = [t for t in threading.enumerate() if t.name.startswith("aegis-investigate")]

    assert workers and all(t.daemon for t in workers)
    work.release.set()
    engine.stop()


def test_stopping_cancels_queued_investigations_and_waits_for_running_ones(tmp_path, monkeypatch):
    monkeypatch.setattr(incidents, "MAX_INVESTIGATIONS", 1)
    engine, _ = make_engine(tmp_path, SlowTelemetry(delay=0))
    work = engine._investigate = BlockingInvestigations()  # type: ignore[method-assign]
    for incident_id in ("inc-1", "inc-2", "inc-3"):
        engine._spawn_investigation(incident_id)
    assert wait_until(lambda: work.started == ["inc-1"])
    threading.Timer(0.2, work.release.set).start()

    engine.stop()

    # The running one finished; the queued ones never started and stay "investigating",
    # which is what _resume_interrupted_investigations picks up on the next start.
    assert work.finished == ["inc-1"]
    assert work.started == ["inc-1"]
