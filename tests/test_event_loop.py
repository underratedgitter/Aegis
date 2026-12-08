"""A slow or locked store must not stall the event loop that serves every request."""

import asyncio
import threading
import time

import httpx
import pytest

from aegis import control_plane
from aegis.control_plane import app, store
from aegis.rbac import hash_token

HOLD_SECONDS = 1.5
# Well under HOLD_SECONDS: a blocked loop cannot answer before the lock is released.
FAST_SECONDS = 0.5


@pytest.fixture
def viewer(monkeypatch):
    """A named viewer token on a control plane that requires a key."""
    monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
    control_plane._auth_failures.reset()
    token = "viewer-token-for-the-event-loop-test"
    principal = store.create_principal("loop-viewer", "viewer", hash_token(token))
    yield token
    with store.lock:
        store.db.execute("DELETE FROM principals WHERE id = ?", (principal["id"],))
        store.db.commit()
    control_plane._auth_failures.reset()


def _hold_store_lock(seconds: float) -> threading.Thread:
    """Hold the store lock from another thread (an RLock would re-enter on the caller's own)."""
    acquired = threading.Event()

    def hold() -> None:
        with store.lock:
            acquired.set()
            time.sleep(seconds)

    holder = threading.Thread(target=hold)
    holder.start()
    assert acquired.wait(5)
    return holder


async def _healthz_while_a_viewer_request_waits_on_the_store(token: str) -> tuple[float, int]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        started = time.perf_counter()
        waiting = asyncio.create_task(
            client.get("/api/incidents", headers={"Authorization": f"Bearer {token}"})
        )
        await asyncio.sleep(0)  # let the viewer request reach its token lookup
        health = await client.get("/healthz")
        answered_after = time.perf_counter() - started
        assert health.status_code == 200
        return answered_after, (await waiting).status_code


def test_a_locked_store_does_not_block_healthz_while_a_token_is_looked_up(viewer):
    holder = _hold_store_lock(HOLD_SECONDS)
    try:
        answered_after, viewer_status = asyncio.run(
            _healthz_while_a_viewer_request_waits_on_the_store(viewer)
        )
    finally:
        holder.join()

    assert answered_after < FAST_SECONDS
    assert viewer_status == 200  # the request itself still completes once the store is free
