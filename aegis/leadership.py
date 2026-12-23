"""Leader election between control-plane replicas that share one database.

Detection, auto-resolution and the interrupted-investigation resume belong to one replica at a
time. The leader holds a lease row it renews every third of the lease; a replica that stops
renewing (crashed, partitioned, stopped without releasing) loses it once the lease lapses, and a
standby takes over. Fixes do not depend on this: whichever replica receives an approval claims
the execution in the database, which lets exactly one run it.
"""

from __future__ import annotations

import logging
import os
import socket
import uuid
from typing import TYPE_CHECKING

from aegis.storage import DATABASE_ERRORS

if TYPE_CHECKING:
    from aegis.storage import Store

logger = logging.getLogger(__name__)

ENGINE_ROLE = "engine"


class LeaderElection:
    """One replica's claim on the engine role."""

    def __init__(self, store: Store, ttl_seconds: float, holder: str | None = None):
        self.store = store
        self.ttl_seconds = ttl_seconds
        self.holder = holder or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        # Renewing at a third of the lease leaves room for two missed renewals.
        self.renew_interval = ttl_seconds / 3
        self._leader = False
        # The last renewal error, kept until a renewal reaches the database again.
        self.last_error: Exception | None = None

    @property
    def is_leader(self) -> bool:
        return self._leader

    def renew(self) -> bool:
        """Take or renew the lease. A replica that cannot reach the database is not the leader."""
        try:
            leader = self.store.acquire_lease(ENGINE_ROLE, self.holder, self.ttl_seconds)
            self.last_error = None
        except DATABASE_ERRORS as error:
            logger.warning("Could not renew the engine lease; standing down", exc_info=True)
            self.last_error = error
            leader = False
        if leader != self._leader:
            logger.info("Replica %s %s", self.holder, "became the engine leader" if leader else "stood down")
        self._leader = leader
        return leader

    def release(self) -> None:
        """Hand the lease over now, so a standby need not wait for it to lapse."""
        self._leader = False
        try:
            self.store.release_lease(ENGINE_ROLE, self.holder)
        except DATABASE_ERRORS:
            logger.warning("Could not release the engine lease; it lapses by itself", exc_info=True)
