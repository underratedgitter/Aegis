"""Principals, roles and the permissions each API action requires.

The shared ``AEGIS_API_KEY`` remains the bootstrap admin credential. Named
principals live in SQLite and authenticate with their own high-entropy bearer
token; the database stores only a SHA-256 hash of that token.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from enum import StrEnum

TOKEN_PREFIX = "aegis_"
TOKEN_BYTES = 32
# Tokens are 43 characters after the prefix; anything this long is not one of ours.
MAX_TOKEN_LENGTH = 256


class Role(StrEnum):
    """What a credential may do, with auditor reserved for read-only review."""

    AUDITOR = "auditor"
    VIEWER = "viewer"
    RESPONDER = "responder"
    APPROVER = "approver"
    ADMIN = "admin"


class Permission(StrEnum):
    """One API capability. Roles are sets of these, and anything not granted is denied."""

    INCIDENTS_READ = "incidents:read"
    READ = "read"
    INVESTIGATE = "investigate"
    RESOLVE = "resolve"
    ENGINE_RUN = "engine:run"
    INGEST = "ingest"
    APPROVE = "approve"
    EXECUTE = "execute"
    AUDIT_READ = "audit:read"
    NOTIFICATIONS = "notifications"
    CHAOS = "chaos"
    PRINCIPALS = "principals"


_RESPONDER_PERMISSIONS = frozenset(
    {
        Permission.READ,
        Permission.INVESTIGATE,
        Permission.RESOLVE,
        Permission.ENGINE_RUN,
        Permission.INGEST,
    }
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.AUDITOR: frozenset({Permission.INCIDENTS_READ, Permission.AUDIT_READ}),
    Role.VIEWER: frozenset({Permission.READ}),
    Role.RESPONDER: _RESPONDER_PERMISSIONS,
    Role.APPROVER: _RESPONDER_PERMISSIONS
    | frozenset({Permission.APPROVE, Permission.EXECUTE, Permission.AUDIT_READ}),
    Role.ADMIN: frozenset(Permission),
}


# Credentials that identify one person, so the name they act under is proven rather than typed:
# a named principal's token, or a single sign-on session (the shared key can be anyone).
VERIFIED_SOURCES = frozenset({"token", "oidc"})


@dataclass(frozen=True)
class Principal:
    """An authenticated caller; ``source`` is a named token, a single sign-on session or the shared key."""

    name: str
    role: Role
    source: str
    id: int | None = None

    def can(self, permission: Permission) -> bool:
        """Whether this principal's role grants ``permission``."""
        grants = ROLE_PERMISSIONS[self.role]
        return permission in grants or (permission == Permission.INCIDENTS_READ and Permission.READ in grants)


def new_token() -> str:
    """A fresh bearer token, shown once when a principal is created or rotated."""
    return f"{TOKEN_PREFIX}{secrets.token_urlsafe(TOKEN_BYTES)}"


def hash_token(token: str) -> str:
    """The only form of a principal token that is stored."""
    return hashlib.sha256(f"aegis-principal:{token}".encode()).hexdigest()
