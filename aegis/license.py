"""Offline license keys: who may run Aegis in production, checked without calling home.

A key is a token signed with the vendor's Ed25519 key (scripts/license_admin.py issues them) and
verified here against PUBLIC_KEY. Nothing leaves the installation. The outcome is information
only: detection, approval and remediation never depend on it, because a lapsed invoice must not
stop an incident tool in the middle of an incident.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt

# The vendor's Ed25519 public key (PEM), printed by `scripts/license_admin.py keygen`. While it is
# empty no key can be verified, so every key is reported as invalid.
PUBLIC_KEY = ""

ALGORITHM = "EdDSA"
ISSUER = "aegis-license"
TRIAL_DAYS = 30
# How long before the end the control room starts to show a notice.
TRIAL_NOTICE_DAYS = 7
RENEWAL_NOTICE_DAYS = 30

LicenseState = Literal["trial", "trial_expired", "licensed", "expired", "invalid"]


class LicenseError(ValueError):
    """The license key cannot be accepted; the message never contains the key."""


@dataclass(frozen=True)
class License:
    """What a verified key says."""

    license_id: str
    customer: str
    plan: str
    expires_at: datetime


@dataclass(frozen=True)
class LicenseStatus:
    """What the control room and the startup log show."""

    state: LicenseState
    message: str
    # Whether the control room shows the message on every page rather than only in Settings.
    attention: bool
    ends_at: str
    days_left: int
    customer: str | None = None
    plan: str | None = None
    license_id: str | None = None


def read_license(key: str, public_key: str) -> License:
    """Verify the signature and return the license, expired or not; raises LicenseError."""
    if not public_key:
        raise LicenseError("this build has no license public key")
    try:
        # Expiry is a state to report, not a reason to refuse to read the key.
        claims: dict[str, Any] = jwt.decode(
            key.strip(),
            public_key,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={
                "require": ["iss", "sub", "jti", "exp", "plan"],
                "verify_exp": False,
                "verify_iat": False,
            },
        )
    except jwt.InvalidSignatureError as exc:
        raise LicenseError("the signature does not match") from exc
    except jwt.PyJWTError as exc:
        raise LicenseError("it is not a complete Aegis license key") from exc
    texts = (claims["jti"], claims["sub"], claims["plan"])
    if not all(isinstance(text, str) and text.strip() for text in texts):
        raise LicenseError("it is not a complete Aegis license key")
    try:
        expires_at = datetime.fromtimestamp(claims["exp"], UTC)
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise LicenseError("its expiry date is not valid") from exc
    return License(license_id=texts[0], customer=texts[1], plan=texts[2], expires_at=expires_at)


def _days_left(end: datetime, now: datetime) -> int:
    """Days until `end`, counting a started day as a whole one; 0 once it has passed."""
    return max(0, math.ceil((end - now) / timedelta(days=1)))


def _days(count: int) -> str:
    return f"{count} day{'' if count == 1 else 's'}"


def license_status(key: str, trial_started_at: str, now: datetime) -> LicenseStatus:
    """The state of this installation: its license when a key is set, otherwise its trial."""
    trial_end = datetime.fromisoformat(trial_started_at) + timedelta(days=TRIAL_DAYS)
    trial_left = _days_left(trial_end, now)
    if not key.strip():
        if now < trial_end:
            return LicenseStatus(
                state="trial",
                message=f"Trial: {_days(trial_left)} left. Production use after that needs a license.",
                attention=trial_left <= TRIAL_NOTICE_DAYS,
                ends_at=trial_end.isoformat(),
                days_left=trial_left,
            )
        return LicenseStatus(
            state="trial_expired",
            message=f"The {TRIAL_DAYS}-day trial has ended. Production use needs a license. Aegis keeps working.",
            attention=True,
            ends_at=trial_end.isoformat(),
            days_left=0,
        )
    try:
        granted = read_license(key, PUBLIC_KEY)
    except LicenseError as exc:
        return LicenseStatus(
            state="invalid",
            message=f"AEGIS_LICENSE_KEY was not accepted: {exc}. Aegis keeps working.",
            attention=True,
            ends_at=trial_end.isoformat(),
            days_left=trial_left,
        )
    left = _days_left(granted.expires_at, now)
    # The key is valid up to, not including, expires_at: name the last day it covers.
    last_day = (granted.expires_at - timedelta(seconds=1)).date().isoformat()
    active = now < granted.expires_at
    if active:
        message = f"Licensed to {granted.customer} through {last_day} ({_days(left)} left)."
    else:
        message = (
            f"The license for {granted.customer} ended on {last_day}. "
            "Renew it for production use. Aegis keeps working."
        )
    return LicenseStatus(
        state="licensed" if active else "expired",
        message=message,
        attention=left <= RENEWAL_NOTICE_DAYS,
        ends_at=granted.expires_at.isoformat(),
        days_left=left,
        customer=granted.customer,
        plan=granted.plan,
        license_id=granted.license_id,
    )
