#!/usr/bin/env python3
"""Vendor tool: create the license signing key and issue license keys.

    python3 scripts/license_admin.py keygen ~/aegis-license-signing.pem
    python3 scripts/license_admin.py issue --signing-key ~/aegis-license-signing.pem \\
        --customer "Example Ltd" --expires 2027-12-31

The signing key is the only thing that can create licenses. Keep it outside the repository and
back it up: a new one makes every license already sold unreadable to later releases.
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

# Allow running from a checkout without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aegis import license as aegis_license

ROOT = Path(__file__).resolve().parents[1]
MAX_TEXT = 120


class AdminError(Exception):
    """The command cannot do what was asked."""


def keygen(path: Path) -> str:
    """Write a new private key to `path` (owner-only, never overwriting); returns the public key."""
    path = path.expanduser().resolve()
    if path.is_relative_to(ROOT):
        raise AdminError("keep the signing key outside the repository")
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as target:
        target.write(private)
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def issue(signing_key: str, customer: str, plan: str, last_day: date, now: datetime) -> str:
    """A key for `customer`, valid through the end of `last_day` (UTC)."""
    for name, text in (("customer", customer), ("plan", plan)):
        if not text.strip() or len(text) > MAX_TEXT or not text.isprintable():
            raise AdminError(f"{name} must be 1 to {MAX_TEXT} printable characters")
    expires_at = datetime.combine(last_day, time(), UTC) + timedelta(days=1)
    if expires_at <= now:
        raise AdminError("the expiry date is in the past")
    claims = {
        "iss": aegis_license.ISSUER,
        "sub": customer.strip(),
        "jti": str(uuid.uuid4()),
        "plan": plan.strip(),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    try:
        token = jwt.encode(claims, signing_key, algorithm=aegis_license.ALGORITHM)
    except (ValueError, TypeError, jwt.PyJWTError) as exc:
        raise AdminError("the signing key is not an Ed25519 private key in PEM form") from exc
    try:
        # Never hand a customer a key the shipped product would refuse.
        aegis_license.read_license(token, aegis_license.PUBLIC_KEY)
    except aegis_license.LicenseError as exc:
        raise AdminError(f"PUBLIC_KEY in aegis/license.py does not accept this key: {exc}") from exc
    return token


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create the signing key and issue Aegis license keys.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("keygen", help="create the signing key and print its public key")
    create.add_argument("path", type=Path)
    grant = commands.add_parser("issue", help="print a license key for a customer")
    grant.add_argument("--signing-key", type=Path, required=True)
    grant.add_argument("--customer", required=True)
    grant.add_argument("--plan", default="production")
    grant.add_argument("--expires", type=date.fromisoformat, required=True, help="last valid day, YYYY-MM-DD")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            print(keygen(args.path), end="")
            print("Set this as PUBLIC_KEY in aegis/license.py, and back up the private key.", file=sys.stderr)
        else:
            signing_key = args.signing_key.expanduser().read_text()
            print(issue(signing_key, args.customer, args.plan, args.expires, datetime.now(UTC)))
    except (AdminError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
