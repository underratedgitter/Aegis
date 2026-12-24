import ipaddress
import os
import sqlite3
import sys
from typing import Any

import uvicorn

from aegis.ai_providers import check_ca_file
from aegis.database import check_sqlite, storage_problem
from aegis.settings import Settings, SettingsError

# Time to drain open connections on SIGTERM; with the engine join (15s) it must stay
# below the orchestrator's stop timeout (docker compose: stop_grace_period 30s).
SHUTDOWN_TIMEOUT_SECONDS = 10


def proxy_options(settings: Settings) -> dict[str, Any]:
    """
    uvicorn options that make the client address the real client behind a trusted proxy.

    Lockout, rate limits and audit entries are keyed on that address. Only the proxies in
    AEGIS_FORWARDED_ALLOW_IPS are believed; unset keeps uvicorn's loopback-only default,
    so a client that talks to Aegis directly cannot choose its address with a header.
    """
    if not settings.trusted_proxies:
        return {}
    return {"proxy_headers": True, "forwarded_allow_ips": settings.trusted_proxies}


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def exposure_problem(host: str, settings: Settings) -> str | None:
    """
    Why this process must not start, or None.

    Without AEGIS_API_KEY every /api route (incidents, logs, approve, execute, audit) is
    open to whoever can reach the port. That is fine on loopback, so a local demo needs no
    configuration; on any other address it is refused unless the operator opts out
    explicitly with AEGIS_ALLOW_UNAUTHENTICATED.
    """
    if settings.api_key or settings.allow_unauthenticated or _is_loopback(host):
        return None
    return (
        f"Refusing to start: AEGIS_HOST={host} is reachable from other machines, but "
        "AEGIS_API_KEY is not set, so every /api endpoint (incidents, logs, approve, "
        "execute, audit) would be open to anyone who can reach it. Set AEGIS_API_KEY, bind "
        "AEGIS_HOST=127.0.0.1, or set AEGIS_ALLOW_UNAUTHENTICATED=1 for a throwaway demo."
    )


def service_key_warning(settings: Settings) -> str | None:
    """
    What the operator's own catalog needs AEGIS_SERVICE_KEY for, when it is not set.

    Watching works without the key, so this never stops startup. The bundled demo catalog is
    left out: its services are optional.
    """
    targets = settings.catalog.remediation_targets
    if not settings.catalog_path or not targets or settings.service_key.strip():
        return None
    return (
        "Warning: AEGIS_SERVICE_KEY is not set, but the service catalog has an admin_url for "
        f"{', '.join(sorted(targets))}. Aegis refuses to run clear_fault and scale_simulation "
        "there until it has the key those services expect (docs/catalog.md)."
    )


def main() -> None:
    try:
        settings = Settings()
        check_ca_file(settings)
    except SettingsError as exc:
        raise SystemExit(str(exc)) from exc
    host = os.getenv("AEGIS_HOST", "0.0.0.0")
    if problem := exposure_problem(host, settings):
        raise SystemExit(problem)
    if not settings.database_url:
        try:
            check_sqlite(settings.db_path)
        except (OSError, sqlite3.Error) as exc:
            reason = storage_problem(exc, settings.db_path) or f"cannot use {settings.db_path}: {exc}"
            raise SystemExit(f"Refusing to start: {reason}") from exc
    if warning := service_key_warning(settings):
        print(warning, file=sys.stderr)
    uvicorn.run(
        "aegis.control_plane:app",
        host=host,
        port=settings.port,
        timeout_graceful_shutdown=SHUTDOWN_TIMEOUT_SECONDS,
        **proxy_options(settings),
    )


if __name__ == "__main__":
    main()
