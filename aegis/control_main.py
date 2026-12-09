import os
from typing import Any

import uvicorn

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


def main() -> None:
    try:
        settings = Settings()
    except SettingsError as exc:
        raise SystemExit(str(exc)) from exc
    uvicorn.run(
        "aegis.control_plane:app",
        host=os.getenv("AEGIS_HOST", "0.0.0.0"),
        port=settings.port,
        timeout_graceful_shutdown=SHUTDOWN_TIMEOUT_SECONDS,
        **proxy_options(settings),
    )


if __name__ == "__main__":
    main()
