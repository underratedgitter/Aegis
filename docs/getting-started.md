# Getting started

## Run Aegis

Requirements: Docker Desktop or another Docker Engine with Compose, plus `python3` and `curl` on the host (`make start` uses them to generate a key and wait for the control room).

If your Docker context is Colima on macOS, `make start` automatically starts Colima when it is
stopped. You can disable that behavior with `AUTO_START_DOCKER=0 make start`.

```bash
cp .env.example .env
make start
```

`make start` builds and starts every container in the background, waits for the control room,
and opens the local pages automatically. Published ports bind to `127.0.0.1` by default; set
`AEGIS_BIND_ADDR` to change that.

- Aegis control room: <http://localhost:8000>
- Grafana: <http://localhost:3001> (or `3002` if 3001 is occupied; default credentials: `admin` / `admin`)
- Prometheus: <http://localhost:9091>
- Checkout: <http://localhost:8080> (or the next free port if 8080 is occupied)
- Inventory: <http://localhost:8081>

On macOS, you can also double-click [`start.command`](../start.command) to run the same startup
flow. To start the stack without opening browser tabs, use `OPEN_BROWSER=0 make start`.

If host port 3001 is already in use, `make start` automatically selects the next available
Grafana port. You can also choose one explicitly without changing the other services:

```bash
GRAFANA_PORT=3002 make start
```

The checkout port (8080) is handled the same way: `make start` picks the next free port, or set
`CHECKOUT_PORT=8082 make start`.

A port that `make start` picks itself is saved to `.env` (as `CHECKOUT_PORT` / `GRAFANA_PORT`, next to
`AEGIS_API_KEY`), because `docker compose` reads that file too. A later plain `docker compose up`
therefore publishes the same ports instead of falling back to 8080 and failing while it is busy. Re-runs
are stable: the saved port is reused while it is free (or already published by this stack), otherwise
the next free port is chosen and the saved value is updated. Ports you pass explicitly are never
written. Ports used by the other services (8000, 8081, 9091, 3100) are never auto-picked.

Fault injection, approval, and execution are protected by a shared `AEGIS_API_KEY`. If none is set,
`make start` generates one and appends it to `.env`. Paste it into the control room's **API key**
box before using the action buttons; the key is kept in the browser's session storage. `make start`
also generates a separate `AEGIS_SERVICE_KEY`, which the control plane sends to the demo services'
admin routes; the services never receive `AEGIS_API_KEY`. For a plain `docker compose up` (or `make up`), set both
to different values. Without `AEGIS_API_KEY` the control plane refuses to start, because the container listens on
`0.0.0.0`; for a throwaway demo with no key, set `AEGIS_ALLOW_UNAUTHENTICATED=1`. Without `AEGIS_SERVICE_KEY`,
`/api/chaos` and the service admin routes return 503.

The control room is the recommended demo surface. If you want traffic before injecting a fault:

```bash
python3 scripts/smoke.py --count 100
```

`scripts/smoke.py` defaults to `--checkout-url http://localhost:$CHECKOUT_PORT` (8080 when unset) and `--count 20`.

Or inject a failure from a terminal, passing the key from `.env`:

```bash
export AEGIS_API_KEY="$(grep '^AEGIS_API_KEY=' .env | tail -1 | cut -d= -f2-)"
python3 scripts/chaos.py --service inventory --fault dependency --duration 60
```

`chaos.py` reads `AEGIS_API_KEY` from the environment (or `--api-key`). Faults are `latency`, `errors`, `dependency`, and `cpu`; `--duration` is 1–900 seconds and `--intensity` is 0.1–10. Pass `--random` to keep injecting random bounded incidents. `make chaos` runs the single-fault example above (using the exported `AEGIS_API_KEY`).

Wait for the incident engine to detect the failure. The expected flow is:

1. `inventory_dependency_errors`, checkout 5xx rate, and possibly checkout p95 latency rise.
2. The engine correlates those signals under `dependency:inventory`.
3. Aegis collects Prometheus values, recent JSON logs, the inventory runbook, and its own timeline.
4. The incident moves to `recommendation_pending` with a proposed `clear_fault` action.
5. Click **Approve recommendation**, then **Execute approved fix** (with the API key entered).
6. The fault clears; after two healthy polling cycles the incident is marked resolved and contributes to MTTR.

To use a real LLM investigator, add a key to `.env` before starting Compose:

```dotenv
OPENAI_API_KEY=...
OPENAI_MODEL=gpt-4.1-mini
```

The key is only used by the control-plane investigator. The agent still has the same narrow read tools and the same remediation approval gate.

If your company allows AI calls only through its own gateway, set `OPENAI_BASE_URL` as well: see [Use a company AI gateway](operations.md#use-a-company-ai-gateway).

To keep prompts on your own host, point the investigator at a local [Ollama](https://ollama.com) server instead. Ollama is never used unless you ask for it, and the model must support tool calling:

```dotenv
AEGIS_AI_PROVIDER=ollama
AEGIS_OLLAMA_URL=http://host.docker.internal:11434
AEGIS_OLLAMA_MODEL=llama3.1
```

## Run from the wheel (no Docker)

Use this when you already run Prometheus (and optionally Loki) and want Aegis to watch your own services. Download the wheel from the [latest release](https://github.com/underratedgitter/Aegis/releases), then:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install ./aegis-2.3.0-py3-none-any.whl
export AEGIS_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PROMETHEUS_URL=http://localhost:9090      # where Aegis reads metrics
export AEGIS_CATALOG_PATH=./catalog.toml         # your services; see examples/payments-catalog.toml
aegis-control
```

Open <http://localhost:8000> and paste the key. Notes from a first run:

- A bare `aegis-control` refuses to start: it listens on `0.0.0.0`, and without `AEGIS_API_KEY` that would leave every `/api` route open. Set a key as above, or add `AEGIS_HOST=127.0.0.1` to try it on loopback with no key.
- Without `AEGIS_CATALOG_PATH` Aegis watches the bundled checkout and inventory demo services, which are not running, so every signal reads as unavailable. Point it at your catalog ([Service catalog](catalog.md)).
- Incidents are stored in `./data/aegis.db` and runbooks are read from `./runbooks` (created if missing); change them with `AEGIS_DB_PATH` and `AEGIS_RUNBOOK_DIR`.
- `GET /readyz` answers once the control plane is ready, and the control room's overview shows whether Prometheus and Loki are reachable.

## Demo workflow at a glance

```text
traffic → metrics/logs → detection → correlation → investigation
       → recommendation_pending → human approval → safe remediation → resolution
```

The dashboard is the best place to watch the workflow, while Grafana provides the underlying Prometheus and Loki data.

## Adopting Aegis for your own team

[Onboarding a team](onboarding.md) is the rollout path from the demo to your own services: one
catalog, one principal per person, an approval policy you have written down, and fixes left in
dry run until you trust them.

## Local development

On an Intel Mac, read the note under
[Development setup](../CONTRIBUTING.md#development-setup) first.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
ruff check aegis tests scripts
mypy aegis --ignore-missing-imports
```

`make test`, `make test-cov`, `make lint`, `make format`, and `make typecheck` wrap the same tools; CI (`.github/workflows/tests.yml`) runs lint, type-check and the test suite across Python 3.11–3.15, plus a dedicated browser job. `tests/test_browser_smoke.py` drives the control room in headless Chrome through Playwright; it skips when Playwright or Chrome/Chromium is unavailable, except in that job, which downloads its own Chromium and fails rather than skipping.

To run the services locally without Docker:

```bash
# Terminal 1: inventory service
SERVICE_NAME=inventory PORT=8081 python3 -m aegis.service_main

# Terminal 2: checkout service (points to inventory on 8081)
PORT=8080 DEPENDENCY_URL=http://localhost:8081 python3 -m aegis.service_main

# Terminal 3: control plane (listens on default PORT 8000)
python3 -m aegis.control_main
```

## Troubleshooting

### `python: command not found`

Activate the project environment:

```bash
source .venv/bin/activate
```

Or call its interpreter directly:

```bash
.venv/bin/python scripts/smoke.py --count 100
```

### Choose a Grafana port

```bash
GRAFANA_PORT=3002 make start
```

An explicit port is used as given and is not saved to `.env`; automatically chosen ports are (see [Run Aegis](#run-aegis)).

### The control room says Prometheus is unreachable

The overview banner and the control plane log both name `PROMETHEUS_URL`. Check that the URL is
reachable from the control container (in the Compose stack it is `http://prometheus:9090`) and that
any `PROMETHEUS_BEARER_TOKEN` or username and password match the server.

### Inspect or stop the stack

```bash
docker compose logs -f control checkout inventory
make down
```
