# Contributing

Thanks for helping improve Aegis. This guide covers the local setup and the
checks a change must pass.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
```

Docker Desktop (or another Docker Engine with Compose) is only needed for the
full stack and the end-to-end fault-injection proof.

## Checks before opening a pull request

```bash
make check        # ruff + mypy + pytest
make build        # wheel and sdist (optional, verifies packaging)
kubectl kustomize deploy/k8s/base >/dev/null   # optional, verifies the manifests
kubectl kustomize deploy/k8s/overlays/staging >/dev/null
kubectl kustomize deploy/k8s/overlays/production >/dev/null
```

`make lint`, `make typecheck`, `make test` and `make test-cov` run the same
tools individually. CI runs lint, type-check and the full suite on Python
3.11–3.13, validates the Compose file and builds the image.

## Branch protection

`main` should only accept pull requests whose checks pass. In **Settings →
Branches → Add branch protection rule** for `main`, enable:

- **Require a pull request before merging** (one approval).
- **Require status checks to pass before merging** and select these check
  names, which the workflows above produce:
  - `pytest (3.11)`, `pytest (3.12)`, `pytest (3.13)`
  - `compose and image`
  - `analyze python`
  - `apply on kind (base)`, `apply on kind (staging)`, `apply on kind (production)`
- **Require branches to be up to date before merging**, so a pull request is
  tested against the current `main`.
- **Do not allow force pushes** or deletions.

Do not require `Release` or `Dependabot Updates`: they run on tags and on
Dependabot's own schedule, not on pull requests. The required checks are the
ones a pull request can actually produce; `apply on kind` catches manifest
changes that cannot schedule or become ready.

## Conventions

- **Small, focused changes.** Fix the cause rather than weakening a check. Do
  not skip tests, loosen assertions or add type/lint suppressions to get green.
- **Tests are the contract.** Behaviour, configuration passthrough, API
  endpoints, Makefile targets and CI workflows are covered by tests. A new
  setting must be added to `Settings`, to its Compose passthrough and to the
  docs; `tests/test_compose_env.py` derives the expected list from `Settings`
  and will fail until it is.
- **Schema changes.** Add a new entry to `MIGRATIONS` in `aegis/storage.py`;
  never edit an applied migration. Each migration runs in its own transaction.
- **Documentation lives with the code.** Update `README.md` and
  `ARCHITECTURE.md` when behaviour, routes or settings change;
  `tests/test_architecture_doc.py` checks the endpoint and rule tables against
  the app.
- **No new runtime dependency without a reason.** Prefer the standard library
  and the existing stack. Test-only dependencies go in the `dev` extra.
- **Never log secrets or payloads.** Incident summaries only, as in
  `aegis/notifications.py`.
- **Commit style.** Short imperative subjects, for example
  `fix(remediation): refuse execute on a stale approval`, with a body that
  explains why when it is not obvious.

## Running the stack

```bash
cp .env.example .env
make start     # builds, waits for readiness, opens the control room
make down
```

`make start` generates `AEGIS_API_KEY` if it is missing. See the README for the
fault-injection walkthrough, the webhook receiver and the reliability proof.

## Release process (maintainers)

1. Move the `Unreleased` entries in `CHANGELOG.md` under the new version and
   date.
2. Bump `version` in `pyproject.toml`; the API version and the release check
   read it from there.
3. Run `make check` and `make build`.
4. Commit, then tag and push: `git tag v1.0.0 && git push origin v1.0.0`.
5. The `Release` workflow verifies the tag matches the package version, reruns
   the checks, builds and checks the distributions, publishes the multi-arch
   image to GHCR, and creates the GitHub release from the changelog section.
