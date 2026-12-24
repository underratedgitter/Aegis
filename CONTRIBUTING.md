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

**Intel Macs:** PyPI has no Intel macOS wheel for `cryptography` 49.0.0 or newer
(pulled in by `pyjwt[crypto]`), so pip compiles it and fails if it finds no
OpenSSL 3. With [Rust](https://rustup.rs) and the Xcode command line tools
installed, this builds OpenSSL along with it, which takes a few minutes:

```bash
MATURIN_PEP517_ARGS='--features openssl-sys/vendored' pip install -e '.[dev]'
```

Don't pin an older `cryptography` to avoid the build: 48.0.1, the last version with
an Intel wheel, has known vulnerabilities. To only run Aegis, use Docker
(`make start`).

Docker Desktop (or another Docker Engine with Compose) is only needed for the
full stack and the end-to-end fault-injection proof.

## Checks before opening a pull request

```bash
make check        # ruff + mypy + pytest
make build        # wheel and sdist (optional, verifies packaging)
kubectl kustomize deploy/k8s/base >/dev/null   # optional, verifies the manifests
kubectl kustomize deploy/k8s/overlays/staging >/dev/null
kubectl kustomize deploy/k8s/overlays/production >/dev/null
helm lint --strict deploy/helm/aegis        # optional, needs helm; the tests render the chart when it is installed
```

`make lint`, `make typecheck`, `make test` and `make test-cov` run the same
tools individually. CI runs lint, type-check and the full suite on Python
3.11–3.15, validates the Compose file and builds the image.

## License of contributions

Aegis is licensed under the Business Source License 1.1 (see `LICENSE`). By
submitting a contribution you agree that it is licensed to the project under
the same terms, and that the Licensor may also license it under other terms,
including commercial licenses and the Change License named in `LICENSE`.

## Branch protection

`main` only accepts pull requests whose checks pass, and that rule applies to
administrators too. The live rule in **Settings → Branches** is:

- **Require a pull request before merging.** Approvals are optional while the
  repository has a single maintainer; raise the count to one when a second
  maintainer can review, because GitHub does not let authors approve their own
  pull requests.
- **Require status checks to pass before merging** with these checks:
  - `pytest (3.11)`, `pytest (3.12)`, `pytest (3.13)`
  - `compose and image`
  - `analyze python`
  - `apply on kind (base)`, `apply on kind (staging)`, `apply on kind (production)`
- **Require branches to be up to date before merging**, so a pull request is
  tested against the current `main`.
- **Require conversation resolution**, and **do not allow force pushes** or
  deletions.
- **Do not allow bypassing the above settings**, including for administrators.
- The `Protect release tags` ruleset blocks updates and deletions of `v*`
  tags, so a published version cannot be moved; tag only commits already on
  `main`.

Do not require `Release`: it runs on tags, not on pull requests. The required checks are the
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
- **Schema changes.** Add a new entry to `MIGRATIONS` in `aegis/storage.py` and the
  matching one to `MIGRATIONS` in `aegis/pg_storage.py` (a test keeps the two lists the same
  length); never edit an applied migration. Each migration runs in its own transaction.
- **Documentation lives with the code.** Update `README.md` and
  `ARCHITECTURE.md` when behaviour, routes or settings change;
  `tests/test_architecture_doc.py` checks the endpoint and rule tables against
  the app.
- **No new runtime dependency without a reason.** Prefer the standard library
  and the existing stack. Test-only dependencies go in the `dev` extra.
- **Keep the lock current.** The image installs `requirements.lock` with
  `pip --require-hashes`. After changing `dependencies` or `build-system` in
  `pyproject.toml`, run `make lock` (needs
  [uv](https://docs.astral.sh/uv/)) and commit the result; CI fails while the
  lock is stale. `make lock UV_FLAGS=--upgrade` refreshes every pin.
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

Release commits go through the same pull request rule as everything else.

1. Move the `Unreleased` entries in `CHANGELOG.md` under the new version and
   date.
2. Bump `version` in `pyproject.toml`; the API version and the release check
   read it from there.
3. Run `make check` and `make build`.
4. Open a pull request with the changelog and version bump, wait for the
   required checks, and merge it. Only tag commits that are on `main`.
5. Tag the merge commit and push the tag:
   `git tag v1.0.0 && git push origin v1.0.0`.
6. The `Release` workflow verifies the tag matches the package version and that the
   changelog has a section for it, reruns the checks, builds and checks the
   distributions, scans the image with Trivy, publishes the multi-arch image to GHCR
   with an SBOM and provenance, and creates the GitHub release from the changelog.
7. The tag ruleset does not apply retroactively: a tag that points at the
   wrong commit cannot be deleted or moved once the ruleset exists, so verify
   `git rev-parse v<version>` before pushing.
