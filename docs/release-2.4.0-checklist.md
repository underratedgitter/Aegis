# 2.4.0 release checklist

Specific to 2.4.0; the general procedure is in [releasing.md](releasing.md). Nothing here is done by merging this file.

## Decide before the tag

- [ ] License keys: generate the production signing key pair offline and embed the public key in `aegis/license.py`. The private key never enters this repository or CI.
- [ ] Licensing terms: confirm that `LICENSE` permits what the product page and the in-app trial message say about a 30-day production trial.
- [ ] Sales contact: confirm buyers have a private way to reach you.
- [ ] Set the date in the `[2.4.0]` heading of `CHANGELOG.md` to the tag date.

## Verify on the release commit

- [ ] `make check` with PostgreSQL (`AEGIS_REQUIRE_POSTGRES=1`) and Helm (`AEGIS_REQUIRE_HELM=1`)
- [ ] `make build`, and `twine check dist/*`
- [ ] `AEGIS_REQUIRE_BROWSER=1 pytest -q tests/test_browser_smoke.py`
- [ ] `helm lint --strict deploy/helm/aegis`
- [ ] `make lock` leaves `requirements.lock` unchanged
- [ ] `docker compose config -q` and `docker build`
- [ ] All required GitHub checks green on the pull requests, including Python 3.11-3.15 and the kind jobs
- [ ] Image scan has no fixable critical or high finding
- [ ] Upgrade of a copy of a real 2.3.0 installation keeps its incidents and audit log

## Upgrade notes to repeat in the announcement

- `AEGIS_SERVICE_KEY` is required for fixes and fault injection, and `AEGIS_API_KEY` is no longer sent to services.
- Aegis refuses to start on a non-loopback address without `AEGIS_API_KEY`.
- Kubernetes installs: read [Upgrading an existing installation](kubernetes.md#upgrading-an-existing-installation).
- Kubernetes diagnostics and remediation are off by default.

## After the tag

Follow [releasing.md](releasing.md#after-the-tag).
