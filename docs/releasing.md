# Release checklist

Aegis is released by pushing an annotated `v<version>` tag. The tag must equal
the `version` in `pyproject.toml`; the `Release` workflow refuses to publish
otherwise. `main` is protected, so the release commit lands through a pull
request with the required checks green.

## Before the tag

1. Start from an up-to-date `main` with no uncommitted changes, and run the full
   gate: `make check` (ruff, mypy and the test suite).
2. Choose the next semantic version: patch for fixes, minor for features, major
   for breaking changes.
3. Update every version pin together. Changing only one of them fails the suite:
   - `pyproject.toml`: `project.version`
   - `README.md`: the image pull example
   - `docs/operations.md`: the wheel filename and the published image tag
   - `docs/getting-started.md`: the wheel filename in "Run from the wheel"
   - `deploy/k8s/base/kustomization.yaml`: `newTag`
   - `.github/workflows/k8s-smoke.yml`: the image tag used by the kind jobs
   The first release after 2.3.0 also removes the warning about the 2.3.0 image:
   "Build the image" in `docs/kubernetes.md` with the links to it, and the
   comment on `image.tag` in `deploy/helm/aegis/values.yaml`.
4. Move the `[Unreleased]` entries in `CHANGELOG.md` into a new
   `## [x.y.z] - YYYY-MM-DD` section, leave `[Unreleased]` empty, and update the
   comparison links at the bottom of the file.
5. Refresh the editable install, or the OpenAPI version test compares against
   stale package metadata:

   ```bash
   source .venv/bin/activate
   pip install -e '.[dev]'          # uv venvs: uv pip install -e . --python .venv/bin/python
   ```

6. Run `make check` again. This is the definition of done.
7. Build the distributions and confirm their metadata:

   ```bash
   rm -rf dist
   python -m build
   unzip -p dist/aegis-x.y.z-py3-none-any.whl '*/METADATA' | grep -E '^(Version|License-Expression):'
   ```

   The wheel must contain `aegis/static/index.html`, `app.js` and `styles.css`.
8. Commit as `chore(release): x.y.z`, push a branch, and open a pull request.
9. Wait for all required checks (pytest 3.11-3.15, compose and image, CodeQL and
   the three kind manifest jobs), then squash-merge it.

## The tag

Tag the merge commit on `main`; release tags are immutable, so never move or
delete one:

```bash
git switch main && git pull --ff-only
git tag -a vX.Y.Z -m "Aegis X.Y.Z"
git push origin vX.Y.Z
```

## After the tag

- Watch the `Release` workflow. Three jobs run in order, each with only the token
  scopes it needs: `verify` checks the tag, requires the changelog section, re-runs
  lint, type-check and tests and checks the wheel and sdist with `twine`; `image`
  scans the image with Trivy (fixable critical or high findings fail the release)
  and only then logs in and publishes the multi-architecture image to GHCR with an
  SBOM and SLSA provenance attestation; `release` creates the GitHub release from the
  changelog section. A tag without a changelog section fails before anything is pushed.
- `actions/setup-python`, `docker/setup-qemu-action`, `docker/metadata-action` and
  `aquasecurity/trivy-action` are still on version tags, not commit SHAs (the SHAs
  could not be resolved offline). Pin them to a commit SHA before the next release.
- Confirm the release has both assets:

  ```bash
  gh release view vX.Y.Z --json tagName,isDraft,assets --jq '{tagName,isDraft,assets:[.assets[].name]}'
  ```

- Pull the published image and check the licence label, which GitHub cannot
  infer from the BUSL text:

  ```bash
  docker pull ghcr.io/underratedgitter/aegis:X.Y.Z
  docker image inspect ghcr.io/underratedgitter/aegis:X.Y.Z \
    --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}'
  ```

  It must print `BUSL-1.1`. If it prints `NOASSERTION`, the workflow's
  `org.opencontainers.image.licenses` label is missing: fix it and cut a patch.

- A failed release workflow leaves the tag in place. Fix the cause on `main` and
  cut the next version; do not re-tag.
