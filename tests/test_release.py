"""Release metadata is part of the contract: the tag, the package and the changelog agree."""

import importlib
import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
CODEQL = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text())
SMOKE = yaml.safe_load((ROOT / ".github/workflows/k8s-smoke.yml").read_text())
HEALTH = yaml.safe_load((ROOT / ".github/workflows/weekly-health.yml").read_text())
DEPENDABOT = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())


def _steps(job: str | None = None) -> list[dict]:
    jobs = [WORKFLOW["jobs"][job]] if job else WORKFLOW["jobs"].values()
    return [step for item in jobs for step in item["steps"]]


def _commands(job: str | None = None) -> str:
    return " ".join(step.get("run", "") for step in _steps(job))


def _triggers() -> dict:
    return WORKFLOW.get("on", WORKFLOW.get(True))


def test_the_license_file_matches_the_package_metadata():
    license_text = (ROOT / "LICENSE").read_text()

    assert PYPROJECT["project"]["license"] == "BUSL-1.1"
    assert PYPROJECT["project"]["license-files"] == ["LICENSE"]
    assert license_text.startswith("Business Source License 1.1")
    # The parameters that make it Aegis's license: no free production use, and each version
    # becomes Apache 2.0 four years after it is published.
    assert "Additional Use Grant: None" in license_text
    assert "Change License:       Apache License, Version 2.0" in license_text
    assert "Four years from the date the Licensed Work is published" in license_text
    # The MariaDB terms themselves must not be edited (covenant 4 of the license).
    assert "4. Not to modify this License in any other way." in license_text


def test_the_image_label_names_the_same_license():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert 'org.opencontainers.image.licenses="BUSL-1.1"' in dockerfile
    # The published image takes its labels from the metadata step, which must not fall back to
    # GitHub's detected license (NOASSERTION for the BSL).
    meta = next(step for step in _steps() if step.get("id") == "meta")
    assert "org.opencontainers.image.licenses=BUSL-1.1" in meta["with"]["labels"]


def test_the_changelog_documents_the_released_version():
    version = PYPROJECT["project"]["version"]

    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    assert re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", (ROOT / "CHANGELOG.md").read_text(), re.MULTILINE)


def test_the_console_scripts_are_importable_callables():
    scripts = PYPROJECT["project"]["scripts"]

    assert set(scripts) == {"aegis-control", "aegis-service", "aegis-backup"}
    for target in scripts.values():
        module_name, attribute = target.split(":")
        assert callable(getattr(importlib.import_module(module_name), attribute))


def test_the_wheel_ships_the_control_room_assets():
    assert "static/*" in PYPROJECT["tool"]["setuptools"]["package-data"]["aegis"]


def test_release_runs_on_version_tags_only():
    triggers = _triggers()

    assert triggers["push"]["tags"] == ["v*.*.*"]
    assert all(job["runs-on"] == "ubuntu-latest" for job in WORKFLOW["jobs"].values())


def test_each_release_job_holds_only_the_permissions_it_uses():
    jobs = WORKFLOW["jobs"]

    # Nothing is granted by default; a job that forgets its own block gets no token scopes.
    assert WORKFLOW["permissions"] == {}
    assert jobs["verify"]["permissions"] == {"contents": "read"}
    assert jobs["image"]["permissions"] == {"contents": "read", "packages": "write"}
    assert jobs["release"]["permissions"] == {"contents": "write"}


def test_the_release_stages_run_in_order():
    jobs = WORKFLOW["jobs"]

    assert "needs" not in jobs["verify"]
    assert jobs["image"]["needs"] == "verify"
    assert jobs["release"]["needs"] == "image"


def test_the_changelog_is_checked_before_the_image_is_pushed():
    # The notes are extracted in the job the image job waits for, so a tag without a changelog
    # section fails before anything is published.
    assert "CHANGELOG.md has no section for" in _commands("verify")
    assert "CHANGELOG.md" not in _commands("image")
    assert WORKFLOW["jobs"]["image"]["needs"] == "verify"


def test_actions_are_pinned_to_commits_except_the_ones_named_in_the_note():
    sha = re.compile(r"^[\w./-]+@[0-9a-f]{40}$")
    # No commit for these could be resolved offline; the workflow says so and Dependabot's
    # github-actions updates keep them current until they are pinned.
    unresolved = {
        "actions/setup-python",
        "docker/setup-qemu-action",
        "docker/metadata-action",
        "aquasecurity/trivy-action",
    }
    text = (ROOT / ".github/workflows/release.yml").read_text()

    for step in _steps():
        if "uses" in step and not sha.match(step["uses"]):
            assert step["uses"].split("@")[0] in unresolved, step["uses"]
    assert "pin to a commit SHA" in text


def _scan_command() -> str:
    scan = next(step for step in _steps("image") if step.get("name") == "Scan the image")
    return " ".join(scan["run"].replace("\\\n", " ").split())


def test_release_builds_and_scans_the_image_before_it_publishes():
    steps = _steps("image")
    names = [step.get("name", "") for step in steps]
    scan = next(step for step in steps if step.get("name") == "Scan the image")
    push = next(step for step in steps if step.get("with", {}).get("push") is True)
    command = _scan_command()

    assert re.search(r"aquasec/trivy:[\w.]+@sha256:[0-9a-f]{64} ", command)  # pinned by digest
    assert "--exit-code 1" in command
    assert "--severity CRITICAL,HIGH" in command
    assert command.endswith(" aegis:scan")
    assert steps.index(scan) < steps.index(push)
    assert "Log in to GHCR" in names
    assert names.index("Log in to GHCR") > steps.index(scan)  # no credentials until the scan passes


def test_release_scan_accepts_only_scoped_findings_with_a_reason():
    ignored = yaml.safe_load((ROOT / ".trivyignore.yaml").read_text())["vulnerabilities"]

    assert "--ignorefile /.trivyignore.yaml" in _scan_command()
    for finding in ignored:
        assert finding.get("purls"), finding["id"]
        assert finding.get("statement", "").strip(), finding["id"]


def test_the_published_image_carries_an_sbom_and_provenance():
    push = next(step for step in _steps("image") if step.get("with", {}).get("push") is True)

    assert push["uses"].startswith("docker/build-push-action@")
    assert push["with"]["sbom"] is True
    assert push["with"]["provenance"] == "mode=max"


def test_release_refuses_a_tag_that_does_not_match_the_package():
    commands = _commands()

    assert "pyproject.toml" in commands
    assert "GITHUB_REF_NAME" in commands
    assert "does not match pyproject version" in commands


def test_release_checks_and_publishes_the_distributions():
    commands = _commands()

    assert "ruff check aegis tests scripts" in commands
    assert "mypy aegis --ignore-missing-imports" in commands
    assert "pytest" in commands
    assert "python -m build" in commands
    assert "twine check dist/*" in commands
    assert "gh release create" in commands


def test_release_pushes_a_multi_arch_image_to_ghcr():
    commands = _commands()
    build = next(step for step in _steps("image") if step.get("with", {}).get("push") is True)

    assert "ghcr.io/${GITHUB_REPOSITORY,,}" in commands
    assert build["with"]["platforms"] == "linux/amd64,linux/arm64"
    assert build["with"]["push"] is True


def test_release_notes_come_from_the_changelog():
    commands = _commands()

    assert "CHANGELOG.md" in commands
    assert "--notes-file release-notes.md" in commands


def test_dependabot_keeps_every_ecosystem_current():
    assert DEPENDABOT["version"] == 2
    assert {update["package-ecosystem"] for update in DEPENDABOT["updates"]} == {
        "pip",
        "docker",
        "docker-compose",
        "github-actions",
    }
    assert all(update["schedule"]["interval"] == "weekly" for update in DEPENDABOT["updates"])


def test_the_kind_smoke_test_applies_every_release_manifest():
    triggers = SMOKE.get("on", SMOKE.get(True))
    job = SMOKE["jobs"]["kind"]
    commands = " ".join(step.get("run", "") for step in job["steps"])
    version = PYPROJECT["project"]["version"]

    assert {"push", "pull_request", "schedule", "workflow_dispatch"} <= set(triggers)
    assert triggers["schedule"] == [{"cron": "17 4 * * *"}]
    assert SMOKE["permissions"] == {"contents": "read"}
    assert job["strategy"]["matrix"]["include"] == [
        {"target": "base", "manifest": "deploy/k8s/base", "namespace": "aegis"},
        {"target": "staging", "manifest": "deploy/k8s/overlays/staging", "namespace": "aegis-staging"},
        {"target": "production", "manifest": "deploy/k8s/overlays/production", "namespace": "aegis"},
    ]
    assert f"docker build -t ghcr.io/underratedgitter/aegis:{version} ." in commands
    assert "kind load docker-image" in commands
    assert 'kubectl apply -k "${{ matrix.manifest }}"' in commands
    assert "rollout status deployment/control" in commands
    assert "/readyz" in commands
    assert "local-path-provisioner" in commands


def test_a_failed_nightly_smoke_run_opens_a_tracking_issue():
    job = SMOKE["jobs"]["report-failure"]
    commands = " ".join(step.get("run", "") for step in job["steps"])

    assert job["needs"] == "kind"
    assert "failure()" in job["if"]
    assert "schedule" in job["if"]
    assert job["permissions"] == {"contents": "read", "issues": "write"}
    assert "gh issue list" in commands
    assert "gh issue comment" in commands
    assert "gh issue create" in commands
    assert "nightly-smoke" in commands


def test_the_weekly_health_report_summarizes_ci_and_releases():
    triggers = HEALTH.get("on", HEALTH.get(True))
    job = HEALTH["jobs"]["report"]
    commands = " ".join(step.get("run", "") for step in job["steps"])

    assert triggers["schedule"] == [{"cron": "0 9 * * 1"}]
    assert HEALTH["permissions"] == {"contents": "read", "issues": "write", "actions": "read"}
    assert "gh run list" in commands
    assert "gh release view" in commands
    assert "gh issue list" in commands
    assert "gh issue create" in commands
    assert "nightly-smoke" in commands
    assert "weekly-health" in commands


def test_codeql_scans_python_and_can_upload_results():
    triggers = CODEQL.get("on", CODEQL.get(True))
    steps = [step for job in CODEQL["jobs"].values() for step in job["steps"]]
    # Found by action name, and only when pinned to a full commit SHA rather than a movable tag.
    pinned = {
        match[1]: step
        for step in steps
        if (match := re.fullmatch(r"github/codeql-action/([\w-]+)@[0-9a-f]{40}", step.get("uses", "")))
    }
    init = pinned["init"]

    assert {"push", "pull_request", "schedule"} <= set(triggers)
    assert CODEQL["permissions"]["security-events"] == "write"
    assert init["with"]["languages"] == "python"
    assert init["with"]["queries"] == "security-and-quality"
    assert "analyze" in pinned
