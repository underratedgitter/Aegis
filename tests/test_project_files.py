"""The Makefile and the CI workflow are part of the contract: tested like code."""

import re
import tomllib
from pathlib import Path

import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = (ROOT / "Makefile").read_text()
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/tests.yml").read_text())
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
LOCK = ROOT / "requirements.lock"
DOCKERFILE = (ROOT / "Dockerfile").read_text()


def _locked() -> dict[str, list[str]]:
    """Each locked requirement line (continuations joined), by canonical package name."""
    text = LOCK.read_text().replace("\\\n", " ")
    entries: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        requirement = Requirement(line.split(" --hash")[0])
        entries.setdefault(canonicalize_name(requirement.name), []).append(line)
    return entries


def _targets() -> set[str]:
    return set(re.findall(r"^([a-z][a-z0-9-]*):", MAKEFILE, flags=re.MULTILINE))


def test_every_target_is_phony():
    phony = set(re.search(r"^\.PHONY:(.*)$", MAKEFILE, flags=re.MULTILINE).group(1).split())

    assert _targets() <= phony


def test_every_target_is_listed_in_help():
    help_text = MAKEFILE.split("help:")[1].split("\nstart:")[0]

    assert {target for target in _targets() if f"make {target} " not in help_text} == {"help"}


def test_clean_removes_the_real_mypy_cache_directory():
    clean = MAKEFILE.split("\nclean:")[1]

    assert re.search(r"(^|\s)\.mypy_cache(\s|$)", clean)
    assert not re.search(r"(^|\s)mypy_cache(\s|$)", clean)


def test_ci_runs_on_every_push_not_just_main():
    triggers = WORKFLOW.get("on", WORKFLOW.get(True))

    assert "push" in triggers
    assert "branches" not in (triggers["push"] or {})
    assert "pull_request" in triggers


def test_every_workflow_declares_its_token_permissions():
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        assert "permissions" in yaml.safe_load(path.read_text()), path.name


def test_the_test_workflow_token_is_read_only():
    assert WORKFLOW["permissions"] == {"contents": "read"}


def test_ci_validates_the_compose_file_and_builds_the_image():
    commands = " ".join(
        step.get("run", "") for job in WORKFLOW["jobs"].values() for step in job["steps"]
    )

    assert "docker compose config -q" in commands
    assert "docker build" in commands


def test_every_locked_requirement_is_pinned_and_hashed():
    entries = _locked()

    assert entries
    for lines in entries.values():
        for line in lines:
            assert re.match(r"^[A-Za-z0-9._-]+(\[[^\]]+\])?==\S+", line), line
            assert "--hash=sha256:" in line, line


def test_the_lock_satisfies_every_runtime_and_build_requirement():
    entries = _locked()
    required = [
        *PYPROJECT["project"]["dependencies"],
        # The image ships PostgreSQL support, so the lock must pin its driver too.
        *PYPROJECT["project"]["optional-dependencies"]["postgres"],
        *PYPROJECT["build-system"]["requires"],
    ]

    for spec in map(Requirement, required):
        lines = entries.get(canonicalize_name(spec.name))
        assert lines, f"{spec.name} is missing from requirements.lock; run make lock"
        for line in lines:
            version = line.split(" ", 1)[0].split("==", 1)[1]
            assert spec.specifier.contains(version, prereleases=True), line


def test_the_lock_holds_no_dev_only_tools():
    # The image installs exactly this file; test and lint tools must not ship in it.
    assert not {"pytest", "ruff", "mypy", "playwright"} & set(_locked())


def test_the_image_installs_only_hashed_requirements():
    assert "COPY requirements.lock" in DOCKERFILE
    assert "--require-hashes -r requirements.lock" in DOCKERFILE
    # The project itself adds no unhashed dependency or build backend.
    assert "--no-deps --no-build-isolation" in DOCKERFILE


def test_ci_tests_against_the_locked_runtime_pins():
    workflows = [
        yaml.safe_load(path.read_text())
        for path in sorted((ROOT / ".github/workflows").glob("*.yml"))
    ]
    installs = [
        step["run"]
        for workflow in workflows
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if "pip install -e" in step.get("run", "")
    ]

    assert installs
    for run in installs:
        locked = run.find("pip install --require-hashes -r requirements.lock")
        assert 0 <= locked < run.find("pip install -e"), run


def test_ci_fails_when_the_lock_is_stale():
    commands = " ".join(
        step.get("run", "") for job in WORKFLOW["jobs"].values() for step in job["steps"]
    )

    assert "make lock" in commands
    assert "git diff --exit-code requirements.lock" in commands


def test_the_security_policy_supports_the_current_major_version():
    major = PYPROJECT["project"]["version"].split(".")[0]
    policy = (ROOT / "SECURITY.md").read_text()
    table = policy.split("## Supported versions")[1].split("##")[0]

    assert re.search(rf"^\| {major}\.x \| Yes \|$", table, flags=re.MULTILINE)
    assert f"latest {major}.x release" in table
