"""scripts/start.sh: preflight checks and the first-run output, with Docker and curl stubbed."""

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
BASH = "/bin/bash"


def _stub(bin_dir: Path, name: str, body: str = "exit 0") -> None:
    path = bin_dir / name
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _tools(tmp_path: Path, *, missing: tuple[str, ...] = (), compose_ok: bool = True) -> Path:
    """A PATH directory holding stand-ins for python3, curl and docker."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    if "python3" not in missing:
        (bin_dir / "python3").symlink_to(sys.executable)
    if "curl" not in missing:
        _stub(bin_dir, "curl")
    if "docker" not in missing:
        compose = (
            "" if compose_ok else 'if [ "$1" = compose ] && [ "$2" = version ]; then exit 1; fi;'
        )
        _stub(bin_dir, "docker", f'{compose} [ "$1" = info ] && echo 27.0.0; exit 0')
    return bin_dir


def _preflight(bin_dir: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [BASH, "-c", f'source "{SCRIPTS}/preflight.sh"; preflight'],
        env={"PATH": str(bin_dir)},
        capture_output=True,
        text=True,
    )


def test_preflight_passes_when_everything_is_installed(tmp_path):
    result = _preflight(_tools(tmp_path))

    assert result.returncode == 0
    assert result.stderr == ""


@pytest.mark.parametrize(
    ("missing", "needle"),
    [
        (("docker",), "Docker is not installed"),
        (("curl",), "curl is not installed"),
        (("python3",), "python3 is not installed"),
    ],
)
def test_preflight_names_each_missing_tool_and_how_to_fix_it(tmp_path, missing, needle):
    result = _preflight(_tools(tmp_path, missing=missing))

    assert result.returncode == 1
    assert needle in result.stderr
    assert "retry" in result.stderr


def test_preflight_reports_every_problem_at_once(tmp_path):
    result = _preflight(_tools(tmp_path, missing=("docker", "curl", "python3")))

    assert result.returncode == 1
    assert result.stderr.count("is not installed") == 3


def test_preflight_tells_a_missing_compose_plugin_from_missing_docker(tmp_path):
    result = _preflight(_tools(tmp_path, compose_ok=False))

    assert result.returncode == 1
    assert "Docker Compose v2 is missing" in result.stderr
    assert "Docker is not installed" not in result.stderr


def _start(
    tmp_path: Path, bin_dir: Path, *, isolated: bool = False
) -> subprocess.CompletedProcess[str]:
    """Run a copy of scripts/ in tmp_path so the .env it writes stays out of the repo."""
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("start.sh", "ports.sh", "preflight.sh"):
        (scripts / name).write_text((SCRIPTS / name).read_text())
    path = f"{bin_dir}:/usr/bin:/bin"
    if isolated:
        # A runner with a real docker in /usr/bin would hide the "missing docker" case.
        dirname = shutil.which("dirname")
        assert dirname is not None
        (bin_dir / "dirname").symlink_to(dirname)
        path = str(bin_dir)
    env = {
        "PATH": path,
        "OPEN_BROWSER": "0",
        "GRAFANA_PORT": "3001",
        "CHECKOUT_PORT": "8080",
    }
    return subprocess.run(
        [BASH, "scripts/start.sh"], cwd=tmp_path, env=env, capture_output=True, text=True
    )


def test_start_stops_at_preflight_before_touching_the_env_file(tmp_path):
    result = _start(tmp_path, _tools(tmp_path, missing=("docker",)), isolated=True)

    assert result.returncode == 1
    assert "Docker is not installed" in result.stderr
    assert not (tmp_path / ".env").exists()


def test_a_first_run_ends_with_the_next_steps_and_never_prints_the_key(tmp_path):
    result = _start(tmp_path, _tools(tmp_path))

    key = next(
        line.split("=", 1)[1]
        for line in (tmp_path / ".env").read_text().splitlines()
        if line.startswith("AEGIS_API_KEY=")
    )
    assert result.returncode == 0, result.stderr
    assert "Aegis is running:" in result.stdout
    assert "Next:" in result.stdout
    assert "AEGIS_API_KEY" in result.stdout.split("Next:")[1]
    assert "Chaos lab" in result.stdout
    assert "make down" in result.stdout
    assert key not in result.stdout + result.stderr
    assert os.path.exists(tmp_path / ".env")


def test_a_control_room_timeout_prints_the_control_log_tail(tmp_path):
    bin_dir = _tools(tmp_path)
    _stub(bin_dir, "curl", "exit 7")
    _stub(bin_dir, "sleep")
    _stub(
        bin_dir,
        "docker",
        '[ "$1" = info ] && echo 27.0.0; '
        '[ "$1" = compose ] && [ "$2" = logs ] && echo "control: ValueError boom" "$@"; exit 0',
    )

    result = _start(tmp_path, bin_dir)

    assert result.returncode == 1
    assert "did not respond in time" in result.stderr
    assert "control: ValueError boom" in result.stderr
    assert "--tail" in result.stderr
    assert "make logs" in result.stderr
    assert "Aegis is running:" not in result.stdout
