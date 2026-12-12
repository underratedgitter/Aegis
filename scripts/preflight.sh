# Host checks sourced by scripts/start.sh (tested in tests/test_start_script.py).
#
# Each missing prerequisite gets its own message with the fix, and all of them are reported
# at once so a first run does not fail one install at a time.

preflight() {
  local failed=0

  if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is not installed. It generates the API keys; install Python 3 from https://www.python.org/downloads/ and retry." >&2
    failed=1
  fi

  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is not installed. It waits for the control room; install curl with your package manager and retry." >&2
    failed=1
  fi

  if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is not installed. Install Docker Desktop (https://docs.docker.com/get-docker/) or Colima, then retry 'make start'." >&2
    failed=1
  elif ! docker compose version >/dev/null 2>&1; then
    echo "Docker Compose v2 is missing ('docker compose version' fails). Update Docker Desktop or install the compose plugin (https://docs.docker.com/compose/install/), then retry." >&2
    failed=1
  fi

  return "$failed"
}
