"""Headless-browser smoke test for the Settings notification controls.

This is intentionally a real browser test: it starts the control plane and a
signed local receiver, then drives the shipped UI. It skips when Playwright or a
Chrome/Chromium executable is unavailable, so the normal unit suite still runs
on machines without a browser.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import expect, sync_playwright

from aegis.models import recommendation_revision
from aegis.storage import Store

ROOT = Path(__file__).resolve().parent.parent
SECRET = "0123456789abcdef"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def chrome_executable() -> str | None:
    candidates = [
        os.getenv("CHROME_PATH"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
    ]
    return next((path for path in candidates if path and Path(path).is_file()), None)


def chrome_or_skip() -> str:
    """The browser to drive, skipping when absent unless CI demands a real one.

    ``AEGIS_REQUIRE_BROWSER`` is set by the browser CI job so a runner that loses its
    Chrome cannot turn the smoke test into a silent pass.
    """
    chrome = chrome_executable()
    if chrome is None:
        if os.environ.get("AEGIS_REQUIRE_BROWSER"):
            pytest.fail(
                "AEGIS_REQUIRE_BROWSER is set but no Chrome or Chromium executable was found"
            )
        pytest.skip("Chrome or Chromium is not installed")
    return chrome


def wait_for_health(url: str, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"control plane exited with {process.returncode}")
        try:
            if httpx.get(f"{url}/healthz", timeout=0.5).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise AssertionError("control plane did not become healthy")


def test_settings_notification_controls_in_a_browser(tmp_path):
    chrome = chrome_or_skip()

    receiver_path = ROOT / "scripts" / "webhook_receiver.py"
    spec = importlib.util.spec_from_file_location("webhook_receiver", receiver_path)
    assert spec is not None and spec.loader is not None
    receiver_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(receiver_module)
    make_handler = receiver_module.make_handler

    received: list[dict] = []
    receiver = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_handler(SECRET, 300, on_event=received.append)
    )
    receiver_thread = threading.Thread(target=receiver.serve_forever, daemon=True)
    receiver_thread.start()
    receiver_url = f"http://127.0.0.1:{receiver.server_address[1]}/hook"

    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(
        {
            "PORT": str(port),
            "AEGIS_HOST": "127.0.0.1",
            "AEGIS_DB_PATH": str(tmp_path / "aegis.db"),
            "AEGIS_LOG_DIR": str(tmp_path / "logs"),
            "AEGIS_RUNBOOK_DIR": str(ROOT / "runbooks"),
            "AEGIS_API_KEY": "",
            "AEGIS_WEBHOOK_URL": receiver_url,
            "AEGIS_WEBHOOK_SECRET": SECRET,
            "AEGIS_WEBHOOK_TIMEOUT_SECONDS": "1",
            "AEGIS_WEBHOOK_BACKOFF_MS": "0",
            "AEGIS_SLACK_WEBHOOK_URL": "",
            "AEGIS_PAGERDUTY_ROUTING_KEY": "",
            "AEGIS_OPSGENIE_API_KEY": "",
            "AEGIS_TEAMS_WEBHOOK_URL": "",
            "AEGIS_SMTP_HOST": "",
            "AEGIS_WEBHOOK_PAUSE_WINDOWS": "",
            "AEGIS_SLACK_PAUSE_WINDOWS": "",
            "AEGIS_PAGERDUTY_PAUSE_WINDOWS": "",
            "AEGIS_POLL_SECONDS": "1",
            "AEGIS_BLIND_SECONDS": "0",
            "AEGIS_DETECTION_CYCLES": "1",
            "AEGIS_RESOLUTION_CYCLES": "1",
            "PROMETHEUS_URL": "http://127.0.0.1:1",
            "LOKI_URL": "http://127.0.0.1:1",
            "CHECKOUT_URL": "http://127.0.0.1:1",
            "INVENTORY_URL": "http://127.0.0.1:1",
        }
    )
    env.pop("OPENAI_API_KEY", None)
    process = subprocess.Popen(
        [sys.executable, "-m", "aegis.control_main"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page()
                page.goto(f"{base_url}/#/settings", wait_until="domcontentloaded")
                expect(page.locator("#set-notifications")).to_contain_text(
                    "Signed webhook", timeout=10_000
                )
                expect(page.locator("#set-notification-controls")).to_contain_text(
                    "Test Signed webhook"
                )

                page.get_by_role("button", name="Test Signed webhook").click()
                expect(page.locator("#set-notification-controls")).to_contain_text(
                    "Test delivered", timeout=10_000
                )
                assert received and received[0]["event"] == "notification.test"
                expect(page.locator("#set-notification-history")).to_contain_text(
                    "Recent deliveries"
                )
                expect(page.get_by_role("link", name="Export CSV")).to_have_attribute(
                    "href", re.compile(r"/api/notifications/history/export\?limit=100")
                )

                page.get_by_role("button", name="Pause Signed webhook").click()
                expect(page.locator("#set-notification-controls")).to_contain_text(
                    "Resume Signed webhook"
                )
                expect(page.locator("#notification-status")).to_contain_text(
                    "notifications paused"
                )

                page.get_by_role("button", name="Resume all").click()
                expect(page.locator("#set-notification-controls")).to_contain_text(
                    "Pause Signed webhook"
                )
                expect(page.locator("#notification-status")).to_contain_text(
                    "notifications online"
                )

                # Quiet hours saved from Settings replace the configured value until reset.
                windows = page.locator('[data-windows-form="webhook"] input[name="windows"]')
                windows.fill("22:00-07:00")
                page.get_by_role("button", name="Save hours").click()
                expect(page.locator("#set-notification-windows")).to_contain_text(
                    "Saved in Aegis", timeout=10_000
                )
                expect(windows).to_have_value("22:00-07:00")

                # A window covering now makes the next change visible in the UI.
                now = datetime.now(UTC)
                start = (now - timedelta(minutes=1)).strftime("%H:%M")
                end = (now + timedelta(hours=1)).strftime("%H:%M")
                windows.fill(f"{start}-{end}")
                page.get_by_role("button", name="Save hours").click()
                expect(page.locator("#set-notification-controls")).to_contain_text(
                    "until", timeout=10_000
                )
                expect(page.locator("#notification-status")).to_contain_text(
                    "notifications quiet"
                )

                page.get_by_role("button", name="Use configured").click()
                expect(page.locator("#set-notification-windows")).to_contain_text(
                    "From configuration", timeout=10_000
                )
                expect(windows).to_have_value("")

                # Visual layout guard (no pixel baseline): the notification panels must
                # fit the viewport and keep their controls rendered at a usable size,
                # so a CSS regression cannot silently clip the Settings editor.
                page.screenshot(path=str(tmp_path / "settings.png"), full_page=True)
                assert (tmp_path / "settings.png").stat().st_size > 10_000
                layout = page.evaluate(
                    """() => {
                      const viewport = document.documentElement.clientWidth;
                      const problems = [];
                      for (const selector of [
                        '#set-notification-controls',
                        '#set-notification-windows',
                        '#set-notification-history',
                      ]) {
                        const panel = document.querySelector(selector);
                        if (!panel) { problems.push(`${selector}:missing`); continue; }
                        const box = panel.getBoundingClientRect();
                        if (box.width < 200 || box.height < 20) problems.push(`${selector}:collapsed`);
                        if (box.right > viewport + 1) problems.push(`${selector}:overflow`);
                        if (panel.scrollWidth > panel.clientWidth + 1) problems.push(`${selector}:h-scroll`);
                        for (const control of panel.querySelectorAll('button, input')) {
                          const controlBox = control.getBoundingClientRect();
                          if (controlBox.width < 8 || controlBox.height < 8) {
                            problems.push(`${selector}:hidden-control`);
                            break;
                          }
                        }
                      }
                      return problems;
                    }"""
                )
                assert layout == []
            finally:
                browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        receiver.shutdown()
        receiver.server_close()
        receiver_thread.join(timeout=5)


def _start_control_plane(
    tmp_path: Path, api_key: str, extra_env: dict[str, str] | None = None
) -> tuple[subprocess.Popen[bytes], str]:
    """Run the real control plane on a free port with an isolated database."""
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(
        {
            "PORT": str(port),
            "AEGIS_HOST": "127.0.0.1",
            "AEGIS_DB_PATH": str(tmp_path / "aegis.db"),
            "AEGIS_LOG_DIR": str(tmp_path / "logs"),
            "AEGIS_RUNBOOK_DIR": str(ROOT / "runbooks"),
            "AEGIS_API_KEY": api_key,
            "AEGIS_WEBHOOK_URL": "",
            "AEGIS_SLACK_WEBHOOK_URL": "",
            "AEGIS_PAGERDUTY_ROUTING_KEY": "",
            "AEGIS_OPSGENIE_API_KEY": "",
            "AEGIS_TEAMS_WEBHOOK_URL": "",
            "AEGIS_SMTP_HOST": "",
            "AEGIS_BLIND_SECONDS": "0",
            "PROMETHEUS_URL": "http://127.0.0.1:1",
            "LOKI_URL": "http://127.0.0.1:1",
            "CHECKOUT_URL": "http://127.0.0.1:1",
            "INVENTORY_URL": "http://127.0.0.1:1",
        }
    )
    env.update(extra_env or {})
    env.pop("OPENAI_API_KEY", None)
    process = subprocess.Popen(
        [sys.executable, "-m", "aegis.control_main"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return process, base_url


def _stop(process: subprocess.Popen[bytes]) -> None:
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


class _FakePrometheus(BaseHTTPRequestHandler):
    """Answers every instant query with one scrape job, so the setup page has something to offer."""

    def do_GET(self):
        body = json.dumps(
            {
                "status": "success",
                "data": {
                    "resultType": "vector",
                    "result": [{"metric": {"job": "payments"}, "value": [0, "1"]}],
                },
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - signature fixed by the base class
        pass


def test_setup_page_discovers_jobs_and_generates_a_catalog(tmp_path):
    """The guided setup reads the configured Prometheus and hands back a catalog to save."""
    chrome = chrome_or_skip()
    prometheus = ThreadingHTTPServer(("127.0.0.1", 0), _FakePrometheus)
    threading.Thread(target=prometheus.serve_forever, daemon=True).start()
    process, base_url = _start_control_plane(
        tmp_path,
        "browser-admin-key",
        {"PROMETHEUS_URL": f"http://127.0.0.1:{prometheus.server_address[1]}"},
    )
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page()
                page.add_init_script("sessionStorage.setItem('aegis-api-key', 'browser-admin-key')")
                page.goto(f"{base_url}/#/setup", wait_until="domcontentloaded")
                expect(page.locator("#setup-connect")).to_contain_text(
                    "1 scrape jobs found", timeout=10_000
                )
                # Loki is not running here, and no notification destination is configured.
                expect(page.locator("#setup-connect")).to_contain_text("unreachable")
                expect(page.locator("#setup-notifications")).to_contain_text(
                    "No destination is configured"
                )

                page.locator("[data-setup-row=payments] [data-setup-error]").fill("0.2")
                page.get_by_role("button", name="Generate catalog").click()
                catalog = page.locator("#setup-catalog-text")
                expect(catalog).to_have_value(
                    re.compile(r'name = "payments_error_rate"'), timeout=10_000
                )
                assert "threshold = 0.2" in catalog.input_value()
                expect(page.locator("#setup-checklist")).to_contain_text("bundled demo")
            finally:
                browser.close()
    finally:
        _stop(process)
        prometheus.shutdown()


def test_setup_page_says_so_when_prometheus_is_unreachable(tmp_path):
    chrome = chrome_or_skip()
    process, base_url = _start_control_plane(tmp_path, "browser-admin-key")
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page()
                page.add_init_script("sessionStorage.setItem('aegis-api-key', 'browser-admin-key')")
                page.goto(f"{base_url}/#/setup", wait_until="domcontentloaded")
                expect(page.locator("#setup-services")).to_contain_text(
                    "No scrape jobs found", timeout=10_000
                )
                expect(page.locator("#setup-generate")).to_be_disabled()
            finally:
                browser.close()
    finally:
        _stop(process)


def test_principal_panel_mints_a_token_and_hides_actions_the_role_lacks(tmp_path):
    """The Settings panel creates a real principal, and its role then shapes the UI."""
    chrome = chrome_or_skip()

    process, base_url = _start_control_plane(tmp_path, "browser-admin-key")
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page()
                page.add_init_script(
                    "sessionStorage.setItem('aegis-api-key', 'browser-admin-key')"
                )
                page.goto(f"{base_url}/#/settings", wait_until="domcontentloaded")
                expect(page.locator("#session-role")).to_contain_text(
                    "Signed in as operator (admin)", timeout=10_000
                )
                expect(page.locator("#set-principals")).to_contain_text(
                    "No named principals yet"
                )

                page.locator("#principal-name").fill("ada")
                page.locator("#principal-role").select_option("responder")
                page.get_by_role("button", name="Create principal").click()

                token_box = page.locator("code.principal-token")
                expect(token_box).to_be_visible(timeout=10_000)
                token = token_box.inner_text()
                assert token.startswith("aegis_")
                expect(page.locator("#set-principals")).to_contain_text("ada")

                # A fresh tab (no seeded admin key) acts as that responder: management is
                # hidden, engine cycles are not.
                responder = browser.new_page()
                responder.goto(f"{base_url}/#/settings", wait_until="domcontentloaded")
                responder.evaluate(
                    "token => sessionStorage.setItem('aegis-api-key', token)", token
                )
                responder.reload(wait_until="domcontentloaded")
                expect(responder.locator("#session-role")).to_contain_text(
                    "Signed in as ada (responder)", timeout=10_000
                )
                expect(responder.locator("#principal-form")).to_be_hidden()
                expect(responder.locator("#set-principals")).to_contain_text(
                    "Your role cannot manage principals"
                )
                expect(responder.locator("#run-once")).to_be_visible()

                # Batch approval needs the approver role, which a responder does not have.
                responder.goto(f"{base_url}/#/incidents", wait_until="domcontentloaded")
                expect(responder.locator("#batch-approve")).to_be_hidden(timeout=10_000)

                # The audit trail needs audit:read, which a responder lacks: say so
                # instead of showing an empty table or a raw 403 banner.
                responder.goto(f"{base_url}/#/audit", wait_until="domcontentloaded")
                expect(responder.locator("#audit")).to_contain_text(
                    "Audit log restricted", timeout=10_000
                )
                expect(responder.locator("#audit-filters")).to_be_hidden()
                expect(responder.locator("#audit table")).to_have_count(0)

                # Runbooks only need the read permission, so every role still sees them.
                responder.goto(f"{base_url}/#/runbooks", wait_until="domcontentloaded")
                expect(responder.locator("#runbooks article.runbook")).to_have_count(
                    4, timeout=10_000
                )
            finally:
                browser.close()
    finally:
        _stop(process)


def test_control_room_asks_for_the_key_and_drops_a_rejected_one(tmp_path):
    chrome = chrome_or_skip()

    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(
        {
            "PORT": str(port),
            "AEGIS_HOST": "127.0.0.1",
            "AEGIS_DB_PATH": str(tmp_path / "aegis.db"),
            "AEGIS_LOG_DIR": str(tmp_path / "logs"),
            "AEGIS_RUNBOOK_DIR": str(ROOT / "runbooks"),
            "AEGIS_API_KEY": "browser-test-key",
            "AEGIS_WEBHOOK_URL": "",
            "AEGIS_SLACK_WEBHOOK_URL": "",
            "AEGIS_PAGERDUTY_ROUTING_KEY": "",
            "AEGIS_OPSGENIE_API_KEY": "",
            "AEGIS_TEAMS_WEBHOOK_URL": "",
            "AEGIS_SMTP_HOST": "",
            "AEGIS_BLIND_SECONDS": "0",
            "PROMETHEUS_URL": "http://127.0.0.1:1",
            "LOKI_URL": "http://127.0.0.1:1",
            "CHECKOUT_URL": "http://127.0.0.1:1",
            "INVENTORY_URL": "http://127.0.0.1:1",
        }
    )
    env.pop("OPENAI_API_KEY", None)
    process = subprocess.Popen(
        [sys.executable, "-m", "aegis.control_main"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                # A stale key from an earlier session is rejected and dropped from the tab.
                page = browser.new_page()
                page.add_init_script("sessionStorage.setItem('aegis-api-key', 'stale-key')")
                page.goto(f"{base_url}/#/incidents", wait_until="domcontentloaded")
                expect(page.locator("#key-chip-text")).to_have_text("No key", timeout=10_000)

                # The protected view offers to take the key, then renders with it.
                page.get_by_role("button", name="Enter API key").first.click()
                page.locator("#key-dialog-input").fill("browser-test-key")
                page.locator("#key-dialog-input").press("Enter")
                expect(page.locator("#key-chip-text")).to_have_text("Key set")
                expect(page.get_by_text("Select an incident")).to_be_visible(timeout=10_000)
                expect(page.locator(".state-locked")).to_have_count(0)
            finally:
                browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_stalled_overview_does_not_block_the_next_view(tmp_path):
    chrome = chrome_or_skip()
    process, base_url = _start_control_plane(tmp_path, "browser-admin-key")
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page()
                page.add_init_script(
                    "sessionStorage.setItem('aegis-api-key', 'browser-admin-key')"
                )
                # Leave this request pending while the user switches views.
                page.route("**/api/overview", lambda route: None)
                with page.expect_request("**/api/overview") as overview:
                    page.goto(f"{base_url}/#/overview", wait_until="domcontentloaded")
                assert overview.value.headers["authorization"] == "Bearer browser-admin-key"
                with page.expect_response("**/api/incidents?limit=*", timeout=25_000):
                    page.locator('a[data-route="incidents"]').click()
            finally:
                browser.close()
    finally:
        _stop(process)


def test_approvals_and_execution_cover_what_the_dialog_shows(tmp_path):
    """Investigations and incidents that arrive behind an open dialog are never acted on."""
    chrome = chrome_or_skip()

    def fix(target: str) -> dict:
        return {
            "action": "clear_fault", "target": target, "parameters": {"fault": "latency"}, "reason": "r",
        }

    def investigated(store: Store, incident_id: str, target: str) -> None:
        store.upsert_incident(incident_id, f"Title {incident_id}", "high", f"service:{incident_id}", {})
        store.record_investigation(
            incident_id,
            {"mode": "local_fallback", "hypothesis": "h", "confidence": "low", "recommendation": fix(target)},
        )

    # No signal fires here, so the engine would resolve the seeded incidents within seconds.
    process, base_url = _start_control_plane(tmp_path, "browser-key", {"AEGIS_RESOLUTION_CYCLES": "1000"})
    try:
        wait_for_health(base_url, process)
        store = Store(str(tmp_path / "aegis.db"))
        for incident_id in ("inc-one", "inc-old", "inc-legacy"):
            investigated(store, incident_id, "checkout")
        reviewed = {**fix("checkout"), "destination": {"url": "http://127.0.0.1:1/admin/faults/clear"}}
        # Its approval still stands although the stored recommendation is a different one.
        store.merge_incident(
            "inc-old",
            {
                "approval": {
                    "approver": "ada", "approved_at": "2026-01-01T00:00:00+00:00", "recommendation": reviewed,
                    "recommendation_revision": recommendation_revision(reviewed),
                },
                "recommendation": fix("inventory"),
            },
            status="approved",
        )
        # Approved through an earlier release, which did not store what was approved.
        store.merge_incident(
            "inc-legacy",
            {"approval": {"approver": "ada", "approved_at": "2026-01-01T00:00:00+00:00"}},
            status="approved",
        )
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=chrome, headless=True, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page()
                page.add_init_script("sessionStorage.setItem('aegis-api-key', 'browser-key')")
                dialog = page.locator("#confirm-body")
                confirm = page.locator("#confirm-ok")
                toasts = page.locator("#toasts")

                # The recommendation changes while the approval dialog is open.
                page.goto(f"{base_url}/#/incidents/inc-one", wait_until="domcontentloaded")
                page.get_by_role("button", name="Approve remediation").click(timeout=10_000)
                expect(dialog).to_contain_text("clear_fault on checkout")
                expect(dialog).to_contain_text("fault=latency")
                expect(dialog).to_contain_text("http://127.0.0.1:1/admin/faults/clear")
                investigated(store, "inc-one", "inventory")
                confirm.click()
                expect(toasts).to_contain_text("review it again", timeout=10_000)
                assert store.get_incident("inc-one")["status"] == "recommendation_pending"

                # The page then offers the new action for a fresh review.
                expect(page.locator("main")).to_contain_text("inventory", timeout=10_000)
                expect(page.get_by_role("button", name="Approve remediation")).to_be_enabled()
                page.get_by_role("button", name="Approve remediation").click()
                expect(dialog).to_contain_text("clear_fault on inventory")
                confirm.click()
                expect(toasts).to_contain_text("Remediation approved", timeout=10_000)
                approval = store.get_incident("inc-one")["data"]["approval"]
                assert approval["recommendation"]["target"] == "inventory"

                # The execution dialog shows the approved action, not the latest proposal.
                page.goto(f"{base_url}/#/incidents/inc-old", wait_until="domcontentloaded")
                expect(page.locator("main")).to_contain_text("Title inc-old", timeout=10_000)
                page.get_by_role("button", name="Execute fix").click()
                expect(dialog).to_contain_text("Title inc-old")
                expect(dialog).to_contain_text("clear_fault on checkout")
                expect(dialog).to_contain_text("fault=latency")
                expect(dialog).to_contain_text("http://127.0.0.1:1/admin/faults/clear")
                expect(dialog).not_to_contain_text("inventory")
                page.locator("#confirm-cancel").click()

                # An approval that does not record what was reviewed is never shown as runnable.
                page.goto(f"{base_url}/#/incidents/inc-legacy", wait_until="domcontentloaded")
                expect(page.locator("main")).to_contain_text("does not record which version was reviewed", timeout=10_000)
                page.get_by_role("button", name="Execute fix").click()
                expect(dialog).to_contain_text("Title inc-legacy")
                expect(dialog).not_to_contain_text("clear_fault")
                confirm.click()
                expect(toasts).to_contain_text("review it again", timeout=10_000)
                expect(page.get_by_role("button", name="Approve remediation")).to_be_enabled(timeout=10_000)
                assert store.get_incident("inc-legacy")["status"] == "recommendation_pending"
                store.update_incident("inc-legacy", status="closed")

                # Batch approval: one listed incident changes and another arrives behind the dialog.
                investigated(store, "inc-batch-ok", "checkout")
                investigated(store, "inc-batch-changed", "checkout")
                batch = page.locator("#batch-approve")
                expect(batch).to_have_text("Approve pending (2)", timeout=15_000)
                batch.click()
                expect(dialog).to_contain_text("inc-batch-ok")
                expect(dialog).to_contain_text("inc-batch-changed")
                expect(dialog).to_contain_text("(fault=latency) at http://127.0.0.1:1/admin/faults/clear")
                investigated(store, "inc-batch-changed", "inventory")
                investigated(store, "inc-batch-late", "checkout")
                confirm.click()
                expect(toasts).to_contain_text("Approved 1 incident; 1 not approved", timeout=10_000)
                expect(toasts).to_contain_text("inc-batch-changed")
                assert store.get_incident("inc-batch-ok")["status"] == "approved"
                for untouched in ("inc-batch-changed", "inc-batch-late"):
                    assert store.get_incident(untouched)["status"] == "recommendation_pending"
            finally:
                browser.close()
    finally:
        _stop(process)


def test_auditor_lands_on_incidents_and_can_download_the_audit_log(tmp_path):
    chrome = chrome_or_skip()
    process, base_url = _start_control_plane(tmp_path, "browser-admin-key")
    try:
        wait_for_health(base_url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=chrome, headless=True, args=["--no-sandbox"])
            try:
                admin = browser.new_page()
                admin.add_init_script("sessionStorage.setItem('aegis-api-key', 'browser-admin-key')")
                admin.goto(f"{base_url}/#/settings")
                admin.locator("#principal-name").fill("reviewer")
                admin.locator("#principal-role").select_option("auditor", timeout=5000)
                admin.get_by_role("button", name="Create principal").click()
                token = admin.locator("code.principal-token").inner_text()
                page = browser.new_page()
                page.add_init_script(f"sessionStorage.setItem('aegis-api-key', {json.dumps(token)})")
                denied = []
                page.on("response", lambda r: denied.append(r.url) if r.status == 403 else None)
                page.goto(f"{base_url}/#/overview")
                expect(page.locator("#view-incidents")).to_be_visible()
                expect(page.locator("#batch-approve")).to_be_hidden()
                expect(page.locator('[data-route="telemetry"]')).to_be_hidden()
                page.locator('[data-route="audit"]').click()
                expect(page.locator("#audit table")).to_be_visible()
                with page.expect_download() as download:
                    page.get_by_role("button", name="Export audit CSV").click()
                assert download.value.suggested_filename == "aegis-audit.csv"
                page.locator("#key-chip").click()
                expect(page.locator("#session-role")).to_contain_text("reviewer (auditor)")
                expect(page.locator("#run-once")).to_be_hidden()
                expect(page.locator("#principal-form")).to_be_hidden()
                assert not denied
            finally:
                browser.close()
    finally:
        _stop(process)


class _FiringPrometheus(BaseHTTPRequestHandler):
    """Scrapes answer, and the other signals read high."""

    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query).get("query", [""])[0]
        value = "0" if "up{" in query else "0.42"
        body = json.dumps(
            {"status": "success", "data": {"resultType": "vector", "result": [{"metric": {}, "value": [0, value]}]}}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - signature fixed by the base class
        pass


def test_an_alertmanager_incident_in_a_browser(tmp_path):
    chrome = chrome_or_skip()
    logs = tmp_path / "logs"
    logs.mkdir()
    line = {"ts": datetime.now(UTC).isoformat(), "service": "checkout", "level": "error", "message": "payment gateway timed out"}
    (logs / "checkout.jsonl").write_text(json.dumps(line) + "\n")
    prometheus = ThreadingHTTPServer(("127.0.0.1", 0), _FiringPrometheus)
    threading.Thread(target=prometheus.serve_forever, daemon=True).start()
    fake = f"http://127.0.0.1:{prometheus.server_address[1]}"
    process, base_url = _start_control_plane(tmp_path, "", {"PROMETHEUS_URL": fake})
    try:
        wait_for_health(base_url, process)
        alerts = [
            {
                "status": status,
                "labels": {"alertname": "CheckoutErrorsHigh", "service": "checkout", "severity": "critical", "pod": pod},
                "annotations": {"summary": "Checkout is returning errors"},
                "startsAt": "2026-01-01T10:00:00Z",
                "fingerprint": pod,
            }
            for status, pod in [("firing", "checkout-7d9f-abcde"), ("firing", "checkout-7d9f-fghij")]
        ]
        httpx.post(f"{base_url}/api/v1/alertmanager", json={"version": "4", "alerts": alerts}).raise_for_status()
        (incident,) = [
            item
            for item in httpx.get(f"{base_url}/api/incidents").json()["incidents"]
            if item["root_cause_key"].startswith("alertmanager:")
        ]
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=chrome, headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page.goto(f"{base_url}/#/incidents/{incident['id']}", wait_until="domcontentloaded")
                detail = page.locator("#detail")
                for text in (
                    "Affected service",
                    "Alert instances · 2 firing, 0 resolved",
                    "pod=checkout-7d9f-abcde",
                    "payment gateway timed out",
                    "What remains unknown",
                    "Next checks",
                    "Similar past incidents",
                ):
                    expect(detail).to_contain_text(text, ignore_case=True, timeout=10_000)
                expect(detail).not_to_contain_text("Latest signal")
                expect(detail).not_to_contain_text("Approve remediation")
                for name, width in (("desktop", 1440), ("mobile", 390)):
                    page.set_viewport_size({"width": width, "height": 900})
                    page.screenshot(path=str(tmp_path / f"alert-{name}.png"), full_page=True)
                    assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            finally:
                browser.close()
    finally:
        _stop(process)
        prometheus.shutdown()
        prometheus.server_close()


class _FakeKubernetes(BaseHTTPRequestHandler):
    """The four reads diagnostics make, answered from the fixtures."""

    def do_GET(self):
        fixtures = json.loads((ROOT / "tests/fixtures/kubernetes/diagnostics.json").read_text())
        pods = [fixtures["pods"][name] for name in ("crash_loop", "oom_killed", "unschedulable")]
        resource = urlsplit(self.path).path.rsplit("/", 1)[-1]
        answers = {"checkout": fixtures["deployment"], "replicasets": fixtures["replicasets"],
                   "pods": {"items": pods}, "events": fixtures["events"]}
        body = json.dumps(answers[resource]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - signature fixed by the base class
        pass


def test_kubernetes_findings_in_a_browser(tmp_path):
    chrome = chrome_or_skip()
    (tmp_path / "logs").mkdir()
    (tmp_path / "token").write_text("test-token")
    (tmp_path / "catalog.toml").write_text(
        '[[services]]\nname = "checkout"\nliveness = "checkout_down"\n'
        'kubernetes = { namespace = "shop", deployment = "checkout" }\n'
        '[[signals]]\nname = "checkout_down"\ntitle = "Checkout is down"\nseverity = "high"\n'
        'service = "checkout"\ncause = "service:checkout"\nquery = "up{job=\'checkout\'}"\nthreshold = 0.5\n'
        '[[causes]]\nkey = "service:checkout"\nhypothesis = "Checkout is failing."\n'
    )
    prometheus = ThreadingHTTPServer(("127.0.0.1", 0), _FiringPrometheus)
    cluster = ThreadingHTTPServer(("127.0.0.1", 0), _FakeKubernetes)
    for server in (prometheus, cluster):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    process, base_url = _start_control_plane(
        tmp_path,
        "",
        {
            "PROMETHEUS_URL": f"http://127.0.0.1:{prometheus.server_address[1]}",
            "AEGIS_CATALOG_PATH": str(tmp_path / "catalog.toml"),
            "AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED": "true",
            "AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES": "shop",
            "AEGIS_KUBERNETES_API_URL": f"http://127.0.0.1:{cluster.server_address[1]}",
            "AEGIS_KUBERNETES_TOKEN_FILE": str(tmp_path / "token"),
        },
    )
    try:
        wait_for_health(base_url, process)
        alert = {
            "status": "firing",
            "labels": {"alertname": "PodCrashLooping", "service": "checkout", "severity": "critical"},
            "annotations": {"summary": "Checkout pods are restarting"},
            "startsAt": "2026-01-01T10:00:00Z",
        }
        httpx.post(f"{base_url}/api/v1/alertmanager", json={"version": "4", "alerts": [alert]}).raise_for_status()
        (incident,) = [
            item
            for item in httpx.get(f"{base_url}/api/incidents").json()["incidents"]
            if item["root_cause_key"].startswith("alertmanager:")
        ]
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=chrome, headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page.goto(f"{base_url}/#/incidents/{incident['id']}", wait_until="domcontentloaded")
                detail = page.locator("#detail")
                for text in (
                    "Kubernetes · shop/checkout",
                    "CrashLoopBackOff",
                    "OOMKilled",
                    "Unschedulable",
                    "pod/checkout-crash container api",
                    "Check by hand",
                ):
                    expect(detail).to_contain_text(text, ignore_case=True, timeout=10_000)
                expect(detail).not_to_contain_text("Approve remediation")
                page.screenshot(path=str(tmp_path / "kubernetes-desktop.png"), full_page=True)
                mobile = browser.new_page(viewport={"width": 390, "height": 844})
                mobile.goto(f"{base_url}/#/incidents/{incident['id']}", wait_until="domcontentloaded")
                findings = mobile.get_by_role("region", name="Kubernetes findings")
                expect(findings).to_contain_text("Unschedulable", timeout=10_000)
                findings.scroll_into_view_if_needed()
                mobile.screenshot(path=str(tmp_path / "kubernetes-mobile.png"))
                assert mobile.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            finally:
                browser.close()
    finally:
        _stop(process)
        for server in (prometheus, cluster):
            server.shutdown()
            server.server_close()
