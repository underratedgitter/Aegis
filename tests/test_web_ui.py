"""Static checks on the dashboard. The UI has no JS test harness, so assert on the shipped files."""

import re
from pathlib import Path

from fastapi.routing import APIRoute

from aegis import control_plane

STATIC = Path(control_plane.__file__).parent / "static"
INDEX = (STATIC / "index.html").read_text()
APP_JS = (STATIC / "app.js").read_text()
CSS = (STATIC / "styles.css").read_text()

VIEWS = ("overview", "incidents", "chaos", "telemetry", "runbooks", "audit", "setup", "settings")


class TestShell:
    def test_every_view_has_a_nav_link_and_a_section(self):
        for view in VIEWS:
            assert f'href="#/{view}"' in INDEX, view
            assert f'id="view-{view}"' in INDEX, view

    def test_has_landmarks_and_skip_link(self):
        for landmark in ("<nav", "<main", "<header", 'class="skip-link"'):
            assert landmark in INDEX, landmark

    def test_status_regions_announce_updates(self):
        assert 'id="toasts"' in INDEX
        assert 'aria-live="polite"' in INDEX

    def test_confirm_and_key_dialogs_exist(self):
        assert 'id="confirm-dialog"' in INDEX
        assert 'id="key-dialog"' in INDEX

    def test_motion_is_opt_out(self):
        assert "prefers-reduced-motion" in CSS

    def test_focus_is_visible(self):
        assert ":focus-visible" in CSS


class TestNoInlineCode:
    def test_no_inline_event_handlers(self):
        pattern = re.compile(r"\son[a-z]+\s*=\s*[\"']", re.IGNORECASE)
        assert not pattern.search(INDEX)
        assert not pattern.search(APP_JS)

    def test_no_inline_style_attributes(self):
        assert not re.search(r"\sstyle\s*=", INDEX)
        assert not re.search(r"\sstyle=", APP_JS)

    def test_script_assigns_no_inline_handlers(self):
        assert not re.search(r"\.on(click|change|input|submit)\s*=", APP_JS)


class TestRoleAwareViews:
    def test_audit_view_is_gated_on_the_audit_permission(self):
        assert 'id="audit-filters"' in INDEX
        assert 'can("audit:read")' in APP_JS
        assert "function auditBlockedHtml" in APP_JS

    def test_audit_is_not_requested_without_the_permission(self):
        load_audit = APP_JS.split("async function loadAudit() {")[1].split("async function", 1)[0]
        assert 'if (!can("audit:read"))' in load_audit


class TestNoJitter:
    def test_polling_patches_the_dom_in_place(self):
        assert "function patchChildren" in APP_JS
        assert "renderedHtml" in APP_JS
        assert "TIMELINE_LIMIT" in APP_JS

    def test_tabular_numbers_and_stable_scrollbar(self):
        assert "tabular-nums" in CSS
        assert "scrollbar-gutter" in CSS


# Routes for scripts and other systems, which the control room has no screen for.
API_ONLY_ROUTES = frozenset(
    {"/api/principals/{principal_id}/audit-identity/erase", "/api/v1/alertmanager"}
)


class TestEveryEndpointIsReachable:
    def test_app_js_references_every_api_route(self):
        missing = []
        for route in control_plane.app.routes:
            if (
                not isinstance(route, APIRoute)
                or not route.path.startswith(("/api", "/healthz", "/readyz"))
                or route.path in API_ONLY_ROUTES
            ):
                continue
            before, _, rest = route.path.partition("{")
            after = rest.partition("}")[2]
            for piece in (before, after):
                if piece and piece not in APP_JS:
                    missing.append((route.path, piece))
        assert not missing


class TestSetupView:
    def test_the_wizard_has_its_four_steps_and_actions(self):
        for element in ("setup-connect", "setup-form", "setup-catalog", "setup-notifications", "setup-checklist"):
            assert f'id="{element}"' in INDEX, element
        assert 'data-action="setup-copy"' in INDEX
        assert "/api/setup/status" in APP_JS
        assert "/api/setup/catalog" in APP_JS
        assert "AEGIS_CATALOG_PATH" in APP_JS + INDEX

    def test_the_test_notification_step_reuses_the_gated_action(self):
        assert 'can("notifications")' in APP_JS
        assert 'data-action="test-notification"' in APP_JS

    def test_the_view_does_not_requery_the_backends_on_every_poll(self):
        assert re.search(r"setup: \{load: \(\{poll\}\) =>", APP_JS)


class TestSloAndIncidentMemory:
    def test_the_slo_card_and_metric_show_the_burn_rate(self):
        assert "checkout_slo_burn_rate" in APP_JS
        assert "Checkout SLO burn" in APP_JS
        assert "burn_rate" in APP_JS

    def test_incident_detail_has_a_similar_incidents_section(self):
        assert "function similarIncidentsHtml" in APP_JS
        assert "incident.similar_incidents" in APP_JS
        assert ".similar-list" in CSS


class TestEngineHealthDisplay:
    def test_pill_shows_every_engine_state_and_the_reason(self):
        for state in ("degraded", "stalled", "stopped"):
            assert f"engine {state}" in APP_JS, state
        assert 'id="engine-status"' in INDEX
        assert ".pill-warn" in CSS
        assert "state.engine?.reason" in APP_JS

    def test_overview_warns_when_prometheus_is_unreachable(self):
        assert 'id="prom-banner"' in INDEX
        assert 'role="alert"' in INDEX.split('id="prom-banner"')[1].split(">")[0]
        assert "Prometheus unreachable, check PROMETHEUS_URL" in INDEX
        assert "o.telemetry.prometheus" in APP_JS
        assert '$("prom-banner").hidden' in APP_JS
        assert ".banner" in CSS

    def test_settings_view_has_an_engine_health_panel_patched_in_place(self):
        assert 'id="set-engine-status"' in INDEX
        assert 'setHtml("set-engine-status"' in APP_JS
        assert "circuit" in APP_JS

    def test_settings_health_panel_lists_each_alert_signal_state(self):
        body = APP_JS.split("function engineRows(engine)")[1].split("\n}\n")[0]
        assert "engine.signals" in body
        assert "unavailable" in body

    def test_a_failed_engine_read_never_marks_the_control_plane_disconnected(self):
        body = APP_JS.split("async function loadEngineStatus()")[1].split("\n}\n")[0]
        assert "setConnection" not in body


class TestNotificationHealthDisplay:
    def test_settings_view_has_a_notifications_panel(self):
        assert 'id="set-notifications"' in INDEX
        assert 'id="set-notifications-h"' in INDEX
        assert "function notificationRows" in APP_JS
        assert "/api/notifications/status" in APP_JS
        assert "queue_depth" in APP_JS
        assert "worker_running" in APP_JS

    def test_each_destination_and_the_queue_are_rendered(self):
        assert "Signed webhook" in APP_JS
        assert "PagerDuty" in APP_JS
        for label in ("Opsgenie", "Microsoft Teams", "Email"):
            assert label in APP_JS
        assert "Notification queue" in APP_JS
        assert "last_failure_at" in APP_JS

    def test_controls_offer_a_test_and_runtime_pause_resume_per_destination(self):
        assert 'id="set-notification-controls"' in INDEX
        assert "function notificationControls" in APP_JS
        assert "/api/notifications/test" in APP_JS
        assert "testNotification(destination)" in APP_JS
        assert "data-action=\"test-notification\" data-destination" in APP_JS
        assert "pause-notification" in APP_JS
        assert "resume-notification" in APP_JS
        assert "/pause" in APP_JS and "/resume" in APP_JS
        assert "resume-all-notifications" in APP_JS
        assert "/api/notifications/resume-all" in APP_JS
        assert "Scheduled pause:" in APP_JS

    def test_recent_delivery_history_is_rendered_and_filterable(self):
        assert 'id="set-notification-history"' in INDEX
        assert "function notificationHistoryHtml" in APP_JS
        assert "/api/notifications/history" in APP_JS
        assert "Recent deliveries" in APP_JS
        assert "data-history-filter" in APP_JS
        assert "notificationHistoryFilters" in APP_JS
        assert 'data-history-filter="since"' in APP_JS
        assert 'data-history-filter="until"' in APP_JS
        assert "clear-notification-history" in APP_JS
        assert "/api/notifications/history/clear" in APP_JS
        assert "/api/notifications/history/export" in APP_JS
        assert "Export CSV" in APP_JS
        assert "Test queued" in APP_JS
        assert "Test ${esc(latest.result)}" in APP_JS

    def test_quiet_hours_can_be_edited_per_destination(self):
        assert 'id="set-notification-windows"' in INDEX
        assert "function notificationWindowForms" in APP_JS
        assert "data-windows-form" in APP_JS
        assert "/windows" in APP_JS
        assert "Save hours" in APP_JS
        assert "Use configured" in APP_JS
        assert "reset-notification-windows" in APP_JS
        assert "pause_windows_source" in APP_JS
        assert "status.timezone" in APP_JS
        assert "pause_next_change" in APP_JS
        assert "function fmtClockIn" in APP_JS
        assert "Resumes at" in APP_JS

    def test_top_bar_shows_notification_health(self):
        assert 'id="notification-status"' in INDEX
        assert "function renderNotificationPill" in APP_JS
        assert "notifications online" in APP_JS
        assert "notifications paused" in APP_JS
        assert "notifications stopped" in APP_JS
        assert "notifications quiet" in APP_JS
        assert "scheduled_pause" in APP_JS
        assert "notification-status" in APP_JS


class TestRoleAwareActions:
    """The control room must not offer an action the caller's role would be refused."""

    def test_the_ui_reads_the_callers_permissions(self):
        assert '"/api/me"' in APP_JS
        assert 'id="session-role"' in INDEX

    def test_approving_and_executing_need_the_permission(self):
        assert 'pending && can("approve") ? actionButton("approve"' in APP_JS
        assert 'approved && can("execute") ? actionButton("execute"' in APP_JS
        assert '$("batch-approve").hidden = !can("approve");' in APP_JS

    def test_principal_management_needs_the_permission(self):
        assert '$("principal-form").hidden = !mayManagePrincipals;' in APP_JS

    def test_unknown_permissions_hide_nothing(self):
        # Before /api/me answers, and in open demo mode, every action stays visible.
        assert "return !permissions || permissions.includes(permission);" in APP_JS


class TestRemediationOutcomes:
    """The control room must show whether a fix was verified, not just that it ran."""

    def test_verification_states_have_a_label_and_a_style(self):
        for state in ("verifying", "verified", "failed", "unverified"):
            assert f"{state}:" in APP_JS, state
            assert f".verify-{state}" in CSS, state
        assert "function verificationBadge" in APP_JS

    def test_the_badge_is_shown_wherever_an_incident_status_is(self):
        assert APP_JS.count("${verificationBadge(incident)}") == 3

    def test_the_fix_card_reports_attempts_verification_and_escalation(self):
        assert "attempt" in APP_JS
        assert "remediation.verification" in APP_JS
        assert "Escalated" in APP_JS

    def test_execute_distinguishes_replays_and_dry_runs(self):
        assert 'result.status === "dry_run"' in APP_JS
        assert 'result.status === "already_executed"' in APP_JS

    def test_new_audit_actions_are_offered_in_the_filter(self):
        for action in (
            "execute_replayed",
            "execute_dry_run",
            "execute_failed",
            "execute_refused",
            "remediation_verified",
            "remediation_escalated",
        ):
            assert f'"{action}"' in APP_JS, action

    def test_timeline_marks_verification_and_escalation(self):
        assert ".kind-remediation_verified" in CSS
        assert ".kind-remediation_escalated" in CSS
