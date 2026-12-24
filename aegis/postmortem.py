"""Render a finished incident as a Markdown postmortem."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from aegis.storage import utc_now

MAX_TIMELINE_EVENTS = 200
MAX_EVIDENCE_ITEMS = 50
MAX_FIELD_CHARS = 2000


def _one_line(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """Collapse text to one line and cut it at a character budget."""
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else f"{text[:limit].rstrip()}…"


def _cell(value: Any) -> str:
    """Escape a value for a Markdown table cell."""
    return _one_line(value).replace("|", "\\|")


def _quote(value: Any) -> str:
    """Render free text as a blockquote so it cannot become document structure."""
    text = str(value if value is not None else "").strip()
    if not text:
        return "> (not recorded)"
    return "\n".join(f"> {line}" if line.strip() else ">" for line in text.splitlines())


def _duration(start: Any, end: Any) -> str:
    """Human-readable incident duration, or an em dash when either end is missing."""
    if not start or not end:
        return "—"
    try:
        seconds = max(
            0.0,
            (datetime.fromisoformat(str(end)) - datetime.fromisoformat(str(start))).total_seconds(),
        )
    except (ValueError, TypeError):  # unparseable, or one end has a timezone and the other not
        return "—"
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes, seconds = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m" if hours else f"{minutes}m {seconds}s"


def _parameters(parameters: dict[str, Any] | None) -> str:
    if not parameters:
        return "—"
    return ", ".join(f"`{_cell(key)}={_cell(value)}`" for key, value in parameters.items())


def _destination(destination: dict[str, str] | None) -> str:
    """Where the action is sent; the stored value never holds credentials."""
    if not destination:
        return "—"
    return ", ".join(f"{_cell(key)} `{_cell(value)}`" for key, value in destination.items())


def _verification_line(verification: dict[str, Any]) -> str:
    state = verification.get("state") or "not recorded"
    window = verification.get("window_seconds")
    readings = verification.get("readings") or []
    details = []
    if window is not None:
        details.append(f"over {_cell(window)}s")
    if readings:
        details.append(f"{len(readings)} signal check{'s' if len(readings) != 1 else ''}")
    suffix = f" ({', '.join(details)})" if details else ""
    return f"- Verification: **{_cell(state)}**{suffix}"


def render_postmortem(
    incident: dict[str, Any],
    events: list[dict[str, Any]],
    executions: list[dict[str, Any]] | None = None,
) -> str:
    """Render an incident, its timeline and its remediation as a Markdown postmortem."""
    data = incident.get("data") or {}
    investigation = data.get("investigation") or {}
    recommendation = data.get("recommendation") or {}
    approval = data.get("approval") or {}
    remediation = data.get("remediation") or {}
    verification = remediation.get("verification") or {}
    resolution = data.get("resolution") or {}
    executions = executions or []

    lines = [
        f"# Postmortem: {_one_line(incident.get('title'), 200)}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Incident | `{_cell(incident.get('id'))}` |",
        f"| Severity | {_cell(incident.get('severity'))} |",
        f"| Status | {_cell(incident.get('status'))} |",
        f"| Root cause | `{_cell(incident.get('root_cause_key'))}` |",
        f"| First seen | {_cell(incident.get('first_seen'))} |",
        f"| Resolved | {_cell(incident.get('resolved_at') or 'not recorded')} |",
        f"| Duration | {_duration(incident.get('first_seen'), incident.get('resolved_at'))} |",
        f"| Investigation | {_cell(investigation.get('mode') or 'not recorded')} "
        f"({_cell(investigation.get('confidence') or 'n/a')} confidence) |",
        "",
        "## Summary",
        "",
        _quote(investigation.get("hypothesis") or "No investigation was recorded."),
        "",
        "## Timeline",
        "",
    ]

    if events:
        hidden = max(0, len(events) - MAX_TIMELINE_EVENTS)
        if hidden:
            lines += [f"_{hidden} earlier events are not shown._", ""]
        lines += [
            f"- `{_cell(event.get('at'))}` **{_cell(event.get('kind'))}** — "
            f"{_one_line(event.get('message'), 500)}"
            for event in events[-MAX_TIMELINE_EVENTS:]
        ]
    else:
        lines.append("_No timeline events were recorded._")

    lines += ["", "## Evidence", ""]
    evidence = investigation.get("evidence") or []
    if evidence:
        for item in evidence[:MAX_EVIDENCE_ITEMS]:
            lines += [
                f"### {_one_line(item.get('source'), 80)} · {_one_line(item.get('label'), 120)}",
                "",
                _quote(item.get("detail")),
                "",
            ]
        if len(evidence) > MAX_EVIDENCE_ITEMS:
            lines += [
                f"_{len(evidence) - MAX_EVIDENCE_ITEMS} more evidence items are not shown._",
                "",
            ]
    else:
        lines += ["_No evidence was recorded._", ""]

    lines += ["## Remediation", ""]
    if recommendation:
        lines += [
            f"- Proposed: **{_cell(recommendation.get('action'))}** on "
            f"**{_cell(recommendation.get('target'))}**",
            f"- Parameters: {_parameters(recommendation.get('parameters'))}",
            f"- Destination: {_destination(recommendation.get('destination'))}",
            f"- Why: {_one_line(recommendation.get('reason'), 500) or '—'}",
        ]
    else:
        lines.append("- No automated remediation was proposed.")
    if approval:
        approved = approval.get("recommendation") or {}
        action = (
            f"{_cell(approved.get('action'))} on {_cell(approved.get('target'))} "
            f"({_parameters(approved.get('parameters'))}) at "
            f"{_destination(approved.get('destination'))} approved"
            if approved
            else "Approved"
        )
        lines.append(
            f"- {action} by **{_cell(approval.get('approver'))}** at "
            f"{_cell(approval.get('approved_at'))}"
        )
    else:
        lines.append("- No human approval was recorded.")
    if executions:
        lines.append("- Executions:")
        for execution in executions:
            lines.append(
                f"  - {_cell(execution.get('action'))} on {_cell(execution.get('target'))}: "
                f"`{_cell(execution.get('state'))}` after {_cell(execution.get('attempts'))} "
                f"attempt(s) ({_cell(execution.get('started_at'))} → "
                f"{_cell(execution.get('finished_at') or 'in flight')})"
            )
    elif remediation:
        lines.append(
            f"- Executed by **{_cell(remediation.get('approver'))}** at "
            f"{_cell(remediation.get('at'))}"
        )
    if verification:
        lines.append(_verification_line(verification))

    lines += ["", "## Resolution", ""]
    if resolution:
        lines += [
            f"Resolved manually by **{_cell(resolution.get('approver'))}** at "
            f"{_cell(resolution.get('resolved_at'))}.",
            "",
            _quote(resolution.get("note")),
        ]
    elif incident.get("resolved_at"):
        lines.append(
            "Resolved automatically after the alert signals returned below their thresholds."
        )
    else:
        lines.append("The incident is not resolved yet.")

    next_checks = investigation.get("next_checks") or []
    if next_checks:
        lines += ["", "## Next checks", ""]
        lines += [f"- {_one_line(check, 500)}" for check in next_checks]

    lines += ["", "---", "", f"_Generated by Aegis at {_one_line(utc_now())}._", ""]
    return "\n".join(lines)
