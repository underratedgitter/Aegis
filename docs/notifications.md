# Notifications

## Webhook notifications

Set `AEGIS_WEBHOOK_URL` and a secret of at least 16 characters to send signed notifications for `incident.opened`, `incident.resolved` and `incident.escalated`. Each destination (webhook, Slack, PagerDuty, Opsgenie, Teams, email) delivers on its own bounded background queue and thread: the engine and request path never wait for a receiver, a hung or slow receiver delays only its own destination, at most 100 events are queued per destination, and a failed delivery is retried up to `AEGIS_WEBHOOK_MAX_ATTEMPTS` times with exponential backoff for transport errors, HTTP 5xx and 429. A 4xx response is not retried.

Every request has:

| Header | Value |
|---|---|
| `X-Aegis-Event` | `incident.opened`, `incident.resolved` or `incident.escalated` |
| `X-Aegis-Delivery` | A unique delivery id |
| `X-Aegis-Timestamp` | Unix seconds |
| `X-Aegis-Signature` | `sha256=<HMAC-SHA256(secret, timestamp + "." + raw body)>` |

The body is JSON with `event`, `delivery_id`, `occurred_at`, and a summary `incident` (`id`, `title`, `severity`, `status`, `root_cause_key`, `first_seen`, `resolved_at`). Escalations add `verification` and `rules`; resolutions add `resolution` (`automatic` or `manual`) and, for manual resolutions, `approver` and `note`.

Verify the signature against the raw body before trusting it, and reject timestamps older than a few minutes to limit replay:

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), f"{timestamp}.".encode() + raw_body, hashlib.sha256
).hexdigest()
hmac.compare_digest(expected, signature)
```

The URL is operator-configured, not user-supplied. The notifier sends only the incident summary above, never logs, evidence, or the API key. The Settings view shows each destination's delivered/failed/dropped counts, last success and failure times, queue depth and worker state, plus a **Test** button and **Pause**/**Resume** control for each destination, a **Resume all** action when anything is paused, and inline test status (queued, delivered, failed, or dropped). A bounded **Recent deliveries** log shows the newest 20 outcomes (the database keeps 200), can be filtered by destination, result, and date, and can be exported as CSV. The top bar summarizes whether notifications are online, partially paused, fully paused, stopped, or off. The same data is at `GET /api/notifications/status`, `GET /api/notifications/history`, and `aegis_notification_deliveries_total{destination,result}` is exported at `/metrics`.

Pausing affects new deliveries only; events already on the bounded queue still drain. Pause state is stored in SQLite and restored before the notification worker starts. Test sends and pause/resume changes require `AEGIS_API_KEY` when one is configured, are rate-limited like other mutations, and are recorded in the audit log. A PagerDuty test sends a resolve, and an Opsgenie test a close, with a throwaway key rather than opening a real incident.

`AEGIS_WEBHOOK_PAUSE_WINDOWS`, `AEGIS_SLACK_PAUSE_WINDOWS`, `AEGIS_PAGERDUTY_PAUSE_WINDOWS`, `AEGIS_OPSGENIE_PAUSE_WINDOWS`, `AEGIS_TEAMS_PAUSE_WINDOWS` and `AEGIS_EMAIL_PAUSE_WINDOWS` add per-destination daily quiet windows, such as `22:00-07:00` or `22:00-07:00,12:00-12:30`. Windows may cross midnight and are wall-clock times in `AEGIS_NOTIFICATION_TIMEZONE` (default `UTC`, any IANA zone such as `Europe/Berlin`), so the windows stay right across DST changes. New notifications and test sends for that destination are suppressed during its window, while already-queued events drain. The Settings view can save different hours per destination; saved hours are stored in SQLite, apply immediately, survive restarts, and override the configured value until **Use configured** resets them. The Settings view and top bar show which destinations are scheduled, their windows, and the timezone they are read in.

### Slack and PagerDuty adapters

Set `AEGIS_SLACK_WEBHOOK_URL` to a Slack incoming-webhook URL to post a short message for each event. Set `AEGIS_PAGERDUTY_ROUTING_KEY` to an Events API v2 integration key to send `trigger` events for opens/escalations and a matching `resolve` for resolutions; `AEGIS_PAGERDUTY_EVENTS_URL` defaults to `https://events.pagerduty.com/v2/enqueue`. Both adapters share the bounded queue, retry policy, and incident summary fields with the generic webhook, and both are disabled by default.

PagerDuty deduplicates on `aegis-<incident id>`, so a resolution closes the alert opened for that incident. Escalations use the same deduplication key and are marked critical when the incident is critical. Slack text is escaped so incident titles or resolution notes cannot inject a channel mention. These endpoints authenticate themselves through their URL or routing key; unlike the generic webhook, their requests are not HMAC-signed. The generic webhook remains available alongside them.

### Opsgenie, Microsoft Teams and email

All three are disabled until configured, and share the queue, retry policy, quiet windows and incident summary fields above. Nothing but the summary (id, title, severity, status, root cause, first seen, resolved at) and the event's own context, such as the resolution or the approver's note, leaves the process.

- **Opsgenie.** Set `AEGIS_OPSGENIE_API_KEY` to an API integration key. Aegis sends it as `Authorization: GenieKey <key>` to `AEGIS_OPSGENIE_URL` (default `https://api.opsgenie.com`; use `https://api.eu.opsgenie.com` for an EU account). An opened or escalated incident creates an alert with alias `aegis-<incident id>`, a message of at most 130 characters and a priority from the severity (critical P1, high P2, medium P3, low P5). A resolution closes the alert with that alias, so a repeat or an escalation never duplicates it. Opsgenie accepts both requests asynchronously (HTTP 202), so a delivery counts as successful when the request is accepted. A test closes an alias that does not exist, which checks the key without paging anyone.
- **Microsoft Teams.** Set `AEGIS_TEAMS_WEBHOOK_URL` to the URL of a Teams Workflows webhook (the "Post to a channel when a webhook request is received" template). Office 365 connector URLs were retired and are not supported. Aegis posts one Adaptive Card per event. Square and angle brackets in incident text are replaced so a title cannot create a link or a tag. The URL is a credential: anyone who has it can post to the channel.
- **Email.** Set `AEGIS_SMTP_HOST`, `AEGIS_EMAIL_FROM` and `AEGIS_EMAIL_TO` (a comma-separated list; all three or none). `AEGIS_SMTP_PORT` defaults to `587` and `AEGIS_SMTP_SECURITY` to `starttls`; use `ssl` for an implicit-TLS relay on port 465. `AEGIS_SMTP_USERNAME` and `AEGIS_SMTP_PASSWORD` are optional and set together. Startup refuses credentials with `AEGIS_SMTP_SECURITY=none`, so a password never crosses the network in clear text; `none` is for a trusted local relay. Each message is plain text with a one-line subject, such as `[Aegis] incident opened: Checkout is failing`. Transient failures (a dropped connection, a 4xx reply) are retried like the HTTP destinations; a refused recipient or any 5xx reply is not. Aegis relays through your SMTP server and sends nothing itself, so delivery depends on that server accepting the From address.

### Webhook receiver demo

`scripts/webhook_receiver.py` verifies the same signature locally and prints each event:

```bash
# Terminal 1: receive on the host
AEGIS_WEBHOOK_SECRET=0123456789abcdef python3 scripts/webhook_receiver.py

# Terminal 2: point Aegis at it, then start the stack
# Add to .env:
# AEGIS_WEBHOOK_URL=http://host.docker.internal:9099/aegis
# AEGIS_WEBHOOK_SECRET=0123456789abcdef
make start
```

Inject a fault (for example `python3 scripts/chaos.py --service inventory --fault dependency --duration 60`) and the receiver prints the opened and resolved events. The control container reaches the host as `host.docker.internal`; Compose includes the `host-gateway` mapping. The receiver binds `127.0.0.1` by default, so for the Compose demo pass `--host 0.0.0.0` (only on a trusted network), or run the control plane locally and keep the default loopback bind. A missing, stale, or invalid signature is rejected with HTTP 401 before the body is trusted.
