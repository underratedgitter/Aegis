"use strict";

// ── Constants ──────────────────────────────────────────────────────────────────
const POLL_MS = 5000;
// Longer than the server's own worst case for a hung Prometheus and Loki (about 11 s), so
// its "unreachable" answer still arrives.
const READ_TIMEOUT_MS = 15000;
const TIMELINE_LIMIT = 20;
const EVIDENCE_LIMIT = 10;
// An alert investigation gathers more kinds of evidence, every one of them bounded on the server.
const ALERT_EVIDENCE_LIMIT = 20;
const INSTANCE_LIMIT = 10;
const INCIDENT_LIMIT = 200;
const SPARK_POINTS = 48;
const TOAST_LIMIT = 4;
const DEFAULT_APPROVER = "operator";
const APPROVER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 ._@+-]{1,79}$/;
const FINAL_STATUSES = new Set(["resolved", "closed"]);
// Outcome of re-checking the signal after a fix ran (incident.data.remediation.verification.state).
const VERIFY_LABELS = {
  verifying: "Verifying recovery",
  verified: "Fix verified",
  failed: "Fix not working, escalated",
  unverified: "Fix unverified, escalated",
};
const STATUS_ORDER = {open: 0, investigating: 1, recommendation_pending: 2, approved: 3, executing: 3};

const ROUTES = {
  overview: {title: "Overview", eyebrow: "Production control room"},
  incidents: {title: "Incidents", eyebrow: "Live queue"},
  chaos: {title: "Chaos lab", eyebrow: "Controlled failure"},
  telemetry: {title: "Telemetry", eyebrow: "Metrics and logs"},
  runbooks: {title: "Runbooks", eyebrow: "Knowledge base"},
  audit: {title: "Audit log", eyebrow: "Accountability"},
  setup: {title: "Setup", eyebrow: "Guided onboarding"},
  settings: {title: "Settings", eyebrow: "Access and engine"},
};

// Display metadata for the snapshot metrics. "alert" mirrors the thresholds in aegis/incidents.py
// and puts the alert line at the middle of each bar.
const pct = (v) => `${(v * 100).toFixed(1)}%`;
const METRICS = {
  checkout_error_rate: {label: "Checkout error rate", hint: "5xx share of requests · alert above 15%", format: pct, alert: 0.15},
  checkout_p95_latency: {label: "Checkout p95 latency", hint: "95th percentile response time · alert above 750 ms", format: (v) => (v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(2)} s`), alert: 0.75},
  inventory_dependency_errors: {label: "Inventory dependency errors", hint: "Failed calls to inventory per second · alert above 0.05/s", format: (v) => `${v.toFixed(2)}/s`, alert: 0.05},
  checkout_cpu_burn: {label: "Checkout CPU burn", hint: "CPU stress gauge · alert above 0.5", format: (v) => v.toFixed(2), alert: 0.5},
  checkout_slo_burn_rate: {label: "Checkout SLO burn", hint: "Error-budget burn rate · alert above 6x", format: (v) => `${v.toFixed(1)}x`, alert: 6},
};

// ── State ──────────────────────────────────────────────────────────────────────
const state = {
  route: {name: "overview", id: null},
  catalog: null,
  overview: null,
  incidents: null,
  incidentsTotal: 0,
  metrics: null,
  logs: null,
  ready: null,
  setup: null,
  engine: null,
  notifications: null,
  notificationHistory: null,
  notificationTestHistory: null,
  notificationHistoryFilters: {destination: "", result: "", since: "", until: ""},
  notificationTestQueued: {},
  principals: null,
  session: null,
  live: false,
  license: null,
  audit: null,
  runbooks: null,
  detail: {id: null, incident: null},
  errors: {},
  busy: null,
  connected: null,
  autoRefresh: true,
  samples: new Map(),
  chaosLog: [],
  runOnce: null,
};

const $ = (id) => document.getElementById(id);

// ── In-place DOM patching ──────────────────────────────────────────────────────
// Views re-render on every poll. Replacing unchanged markup makes the page flash and drops hover,
// focus, selection and scroll position, so write only what actually changed.
const renderedHtml = new WeakMap();

function syncAttributes(current, wanted) {
  for (const {name} of [...current.attributes]) {
    // "style" is only ever written through the CSSOM (bar widths) and a <details> element owns "open".
    if (name === "style" || (name === "open" && current.nodeName === "DETAILS")) continue;
    if (!wanted.hasAttribute(name)) current.removeAttribute(name);
  }
  for (const {name, value} of wanted.attributes) {
    if (name === "open" && current.nodeName === "DETAILS") continue;
    if (current.getAttribute(name) !== value) current.setAttribute(name, value);
  }
}

// Patch the children of `parent` in place to match `wanted`, keeping every node that is unchanged.
function patchChildren(parent, wanted) {
  const target = wanted.childNodes;
  for (let i = 0; i < target.length; i++) {
    const next = target[i];
    const current = parent.childNodes[i];
    if (!current) parent.appendChild(next.cloneNode(true));
    else if (current.nodeName !== next.nodeName) parent.replaceChild(next.cloneNode(true), current);
    else if (next.nodeType === Node.ELEMENT_NODE) {
      syncAttributes(current, next);
      patchChildren(current, next);
    } else if (current.data !== next.data) current.data = next.data;
  }
  while (parent.childNodes.length > target.length) parent.lastChild.remove();
}

function setHtml(target, html) {
  const el = typeof target === "string" ? $(target) : target;
  if (renderedHtml.get(el) === html) return;
  const template = document.createElement("template");
  template.innerHTML = html;
  patchChildren(el, template.content);
  renderedHtml.set(el, html);
  // Bar widths are set through the CSSOM: inline style attributes are not part of the markup.
  for (const bar of el.querySelectorAll("[data-pct]")) {
    const width = `${bar.dataset.pct}%`;
    if (bar.style.width !== width) bar.style.width = width;
  }
}

// Writing identical text or classes still queues DOM mutations; skip them.
function setText(id, text) {
  const el = $(id);
  if (el.textContent === text) return;
  if (el.firstChild?.nodeType === Node.TEXT_NODE && !el.firstChild.nextSibling) el.firstChild.data = text;
  else el.textContent = text;
}

function setClass(id, className) {
  const el = $(id);
  if (el.className !== className) el.className = className;
}

function setDisabled(id, disabled) {
  const el = $(id);
  if (el.disabled !== disabled) el.disabled = disabled;
}

// ── Formatting ─────────────────────────────────────────────────────────────────
function esc(value) {
  return String(value ?? "").replace(/[&<>'"]/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;"
  }[char]));
}

const pretty = (value) => String(value ?? "").replaceAll("_", " ");
const fmt = (value) => value == null ? "—" : typeof value === "number" ? value.toFixed(value < 1 ? 3 : 1) : value;

function toDate(iso) {
  if (!iso) return null;
  // Log timestamps carry no zone and are UTC.
  const date = new Date(/(?:Z|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

function fmtClock(iso) {
  const date = toDate(iso);
  return date ? date.toLocaleTimeString([], {hour12: false}) : "—";
}

function fmtClockIn(iso, timeZone) {
  const date = toDate(iso);
  if (!date) return "—";
  try {
    return date.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", hour12: false, timeZone});
  } catch {
    return date.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", hour12: false});
  }
}

function fmtStamp(iso) {
  const date = toDate(iso);
  if (!date) return "—";
  if (date.toDateString() === new Date().toDateString()) return fmtClock(iso);
  return `${date.toLocaleDateString([], {month: "short", day: "numeric"})} ${fmtClock(iso)}`;
}

function fmtDuration(seconds) {
  if (seconds == null || Number.isNaN(seconds)) return "—";
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return `${total}s`;
  if (total < 3600) return `${Math.floor(total / 60)}m ${String(total % 60).padStart(2, "0")}s`;
  return `${Math.floor(total / 3600)}h ${String(Math.floor((total % 3600) / 60)).padStart(2, "0")}m`;
}

function incidentDuration(incident) {
  const start = toDate(incident.first_seen);
  const end = incident.resolved_at ? toDate(incident.resolved_at) : new Date();
  return start && end ? (end - start) / 1000 : null;
}

// Stable order so the list does not reshuffle every time a signal refreshes last_seen.
function sortIncidents(incidents) {
  return [...incidents].sort((a, b) =>
    (STATUS_ORDER[a.status] ?? 4) - (STATUS_ORDER[b.status] ?? 4) || b.first_seen.localeCompare(a.first_seen));
}

const iconSvg = (name) => `<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-${name}"/></svg>`;
const incidentHref = (id) => `#/incidents/${encodeURIComponent(id)}`;

// ── Session storage (the key never leaves this tab) ────────────────────────────
function storageGet(name) {
  try {
    return sessionStorage.getItem(name) || "";
  } catch {
    return "";
  }
}

function storageSet(name, value) {
  try {
    if (value) sessionStorage.setItem(name, value);
    else sessionStorage.removeItem(name);
    return true;
  } catch {
    return false;
  }
}

const getApiKey = () => storageGet("aegis-api-key");
const getApprover = () => storageGet("aegis-approver") || DEFAULT_APPROVER;

// What the server says this tab may do. Unknown (before the first read) and demo mode
// (no key configured) both allow everything; the server still refuses what it must.
function can(permission) {
  const permissions = state.session?.permissions;
  return !permissions || permissions.includes(permission);
}

const auditorViews = new Set(["incidents", "audit", "settings"]);

async function loadSession() {
  try {
    state.session = await getJson("/api/me");
    const auditor = state.session.role === "auditor";
    for (const link of document.querySelectorAll(".nav a")) {
      if (!auditorViews.has(link.dataset.route)) link.hidden = auditor;
    }
    for (const panel of document.querySelectorAll('#view-settings .panel:not([aria-labelledby="set-key-h"])')) {
      panel.hidden = auditor;
    }
    $("approver").closest("label").hidden = auditor;
    $("engine-status").hidden = auditor;
    $("notification-status").hidden = auditor;
    if (auditor) {
      $("license-banner").hidden = true;
      $("prom-banner").hidden = true;
    }
  } catch {
    // A failed read keeps the last known permissions; polling tries again.
  }
}

function roleText() {
  const session = state.session;
  if (!session) return "";
  if (!session.role) return "Demo mode: no API key on the control plane, so every action is allowed.";
  return `Signed in as ${session.name} (${session.role}). Actions your role cannot perform are hidden.`;
}

function updateKeyChip() {
  setText("key-chip-text", getApiKey() ? "Key set" : "No key");
}

// ── API ────────────────────────────────────────────────────────────────────────
class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

// The bearer header for protected routes; the key is only sent when one is set.
function authHeaders(headers = {}) {
  const key = getApiKey();
  if (key) headers.Authorization = `Bearer ${key}`;
  // A single sign-on session is a cookie, so writes must also echo its CSRF token.
  if (state.session?.csrf_token) headers["X-CSRF-Token"] = state.session.csrf_token;
  return headers;
}

// Options for a state-changing POST.
function postOptions(body) {
  const headers = authHeaders();
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return {method: "POST", headers, body: body === undefined ? undefined : JSON.stringify(body)};
}

function errorDetail(payload) {
  const detail = payload?.detail;
  if (Array.isArray(detail)) return detail.map((item) => item.msg).filter(Boolean).join("; ");
  return typeof detail === "string" ? detail : "";
}

async function getJson(url, options) {
  const sentKey = getApiKey();
  let response;
  try {
    // Only reads are retried by the dashboard. A mutation may still be running.
    response = await fetch(url, options ?? {headers: authHeaders(), signal: AbortSignal.timeout(READ_TIMEOUT_MS)});
  } catch {
    throw new ApiError("Cannot reach the control plane.", 0);
  }
  // A proxy error page or 5xx may not be JSON; keep the HTTP status as the message.
  const payload = await response.json().catch((error) => {
    if (response.ok && (error.name === "AbortError" || error.name === "TimeoutError")) {
      throw new ApiError("Control plane response timed out.", 0);
    }
    return {detail: `HTTP ${response.status}`};
  });
  if (response.status === 401) {
    // Drop a key the server rejects: polling with it would trip the failed-key lockout.
    // Only if it is still the stored one: a new key saved meanwhile must survive.
    if (sentKey && getApiKey() === sentKey) {
      storageSet("aegis-api-key", "");
      updateKeyChip();
    }
    // Only a control plane with single sign-on configured says so; otherwise the link stays hidden.
    if (response.headers.get("X-Aegis-SSO")) $("sso-login").hidden = false;
    throw new ApiError("API key required. Add the AEGIS_API_KEY in Settings.", 401);
  }
  if (response.status === 429) {
    const wait = response.headers.get("Retry-After");
    throw new ApiError(wait ? `Too many attempts. Retry in ${wait}s.` : "Rate limit exceeded. Slow down and retry shortly.", 429);
  }
  if (!response.ok) throw new ApiError(errorDetail(payload) || "Request failed", response.status);
  return payload;
}

// A user-initiated write: on 401 ask for the key once and retry with it.
async function post(url, body) {
  try {
    return await getJson(url, postOptions(body));
  } catch (error) {
    if (error.status !== 401) throw error;
    if (!(await askForKey(error.message))) throw error;
    return getJson(url, postOptions(body));
  }
}

// ── Toasts and dialogs ─────────────────────────────────────────────────────────
function toast(message, kind = "ok", timeout = kind === "error" ? 8000 : 4500) {
  const container = $("toasts");
  const el = document.createElement("div");
  el.className = `toast toast-${kind}`;
  if (kind === "error") el.setAttribute("role", "alert");
  el.innerHTML = iconSvg(kind === "ok" ? "check" : "alert");
  const text = document.createElement("p");
  text.textContent = message;
  const close = document.createElement("button");
  close.type = "button";
  close.setAttribute("aria-label", "Dismiss notification");
  close.textContent = "×";
  close.addEventListener("click", () => el.remove());
  el.append(text, close);
  container.append(el);
  while (container.children.length > TOAST_LIMIT) container.firstElementChild.remove();
  setTimeout(() => el.remove(), timeout);
}

function openDialog(dialog) {
  dialog.returnValue = "";
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue), {once: true});
    dialog.showModal();
  });
}

// rows: [label, value] pairs shown in the dialog; danger moves the default focus to Cancel.
// note: {label, placeholder} adds a required text field; the dialog then resolves to the typed
// text (false when cancelled) instead of true.
async function confirmDialog({title, message, rows = [], confirmLabel = "Confirm", variant = "", danger = false, note = null}) {
  setText("confirm-title", title);
  const body = $("confirm-body");
  body.replaceChildren();
  if (message) {
    const p = document.createElement("p");
    p.textContent = message;
    body.append(p);
  }
  if (rows.length) {
    const dl = document.createElement("dl");
    for (const [label, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      dl.append(dt, dd);
    }
    body.append(dl);
  }
  let noteInput = null;
  if (note) {
    const label = document.createElement("label");
    label.className = "field";
    const caption = document.createElement("span");
    caption.textContent = note.label;
    noteInput = document.createElement("input");
    noteInput.type = "text";
    noteInput.required = true;
    noteInput.minLength = 3;
    noteInput.maxLength = 500;
    noteInput.autocomplete = "off";
    noteInput.placeholder = note.placeholder ?? "";
    label.append(caption, noteInput);
    body.append(label);
  }
  const ok = $("confirm-ok");
  ok.textContent = confirmLabel;
  ok.className = `btn ${variant}`.trim();
  const result = openDialog($("confirm-dialog"));
  (noteInput ?? (danger ? $("confirm-cancel") : ok)).focus();
  const confirmed = (await result) === "confirm";
  return confirmed && noteInput ? noteInput.value.trim() : confirmed;
}

let keyPrompt = null;
function askForKey(message) {
  keyPrompt ??= (async () => {
    if (message) setText("key-body", message);
    const input = $("key-dialog-input");
    input.value = "";
    const result = openDialog($("key-dialog"));
    input.focus();
    const outcome = await result;
    const key = input.value.trim();
    input.value = "";
    if (outcome !== "save" || !key) return false;
    if (!storageSet("aegis-api-key", key)) toast("Could not store the API key in this browser.", "error");
    updateKeyChip();
    syncSettingsForm();
    return true;
  })().finally(() => { keyPrompt = null; });
  return keyPrompt;
}

// ── Reusable states ────────────────────────────────────────────────────────────
const loadingHtml = (rows = 3) => `<div class="skeletons" role="status" aria-label="Loading"><div class="skel tall"></div>${'<div class="skel"></div><div class="skel w60"></div>'.repeat(rows - 1)}</div>`;

function emptyHtml(title, text, icon = "inbox", extra = "") {
  return `<div class="state">${iconSvg(icon)}<h3>${esc(title)}</h3><p>${text}</p>${extra}</div>`;
}

function errorHtml(error) {
  if (error.status === 401) {
    return `<div class="state state-locked">${iconSvg("lock")}<h3>API key required</h3><p>This view is protected. Provide the AEGIS_API_KEY to see it.</p><button type="button" class="btn" data-action="prompt-key">Enter API key</button></div>`;
  }
  return `<div class="state state-error">${iconSvg("alert")}<h3>Could not load this view</h3><p>${esc(error.message)}</p><button type="button" class="btn btn-ghost" data-action="refresh">Try again</button></div>`;
}

// What a container shows when it has no data yet: an error or a loading skeleton.
const pendingHtml = (name, rows) => (state.errors[name] ? errorHtml(state.errors[name]) : loadingHtml(rows));

// ── Metrics ────────────────────────────────────────────────────────────────────
function recordSamples(metrics) {
  for (const metric of metrics) {
    if (metric.value == null) continue;
    const list = state.samples.get(metric.name) ?? [];
    list.push(metric.value);
    if (list.length > SPARK_POINTS) list.shift();
    state.samples.set(metric.name, list);
  }
}

function sparkHtml(values) {
  if (values.length < 2) return `<svg class="spark" viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true"><line x1="0" y1="16" x2="100" y2="16"/></svg>`;
  const low = Math.min(...values);
  const span = Math.max(...values) - low || 1;
  const points = values.map((v, i) => `${((i / (values.length - 1)) * 100).toFixed(1)},${(28 - ((v - low) / span) * 24).toFixed(1)}`).join(" ");
  return `<svg class="spark" viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true"><polyline points="${points}"/></svg>`;
}

function metricHtml(metric, {spark = false} = {}) {
  // Catalog signals carry their own title and threshold; the demo's metrics have richer labels above.
  const meta = METRICS[metric.name] ?? {
    label: metric.title ?? pretty(metric.name),
    hint: metric.threshold == null ? "" : `alert ${metric.direction === "lt" ? "below" : "above"} ${fmt(metric.threshold)}`,
    format: fmt,
    alert: metric.threshold ?? null,
    below: metric.direction === "lt",
  };
  const known = metric.value != null;
  const hasAlert = meta.alert != null;
  const scale = hasAlert && meta.alert > 0 ? meta.alert * 2 : 1;
  const ratio = known ? Math.min(1, Math.max(0, metric.value / scale)) : 0;
  let tone = "";
  if (known && hasAlert) {
    if (meta.below) tone = metric.value < meta.alert ? " is-bad" : "";
    else tone = metric.value > meta.alert ? " is-bad" : metric.value > meta.alert * 0.6 ? " is-warn" : "";
  }
  const hint = metric.error ? `Unavailable: ${metric.error}` : meta.hint;
  return `<div class="metric">
    <span class="metric-name">${esc(meta.label)}</span>
    <span class="metric-value${known ? tone : " is-empty"}">${known ? esc(meta.format(metric.value)) : "—"}</span>
    <span class="metric-hint">${esc(hint)}</span>
    ${spark ? `<div class="metric-spark">${sparkHtml(state.samples.get(metric.name) ?? [])}</div>` : `<div class="bar" aria-hidden="true"><i class="bar-fill${tone}" data-pct="${(ratio * 100).toFixed(1)}"></i></div>`}
  </div>`;
}

const metricsListHtml = (metrics, options) => `<div class="metric-list">${metrics.map((m) => metricHtml(m, options)).join("")}</div>`;

// ── Overview ───────────────────────────────────────────────────────────────────
// `ok` is true, false, or "warn" for a degraded but working component.
function healthRow(name, ok, detail, status) {
  const tone = ok === "warn" ? "dot-warn" : ok ? "dot-ok" : "dot-bad";
  return `<li class="health-row"><span class="dot ${tone}" aria-hidden="true"></span><span>${esc(name)}<small>${esc(detail)}</small></span><span>${esc(status)}</span></li>`;
}

function sloHtml(slo) {
  if (!slo) return "";
  const budget = slo.error_budget_remaining;
  const tone = budget == null ? "" : budget < 0.25 ? " is-bad" : budget < 0.6 ? " is-warn" : "";
  const actual = slo.actual == null ? "no traffic in window" : `${(slo.actual * 100).toFixed(2)}% available`;
  const burn = slo.burn_rate == null ? "" : ` · ${slo.burn_rate.toFixed(1)}x burn`;
  return `<div class="slo"><div class="slo-head"><strong>${esc(slo.name)}</strong><span>target ${(slo.target * 100).toFixed(1)}% · ${esc(slo.window)}</span></div>
    <div class="slo-head"><span>${esc(actual)}</span><span>${budget == null ? "—" : `${(budget * 100).toFixed(0)}% budget left${burn}`}</span></div>
    <div class="bar" role="img" aria-label="Error budget remaining"><i class="bar-fill${tone}" data-pct="${budget == null ? 0 : (budget * 100).toFixed(1)}"></i></div></div>`;
}

function verificationBadge(incident) {
  const state = incident.data?.remediation?.verification?.state;
  return VERIFY_LABELS[state] ? `<span class="badge verify-${esc(state)}">${esc(VERIFY_LABELS[state])}</span>` : "";
}

function incidentRowHtml(incident) {
  return `<a class="incident-row" href="${incidentHref(incident.id)}">
    <span class="row-badges"><span class="badge severity-${esc(incident.severity)}">${esc(incident.severity)}</span><span class="badge status-${esc(incident.status)}">${esc(pretty(incident.status))}</span>${verificationBadge(incident)}</span>
    <span class="incident-title">${esc(incident.title)}</span><time datetime="${esc(incident.last_seen)}">${esc(fmtStamp(incident.last_seen))}</time></a>`;
}

function setKpi(id, text, tone = "") {
  setText(id, text);
  setClass(id, `kpi-value ${tone}`.trim());
}

function renderOverview() {
  const o = state.overview;
  if (!o) {
    setHtml("ov-metrics", pendingHtml("overview", 5));
    setHtml("ov-health", pendingHtml("overview", 4));
    setHtml("ov-incidents", pendingHtml("overview", 3));
    return;
  }
  setKpi("kpi-open", String(o.open_incidents), o.open_incidents ? "tone-warn" : "tone-good");
  setKpi("kpi-mttr", o.mttr_seconds == null ? "—" : fmtDuration(o.mttr_seconds));
  setText("kpi-mttr-sub", `${o.resolved_incidents} resolved incident${o.resolved_incidents === 1 ? "" : "s"}`);
  const prometheus = o.telemetry.prometheus;
  const promDown = !prometheus.available && Boolean(prometheus.error);
  if ($("prom-banner").hidden === promDown) $("prom-banner").hidden = !promDown;
  setText("prom-banner-detail", promDown ? prometheus.error : "");
  const telemetryUp = Object.values(o.telemetry).filter((t) => t.available).length;
  setKpi("kpi-telemetry", `${telemetryUp}/2`, telemetryUp === 2 ? "tone-good" : "tone-bad");
  const servicesUp = o.services.filter((s) => s.available === true).length;
  const servicesKnown = o.services.filter((s) => s.available !== null).length;
  // Services Aegis cannot see directly do not count as healthy or as down.
  const servicesTone = servicesUp < servicesKnown ? "tone-bad" : servicesKnown < o.services.length ? "" : "tone-good";
  setKpi("kpi-services", `${servicesUp}/${o.services.length}`, servicesTone);
  const slo = o.slos?.[0];
  const budget = slo?.error_budget_remaining;
  setKpi("kpi-budget", budget == null ? "—" : `${(budget * 100).toFixed(0)}%`, budget == null ? "" : budget < 0.25 ? "tone-bad" : budget < 0.6 ? "tone-warn" : "tone-good");
  setText("kpi-budget-sub", slo ? `${slo.name}, rolling ${slo.window}` : "no SLO in the catalog");
  setNavBadge(o.open_incidents);

  setHtml("ov-metrics", state.metrics ? metricsListHtml(state.metrics) : pendingHtml("overview", 5));

  const services = o.services.map((s) => healthRow(
    s.name,
    s.available ?? "warn",
    s.detail ?? s.error ?? `HTTP ${s.status_code ?? "—"}`,
    s.available === null ? "unknown" : s.available ? "healthy" : "down",
  ));
  const sources = Object.entries(o.telemetry).map(([name, t]) => healthRow(name, t.available, t.error ?? "reachable", t.available ? "healthy" : "down"));
  const assisted = o.agent_assisted_rate == null ? "" : `<div class="slo-head"><span>Agent-assisted incidents</span><strong>${Math.round(o.agent_assisted_rate * 100)}%</strong></div>`;
  setHtml("ov-health", `<ul class="health-list">${services.join("")}${sources.join("")}</ul>${sloHtml(o.slos?.[0])}${assisted ? `<div class="slo">${assisted}</div>` : ""}`);

  setHtml("ov-incidents", o.incidents.length
    ? `<div class="incident-rows">${o.incidents.slice(0, 6).map(incidentRowHtml).join("")}</div>`
    : emptyHtml("No incidents yet", `Everything is quiet. ${quietHint()}`, "shield"));
}

// What Aegis watches decides the labels, the service lists and whether the demo-only Chaos lab is offered.
const isDemo = () => !state.catalog || state.catalog.demo;

const quietHint = () => (isDemo()
  ? `Inject a fault from the <a href="#/chaos">Chaos lab</a> to see Aegis respond.`
  : "Aegis opens one when a signal in your catalog crosses its threshold.");

async function loadCatalog() {
  if (state.catalog) return;
  try {
    state.catalog = await getJson("/api/catalog");
  } catch {
    return;
  }
  applyCatalog();
}

function applyCatalog() {
  const chaosLink = document.querySelector('.nav a[data-route="chaos"]')?.closest("li");
  if (chaosLink) chaosLink.hidden = !state.catalog.demo;
  const names = state.catalog.services.map((service) => service.name);
  setText("kpi-services-sub", names.length > 3 ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more` : names.join(", "));
  syncLogServices(names.map((service) => ({service})));
  if (state.route.name === "chaos") renderChaos();
}

// ── License ────────────────────────────────────────────────────────────────────
const LICENSE_LABELS = {
  trial: "trial",
  trial_expired: "trial ended",
  licensed: "licensed",
  expired: "expired",
  invalid: "key not accepted",
};

async function loadLicense() {
  try {
    state.license = await getJson("/api/license");
  } catch {
    return;
  }
  renderLicenseBanner();
}

function renderLicenseBanner() {
  const {attention, message} = state.license;
  setText("license-banner-text", message);
  if ($("license-banner").hidden === attention) $("license-banner").hidden = !attention;
}

function licenseHtml(license) {
  const details = [license.plan && `Plan: ${license.plan}`, license.license_id && `License ID: ${license.license_id}`].filter(Boolean);
  return `<ul class="health-list">${healthRow(license.customer ?? "This installation", license.attention ? "warn" : true, license.message, LICENSE_LABELS[license.state] ?? license.state)}</ul>
    ${details.map((line) => `<p class="muted">${esc(line)}</p>`).join("")}`;
}

async function loadOverview() {
  const [overview, metrics] = await Promise.all([getJson("/api/overview"), getJson("/api/metrics")]);
  state.overview = overview;
  state.metrics = metrics;
  recordSamples(metrics);
  delete state.errors.overview;
}

// ── Incidents ──────────────────────────────────────────────────────────────────
function setNavBadge(count) {
  const badge = $("nav-open");
  setText("nav-open", String(count));
  if (badge.hidden !== (count === 0)) badge.hidden = count === 0;
}

function incidentFilters() {
  return {search: $("inc-search").value.trim().toLowerCase(), status: $("inc-status").value, severity: $("inc-severity").value};
}

function filterIncidents(incidents) {
  const {search, status, severity} = incidentFilters();
  return incidents.filter((i) =>
    (!search || [i.title, i.id, i.root_cause_key].some((field) => field.toLowerCase().includes(search)))
    && (!status || i.status === status)
    && (!severity || i.severity === severity));
}

function incidentItemHtml(incident) {
  const current = state.route.id === incident.id ? ` aria-current="true"` : "";
  return `<li><a class="incident-item" href="${incidentHref(incident.id)}"${current}>
    <span class="row"><span class="badge severity-${esc(incident.severity)}">${esc(incident.severity)}</span><span class="badge status-${esc(incident.status)}">${esc(pretty(incident.status))}</span>${verificationBadge(incident)}</span>
    <span class="incident-title">${esc(incident.title)}</span>
    <span class="incident-meta"><span>${esc(incident.id)} · ${esc(incident.root_cause_key)}</span><span>${esc(fmtStamp(incident.last_seen))}</span></span></a></li>`;
}

// A pending approval the caller's role cannot grant is worth naming, not silently hiding.
function blockedNote(pending, approved) {
  const blocked = [
    pending && !can("approve") ? "approve this remediation" : "",
    approved && !can("execute") ? "execute this fix" : "",
  ].filter(Boolean);
  if (!blocked.length) return "";
  const role = state.session?.role ?? "your role";
  return `<p class="muted" role="status">A <strong>${esc(role)}</strong> cannot ${esc(blocked.join(" or "))}. Ask an approver to act.</p>`;
}

function renderIncidentList() {
  if (!state.incidents) {
    setHtml("incident-list", pendingHtml("incidents", 4));
    setText("inc-count", state.errors.incidents ? "Unavailable" : "Loading…");
    setDisabled("batch-approve", true);
    return;
  }
  const visible = filterIncidents(state.incidents);
  const total = state.incidentsTotal;
  const filtered = visible.length !== state.incidents.length;
  setText("inc-count", `${visible.length}${filtered ? ` of ${state.incidents.length}` : ""} incident${visible.length === 1 ? "" : "s"}${total > state.incidents.length ? ` (newest ${state.incidents.length} of ${total})` : ""}`);
  const pending = state.incidents.filter((i) => i.status === "recommendation_pending").length;
  setText("batch-approve", pending ? `Approve pending (${pending})` : "Approve pending");
  $("batch-approve").hidden = !can("approve");
  setDisabled("batch-approve", pending === 0 || state.busy !== null);
  if (visible.length) {
    setHtml("incident-list", `<ul>${visible.map(incidentItemHtml).join("")}</ul>`);
  } else if (state.incidents.length) {
    setHtml("incident-list", emptyHtml("No matches", "No incidents match the current search and filters.", "search"));
  } else {
    setHtml("incident-list", emptyHtml("No incidents yet", `Nothing has fired. ${quietHint()}`, "shield"));
  }
}

function actionButton(action, id, label, variant = "") {
  const disabled = state.busy !== null ? " disabled" : "";
  const text = state.busy === `${action}:${id}` ? "Working…" : label;
  return `<button type="button" class="btn ${variant}" data-action="${action}" data-id="${esc(id)}"${disabled}>${text}</button>`;
}

function paramChips(parameters) {
  return Object.entries(parameters ?? {}).map(([k, v]) => `<span class="chip">${esc(k)}=${esc(typeof v === "object" ? JSON.stringify(v) : v)}</span>`).join("");
}

// Once approved, the approved snapshot is what runs, whatever a later investigation proposes.
// An approval without a snapshot shows none: the current proposal is not what was approved.
function actionToRun(incident) {
  const approved = incident.status === "approved" || incident.status === "executing";
  return approved ? incident.data?.approval?.recommendation : incident.data?.recommendation;
}

const describeAction = (rec) => `${rec.action} on ${rec.target}`;
const describeParameters = (rec) => Object.entries(rec.parameters ?? {}).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join(", ") || "none";
// The server fills the destination in from its configuration, without credentials.
function describeDestination({destination}) {
  if (!destination) return "unknown";
  return destination.url ?? `deployment ${destination.deployment} in namespace ${destination.namespace} on ${destination.cluster}`;
}
const actionRows = (rec) => [["Action", describeAction(rec)], ["Parameters", describeParameters(rec)], ["Destination", describeDestination(rec)]];
const describeFix = (rec) => `${describeAction(rec)} (${describeParameters(rec)}) at ${describeDestination(rec)}`;

function verificationLine(verification) {
  switch (verification.state) {
    case "verifying": return `Verifying recovery: re-checking the signal for up to ${esc(verification.window_seconds)}s.`;
    case "verified": return "Verified: the signal is back under its threshold.";
    case "failed": return "The action succeeded but the signal is still firing. Escalated to critical for an operator to take over.";
    case "unverified": return "The action succeeded but Aegis could not read the signal to confirm. Escalated to critical for an operator to check.";
    default: return "";
  }
}

const NEEDS_REVIEW = "This approval does not record which version was reviewed, so it cannot be executed. It needs a new review.";

function recommendationHtml(incident) {
  const rec = actionToRun(incident);
  const approval = incident.data?.approval;
  if (!rec && !approval) return "";
  const remediation = incident.data.remediation;
  const done = FINAL_STATUSES.has(incident.status);
  const lines = [];
  if (approval) {
    const approved = approval.recommendation;
    lines.push(`${approved ? `${esc(describeFix(approved))} approved` : "Approved"} by <strong>${esc(approval.approver)}</strong> at ${esc(fmtStamp(approval.approved_at))}.`);
    if (incident.status === "approved" && !incident.approved_revision) lines.push(`<strong>${NEEDS_REVIEW}</strong>`);
  }
  if (remediation) {
    const attempts = remediation.attempts ?? 1;
    lines.push(`Executed by <strong>${esc(remediation.approver)}</strong> at ${esc(fmtStamp(remediation.at))} after ${esc(attempts)} attempt${attempts === 1 ? "" : "s"}.`);
    if (remediation.verification) lines.push(verificationLine(remediation.verification));
    if (remediation.idempotency_key) lines.push(`<small>Execution key ${esc(remediation.idempotency_key)}</small>`);
    lines.push(`<pre class="result-pre">${esc(JSON.stringify(remediation.result ?? {}, null, 2).slice(0, 800))}</pre>`);
  }
  return `<section class="rec-card${done ? " is-done" : ""}" aria-label="Recommended remediation">
    <h3>Proposed safe remediation</h3>
    ${rec ? `<p><strong>${esc(rec.action)}</strong> on <strong>${esc(rec.target)}</strong>${rec.reason ? ` · ${esc(rec.reason)}` : ""}</p>
    ${Object.keys(rec.parameters ?? {}).length ? `<div class="params">${paramChips(rec.parameters)}</div>` : ""}
    <p class="muted">Destination: ${esc(describeDestination(rec))}</p>` : ""}
    ${lines.map((line) => (line.startsWith("<pre") ? line : `<p>${line}</p>`)).join("")}
  </section>`;
}

function signalHtml(evidence) {
  if (!evidence) return "";
  return `<dl class="signal-box" aria-label="Latest signal">
    <div class="wide"><dt>Latest signal</dt><dd title="${esc(evidence.query)}">${esc(pretty(evidence.rule))}</dd></div>
    <div><dt>Value</dt><dd>${esc(fmt(evidence.value))}</dd></div>
    <div><dt>Threshold</dt><dd>${esc(fmt(evidence.threshold))}</dd></div>
    <div><dt>Z-score</dt><dd>${esc(evidence.z_score == null ? "—" : evidence.z_score.toFixed(1))}</dd></div></dl>`;
}

// Filed from Alertmanager: advisory, with alert instances instead of a measured signal.
const isExternalAlert = (incident) => String(incident.root_cause_key).startsWith("alertmanager:");

function affectedService(incident) {
  const matched = incident.data?.investigation?.service;
  if (matched) return matched;
  const labels = incident.data?.latest_evidence?.labels ?? {};
  const named = labels.service || labels.job;
  return named ? `${named} (not in catalog)` : "Unknown";
}

// The earliest start Alertmanager gave for an instance that is still firing, else for any of them.
function alertStarted(incident) {
  const instances = Object.values(incident.data?.alert_instances ?? {});
  const firing = instances.filter((i) => i.status === "firing");
  const starts = (firing.length ? firing : instances).map((i) => i.starts_at).filter(Boolean).sort();
  return starts[0] || incident.data?.latest_evidence?.starts_at || incident.first_seen;
}

function instancesHtml(incident) {
  const all = Object.values(incident.data?.alert_instances ?? {});
  if (!all.length) return "";
  const firing = all.filter((i) => i.status === "firing");
  const resolved = all.filter((i) => i.status !== "firing");
  const rows = [...firing, ...resolved].slice(0, INSTANCE_LIMIT).map((instance) => {
    const labels = Object.entries(instance.labels ?? {}).map(([key, value]) => `<span class="chip">${esc(key)}=${esc(value)}</span>`).join("");
    const when = instance.starts_at ? `since ${fmtStamp(instance.starts_at)}` : "start time not given";
    return `<li class="${instance.status === "firing" ? "is-firing" : ""}"><strong>${esc(pretty(instance.status))}</strong> <small>${esc(when)}</small><div class="instance-labels">${labels || "<span class=\"muted\">no distinguishing labels</span>"}</div></li>`;
  }).join("");
  const more = all.length - INSTANCE_LIMIT;
  return `<section aria-label="Alert instances">
    <h3 class="section-title">Alert instances · ${firing.length} firing, ${resolved.length} resolved</h3>
    ${incident.data?.alert_tracking_incomplete ? `<p class="muted">Not every instance of this alert is tracked, so resolve this incident by hand once the problem is gone.</p>` : ""}
    <ul class="similar-list instance-list">${rows}</ul>
    ${more > 0 ? `<p class="timeline-more">${more} more instance${more === 1 ? "" : "s"} not shown</p>` : ""}
  </section>`;
}

function evidenceHtml(items, limit = EVIDENCE_LIMIT) {
  if (!items.length) return emptyHtml("No agent evidence yet", "Evidence appears once the investigation has run.", "search").replace("class=\"state\"", "class=\"state state-compact\"");
  const shown = items.slice(0, limit).map((item) => {
    const at = item.at ? ` · ${fmtStamp(item.at)}` : "";
    const detail = String(item.detail ?? "");
    const summary = detail.split("\n").find((line) => line.trim()) ?? "";
    return `<details><summary><span class="ev-src">${esc(item.source)} · ${esc(item.label || "observation")}${esc(at)}</span><span class="ev-sum">${esc(summary)}</span></summary><pre>${esc(detail)}</pre></details>`;
  });
  const more = items.length - limit;
  return `<div class="evidence">${shown.join("")}</div>${more > 0 ? `<p class="timeline-more">${more} more evidence item${more === 1 ? "" : "s"} not shown</p>` : ""}`;
}

function kubernetesHtml(reports) {
  return reports.map((report) => {
    const findings = report.findings.map((finding) => `<li class="is-firing">
      <strong>${esc(finding.condition)}</strong><small>${esc(finding.observed_at ? fmtStamp(finding.observed_at) : "time not given")}</small>
      <dl class="k8s-where"><dt>Workload</dt><dd>${esc(finding.workload)}</dd><dt>Namespace</dt><dd>${esc(finding.namespace)}</dd><dt>Resource</dt><dd>${esc(finding.resource)}</dd></dl>
      <ul class="k8s-evidence">${finding.evidence.map((line) => `<li>${esc(line)}</li>`).join("")}</ul>
      <p>Check by hand:</p><ol class="k8s-steps">${finding.next_steps.map((step) => `<li>${esc(step)}</li>`).join("")}</ol>
    </li>`).join("");
    return `<section aria-label="Kubernetes findings">
      <h3 class="section-title chips">Kubernetes · ${esc(report.namespace)}/${esc(report.workload)}</h3>
      <p class="muted">Read ${esc(fmtStamp(report.checked_at))}. ${report.notes.map(esc).join(" ")}</p>
      ${findings ? `<ul class="similar-list k8s-list">${findings}</ul>` : ""}
    </section>`;
  }).join("");
}

function investigationHtml(incident) {
  const investigation = incident.data?.investigation;
  const checks = (investigation?.next_checks ?? []).map((c) => `<li>${esc(c)}</li>`).join("");
  const tools = (investigation?.tools_used ?? []).map((t) => `<span class="chip">${esc(t)}</span>`).join("");
  const pendingText = FINAL_STATUSES.has(incident.status) ? "No investigation was recorded for this incident." : "The agent is still collecting evidence…";
  const external = isExternalAlert(incident);
  const unknowns = (investigation?.unknowns ?? []).map((u) => `<li>${esc(u)}</li>`).join("");
  return `<h3 class="section-title">Agent investigation</h3>
    <p class="hypothesis">${esc(investigation?.hypothesis || pendingText)}</p>
    ${investigation ? `<p class="badges"><span class="badge conf-${esc(investigation.confidence)}">${esc(investigation.confidence)} confidence</span><span class="badge">${esc(pretty(investigation.mode))}</span></p>` : ""}
    ${external ? "" : signalHtml(incident.data?.latest_evidence)}
    ${kubernetesHtml(investigation?.kubernetes ?? [])}
    ${evidenceHtml(investigation?.evidence ?? [], external ? ALERT_EVIDENCE_LIMIT : EVIDENCE_LIMIT)}
    ${unknowns ? `<h3 class="section-title chips">What remains unknown</h3><ul class="checks">${unknowns}</ul>` : ""}
    ${checks ? `<h3 class="section-title chips">Next checks</h3><ul class="checks">${checks}</ul>` : ""}
    ${tools ? `<div class="chips" aria-label="Tools used">${tools}</div>` : ""}
    ${investigation?.fallback_reason ? `<p class="muted chips">Local fallback: ${esc(investigation.fallback_reason)}</p>` : ""}`;
}

function timelineHtml(events, total = events.length) {
  // An open incident logs events continuously; rendering them all makes the page grow on each poll.
  // The API sends only the latest page of events, so the full count comes from events_total.
  const shown = events.slice(-TIMELINE_LIMIT);
  const hidden = total - shown.length;
  return `<h3 class="section-title">Timeline</h3>${hidden ? `<p class="timeline-more">${hidden} earlier events not shown</p>` : ""}
    <ol class="timeline">${shown.map((e) => `<li class="timeline-item kind-${esc(e.kind)}"><small>${esc(fmtStamp(e.at))} · ${esc(e.kind)}</small><p>${esc(e.message)}</p></li>`).join("")}</ol>`;
}

function similarIncidentsHtml(incidents, root) {
  const rows = (incidents ?? []).map((past) => {
    const fix = past.action
      ? `${past.action} on ${past.target ?? "unknown"}${past.fault ? ` (${past.fault})` : ""}`
      : "no automated fix";
    const cause = past.root_cause_key === root ? "" : `other root cause: ${past.root_cause_key}`;
    const outcome = [cause, fix, past.verification].filter(Boolean).join(" · ");
    const when = past.resolved_at ? fmtStamp(past.resolved_at) : "closed";
    return `<li><a href="${incidentHref(past.id)}"><strong>${esc(past.title)}</strong><small>${esc(when)} · ${esc(outcome)}</small></a>${past.hypothesis ? `<p>${esc(past.hypothesis)}</p>` : ""}</li>`;
  }).join("");
  return `<h3 class="section-title">Similar past incidents</h3>${rows ? `<ul class="similar-list">${rows}</ul>` : `<p class="muted">No similar finished incident yet.</p>`}`;
}

function detailHtml(incident) {
  const pending = incident.status === "recommendation_pending";
  const approved = incident.status === "approved";
  const canInvestigate = !FINAL_STATUSES.has(incident.status) && incident.status !== "executing";
  // An executing remediation owns the incident until it finishes.
  const canResolve = canInvestigate;
  const buttons = [
    pending && can("approve") ? actionButton("approve", incident.id, "Approve remediation") : "",
    approved && can("execute") ? actionButton("execute", incident.id, "Execute fix", "btn-warn") : "",
    canInvestigate && can("investigate") ? actionButton("investigate", incident.id, "Re-investigate", "btn-ghost") : "",
    canResolve && can("resolve") ? actionButton("resolve", incident.id, "Resolve", "btn-ghost") : "",
    FINAL_STATUSES.has(incident.status)
      ? `<a class="btn btn-ghost" href="/api/incidents/${encodeURIComponent(incident.id)}/postmortem" data-action="download" data-url="/api/incidents/${encodeURIComponent(incident.id)}/postmortem" download>${iconSvg("download")}Postmortem</a>`
      : "",
  ].join("");
  return `<div class="detail">
    <a class="back-link" href="#/incidents">${iconSvg("back")}All incidents</a>
    <div class="detail-head">
      <div class="row"><span class="badge severity-${esc(incident.severity)}">${esc(incident.severity)}</span><span class="badge status-${esc(incident.status)}">${esc(pretty(incident.status))}</span>${verificationBadge(incident)}<span class="root">${esc(incident.root_cause_key)}</span></div>
      <h2>${esc(incident.title)}</h2>
      <dl class="facts">
        <div><dt>Incident</dt><dd>${esc(incident.id)}</dd></div>
        ${isExternalAlert(incident) ? `<div><dt>Affected service</dt><dd>${esc(affectedService(incident))}</dd></div>
        <div><dt>Alert started</dt><dd>${esc(fmtStamp(alertStarted(incident)))}</dd></div>` : ""}
        <div><dt>Detected</dt><dd>${esc(fmtStamp(incident.first_seen))}</dd></div>
        <div><dt>Last signal</dt><dd>${esc(fmtStamp(incident.last_seen))}</dd></div>
        <div><dt>${incident.resolved_at ? "Time to resolve" : "Open for"}</dt><dd>${esc(fmtDuration(incidentDuration(incident)))}</dd></div>
      </dl>
    </div>
    ${buttons ? `<div class="actions">${buttons}</div>` : ""}
    ${blockedNote(pending, approved)}
    ${recommendationHtml(incident)}
    ${isExternalAlert(incident) ? instancesHtml(incident) : ""}
    <div class="columns"><section aria-label="Investigation">${investigationHtml(incident)}</section><section aria-label="Timeline">${timelineHtml(incident.events ?? [], incident.events_total)}</section></div>
    ${similarIncidentsHtml(incident.similar_incidents, incident.root_cause_key)}
  </div>`;
}

function renderDetail() {
  const {id, incident, error} = state.detail;
  $("view-incidents").classList.toggle("has-selection", id !== null);
  if (id === null) {
    setHtml("detail", emptyHtml("Select an incident", "The agent's investigation trail and recommendation will appear here.", "incidents"));
  } else if (incident) {
    setHtml("detail", detailHtml(incident));
  } else if (error) {
    const missing = error.status === 404;
    setHtml("detail", `<div class="detail"><a class="back-link" href="#/incidents">${iconSvg("back")}All incidents</a>${missing ? emptyHtml("Incident not found", "It may have been removed. Pick another from the list.", "search") : errorHtml(error)}</div>`);
  } else {
    setHtml("detail", `<div class="detail"><a class="back-link" href="#/incidents">${iconSvg("back")}All incidents</a>${loadingHtml(5)}</div>`);
  }
}

const renderIncidents = () => { renderIncidentList(); renderDetail(); };

async function loadIncidents() {
  const wanted = state.route.id;
  const request = getJson(`/api/incidents?limit=${INCIDENT_LIMIT}`);
  const detail = wanted ? getJson(`/api/incidents/${encodeURIComponent(wanted)}`).then((incident) => ({incident}), (error) => ({error})) : null;
  const list = await request;
  state.incidents = sortIncidents(list.incidents);
  state.incidentsTotal = list.pagination.total;
  delete state.errors.incidents;
  setNavBadge(state.incidents.filter((i) => !FINAL_STATUSES.has(i.status)).length);
  if (detail) {
    const result = await detail;
    if (state.route.id === wanted) state.detail = {id: wanted, incident: result.incident ?? null, error: result.error ?? null};
  }
}

// ── Incident actions ───────────────────────────────────────────────────────────
async function perform(key, work) {
  state.busy = key;
  renderCurrent();
  try {
    await work();
  } catch (error) {
    toast(error.status === 401 ? "Action cancelled: an API key is required." : error.message, error.status === 401 ? "warn" : "error");
  } finally {
    state.busy = null;
    renderCurrent();
    refresh();
  }
}

const currentIncident = (id) => (state.detail.incident?.id === id ? state.detail.incident : null);

// The dialog and the request use the same snapshot, so a refresh behind the dialog cannot swap
// in an action the person has not read; the server refuses a revision that is no longer current.
async function approveIncident(id) {
  const incident = currentIncident(id);
  const rec = incident?.data?.recommendation;
  if (!rec) return;
  const approver = getApprover();
  const confirmed = await confirmDialog({
    title: "Approve this remediation?",
    message: "Approving records your name against the recommended action. Nothing runs until someone executes it.",
    rows: [["Incident", incident.title], ...actionRows(rec), ["Approver", approver]],
    confirmLabel: "Approve",
  });
  if (!confirmed) return;
  await perform(`approve:${id}`, async () => {
    await post(`/api/incidents/${encodeURIComponent(id)}/approve`, {approver, recommendation_revision: incident.recommendation_revision});
    toast("Remediation approved. You can execute it now.");
  });
}

// The server never runs an approval it cannot tie to a reviewed version: it answers the
// attempt by taking the approval back, so the incident can be reviewed again.
async function returnToReview(incident, approver) {
  const confirmed = await confirmDialog({
    title: "This approval needs a new review",
    message: `${NEEDS_REVIEW} Nothing will run.`,
    rows: [["Incident", incident.title]],
    confirmLabel: "Return to review",
  });
  if (!confirmed) return;
  await perform(`execute:${incident.id}`, () => post(`/api/incidents/${encodeURIComponent(incident.id)}/execute`, {approver, recommendation_revision: "unverified"}));
}

async function executeIncident(id) {
  const incident = currentIncident(id);
  if (!incident) return;
  const approver = getApprover();
  const revision = incident.approved_revision;
  if (!revision) {
    await returnToReview(incident, approver);
    return;
  }
  const rec = actionToRun(incident);
  const confirmed = await confirmDialog({
    title: "Execute this fix?",
    message: "This calls the service admin API and changes live state. The action was approved and is limited to a known-safe operation.",
    rows: [["Incident", incident.title], ...actionRows(rec), ["Executed by", approver]],
    confirmLabel: "Execute fix",
    variant: "btn-warn",
    danger: true,
  });
  if (!confirmed) return;
  await perform(`execute:${id}`, async () => {
    const result = await post(`/api/incidents/${encodeURIComponent(id)}/execute`, {approver, recommendation_revision: revision});
    if (result.status === "dry_run") toast(`Dry run: ${result.action} on ${result.target} was validated and not sent. Nothing changed.`, "warn");
    else if (result.status === "already_executed") toast(`${result.action} on ${result.target} already ran for this approval; it was not repeated.`);
    else toast(`Executed ${result.action} on ${result.target}. Aegis will verify recovery.`);
  });
}

async function resolveIncident(id) {
  const incident = currentIncident(id);
  const approver = getApprover();
  const note = await confirmDialog({
    title: "Resolve this incident?",
    message: "Closes the incident without running any remediation. Use it when the problem is gone or was fixed outside Aegis; if the signal is still firing the incident reopens.",
    rows: [["Incident", incident?.title ?? id], ["Status", incident ? pretty(incident.status) : "—"], ["Resolved by", approver]],
    confirmLabel: "Resolve",
    note: {label: "Note", placeholder: "Why is this being closed?"},
  });
  if (note === false) return;
  await perform(`resolve:${id}`, async () => {
    await post(`/api/incidents/${encodeURIComponent(id)}/resolve`, {approver, note});
    toast("Incident resolved.");
  });
}

async function investigateIncident(id) {
  await perform(`investigate:${id}`, async () => {
    const result = await post(`/api/incidents/${encodeURIComponent(id)}/investigate`);
    toast(`Investigation complete (${result.investigation.confidence} confidence).`);
  });
}

async function batchApprove() {
  // Exactly what the dialog lists is approved: incidents that arrive later are not in the request.
  const pending = (state.incidents ?? []).filter((i) => i.status === "recommendation_pending" && i.data?.recommendation);
  const approver = getApprover();
  if (!pending.length) {
    toast("No incidents are waiting for approval.", "warn");
    return;
  }
  const confirmed = await confirmDialog({
    title: `Approve ${pending.length} pending incident${pending.length === 1 ? "" : "s"}?`,
    message: "Only the actions listed here are approved. Execution stays a separate action.",
    rows: [["Approver", approver], ...pending.map((i) => [i.title, `${describeFix(i.data.recommendation)} · ${i.id}`])],
    confirmLabel: `Approve ${pending.length}`,
  });
  if (!confirmed) return;
  await perform("batch", async () => {
    const incidents = pending.map((i) => ({id: i.id, recommendation_revision: i.recommendation_revision}));
    const {count, skipped} = await post("/api/incidents/batch/approve", {approver, incidents});
    const shown = skipped.slice(0, 3).map((entry) => `${entry.id}: ${entry.reason}`);
    if (skipped.length > shown.length) shown.push(`and ${skipped.length - shown.length} more`);
    toast(`Approved ${count} incident${count === 1 ? "" : "s"}${skipped.length ? `; ${skipped.length} not approved. ${shown.join(". ")}` : ""}.`, skipped.length ? "warn" : "ok");
  });
}

function saveBlob(blob, filename) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

// A plain link cannot send the API key, so protected files are fetched with it and saved.
async function download(url) {
  try {
    let response = await fetch(url, {headers: authHeaders()});
    if (response.status === 401 && (await askForKey("An API key is required to download this file."))) {
      response = await fetch(url, {headers: authHeaders()});
    }
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new ApiError(errorDetail(payload) || `Download failed (HTTP ${response.status}).`, response.status);
    }
    const name = /filename="?([^";]+)"?/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? "aegis-download";
    saveBlob(await response.blob(), name);
  } catch (error) {
    toast(error instanceof ApiError ? error.message : "Cannot reach the control plane.", "error");
  }
}

async function exportIncidents(format) {
  try {
    const response = await fetch(`/api/incidents/export?format=${format}`, {headers: authHeaders()});
    if (!response.ok) throw new ApiError(response.status === 401 ? "API key required. Add the AEGIS_API_KEY in Settings." : `Export failed (HTTP ${response.status}).`, response.status);
    const text = format === "json" ? JSON.stringify(await response.json(), null, 2) : await response.text();
    saveBlob(new Blob([text], {type: format === "json" ? "application/json" : "text/csv"}), `aegis-incidents-${new Date().toISOString().slice(0, 10)}.${format}`);
    toast(`Exported incidents as ${format.toUpperCase()}.`);
  } catch (error) {
    toast(error instanceof ApiError ? error.message : "Cannot reach the control plane.", "error");
  }
}

// ── Chaos lab ──────────────────────────────────────────────────────────────────
function renderChaos() {
  const demo = isDemo();
  $("chaos-demo").hidden = !demo;
  $("chaos-off").hidden = demo;
  if (!demo) return;
  setDisabled("chaos-submit", state.busy !== null);
  $("chaos-submit").hidden = !can("chaos");
  setHtml("chaos-history", state.chaosLog.length
    ? `<ul class="history">${state.chaosLog.map((entry) => `<li><strong>${esc(pretty(entry.fault))} on ${esc(entry.service)}</strong><small>${esc(fmtClock(entry.at))} · ${entry.duration}s · intensity ${entry.intensity} · ${entry.ok ? "injected" : `failed: ${esc(entry.message)}`}</small></li>`).join("")}</ul>`
    : emptyHtml("Nothing injected yet", `Faults you inject appear here. Watch the <a href="#/incidents">incident queue</a> for Aegis to react.`, "chaos"));
}

async function injectFault(event) {
  event.preventDefault();
  const form = new FormData($("chaos-form"));
  const payload = {
    service: form.get("service"),
    fault: form.get("fault"),
    duration_seconds: Number(form.get("duration")),
    intensity: Number(form.get("intensity")),
  };
  if (!(payload.duration_seconds >= 1 && payload.duration_seconds <= 900)) {
    toast("Duration must be between 1 and 900 seconds.", "error");
    $("chaos-duration").focus();
    return;
  }
  if (!(payload.intensity >= 0.1 && payload.intensity <= 10)) {
    toast("Intensity must be between 0.1 and 10.", "error");
    $("chaos-intensity").focus();
    return;
  }
  const confirmed = await confirmDialog({
    title: "Inject this fault?",
    message: "This degrades a running service on purpose. It clears itself when the duration ends.",
    rows: [["Service", payload.service], ["Fault", pretty(payload.fault)], ["Duration", `${payload.duration_seconds}s`], ["Intensity", String(payload.intensity)]],
    confirmLabel: "Inject fault",
    variant: "btn-danger",
    danger: true,
  });
  if (!confirmed) return;
  const entry = {at: new Date().toISOString(), service: payload.service, fault: payload.fault, duration: payload.duration_seconds, intensity: payload.intensity, ok: false, message: ""};
  setText("chaos-hint", "Injecting…");
  await perform("chaos", async () => {
    try {
      await post("/api/chaos", payload);
      entry.ok = true;
      toast("Fault injected. The engine will evaluate within a few seconds.");
      setTimeout(refresh, 1500);
    } catch (error) {
      entry.message = error.message;
      throw error;
    } finally {
      state.chaosLog.unshift(entry);
      state.chaosLog.length = Math.min(state.chaosLog.length, 20);
      setText("chaos-hint", entry.ok ? "Injected." : entry.message);
    }
  });
}

// ── Telemetry ──────────────────────────────────────────────────────────────────
async function fetchReady() {
  let response;
  try {
    response = await fetch("/readyz", {signal: AbortSignal.timeout(READ_TIMEOUT_MS)});
  } catch {
    throw new ApiError("Cannot reach the control plane.", 0);
  }
  // 503 still carries the check results; that is the interesting case.
  const body = await response.json().catch(() => null);
  if (!body?.checks) throw new ApiError(`Readiness check failed (HTTP ${response.status}).`, response.status);
  return body;
}

async function fetchLive() {
  try {
    const response = await fetch("/healthz", {signal: AbortSignal.timeout(READ_TIMEOUT_MS)});
    return response.ok;
  } catch {
    return false;
  }
}

function logUrl() {
  const service = $("log-service").value;
  return `/api/logs?limit=${encodeURIComponent($("log-limit").value)}${service ? `&service=${encodeURIComponent(service)}` : ""}`;
}

function readyRows(ready) {
  return Object.entries(ready.checks)
    .filter(([name]) => name !== "engine_reason")
    .map(([name, value]) => healthRow(name, value === "ok" ? true : value === "degraded" ? "warn" : false, name === "prometheus" || name === "loki" ? "telemetry backend" : "core component", value));
}

const ENGINE_TONES = {ok: true, degraded: "warn"};
const NOTIFICATION_LABELS = {webhook: "Signed webhook", slack: "Slack", pagerduty: "PagerDuty", opsgenie: "Opsgenie", teams: "Microsoft Teams", email: "Email"};

function notificationRows(status) {
  const rows = [];
  for (const [name, destination] of Object.entries(status.destinations ?? {})) {
    const configured = destination.configured;
    const failures = destination.failed ?? 0;
    const failure = destination.last_failure_at ? ` · last failure ${fmtClock(destination.last_failure_at)}` : "";
    const windows = destination.scheduled_pause ? (destination.pause_windows ?? []).join(", ") : "";
    const change = windows && destination.pause_next_change ? `, until ${fmtClockIn(destination.pause_next_change, status.timezone)} ${status.timezone ?? "UTC"}` : "";
    const scheduled = windows ? ` · scheduled ${windows}${change}` : "";
    const detail = configured
      ? `${destination.delivered ?? 0} delivered · ${failures} failed · ${destination.dropped ?? 0} dropped${failure}${scheduled}`
      : "not configured";
    const tone = configured ? (destination.paused || failures ? "warn" : true) : "warn";
    const stateLabel = configured ? (destination.paused ? "paused" : destination.scheduled_pause ? "scheduled" : "configured") : "off";
    rows.push(healthRow(NOTIFICATION_LABELS[name] ?? name, tone, detail, stateLabel));
  }
  rows.push(healthRow(
    "Notification queue",
    status.queue_depth === 0 ? true : "warn",
    `${status.queue_depth ?? 0} queued · worker ${status.worker_running ? "running" : "stopped"}${status.scheduled_pause ? " · scheduled pause" : ""}`,
    status.enabled ? "enabled" : "disabled",
  ));
  return rows;
}

function latestNotificationTest(destination) {
  return (state.notificationTestHistory ?? state.notificationHistory)?.deliveries?.find(
    (item) => item.destination === destination && item.event === "notification.test",
  );
}

function notificationControls(status) {
  if (!can("notifications")) return '<span class="muted">Your role cannot change notification settings.</span>';
  const destinations = Object.entries(status.destinations ?? {}).filter(([, item]) => item.configured);
  if (!destinations.length) {
    return `<span class="muted">Configure a webhook, Slack, PagerDuty, Opsgenie, Teams or email destination to enable notifications; see docs/notifications.md.</span>`;
  }
  const disabled = state.busy !== null ? " disabled" : "";
  const buttons = [];
  const scheduled = destinations
    .filter(([, item]) => item.scheduled_pause)
    .map(([name, item]) => {
      const detail = (item.pause_windows ?? []).join(", ");
      const change = item.pause_next_change ? `, until ${fmtClockIn(item.pause_next_change, status.timezone)} ${status.timezone ?? "UTC"}` : "";
      return `${NOTIFICATION_LABELS[name] ?? name} (${detail}${change})`;
    });
  if (scheduled.length) {
    buttons.push(`<span class="muted">Scheduled pause: ${esc(scheduled.join("; "))}.</span>`);
  }
  if (destinations.some(([, item]) => item.paused)) {
    buttons.push(`<button type="button" class="btn btn-sm" data-action="resume-all-notifications"${disabled}>Resume all</button>`);
  }
  for (const [name, destination] of destinations) {
    const label = NOTIFICATION_LABELS[name] ?? name;
    if (destination.active) {
      buttons.push(`<button type="button" class="btn btn-sm" data-action="test-notification" data-destination="${esc(name)}"${disabled}>${iconSvg("play")}Test ${esc(label)}</button>`);
    }
    const latest = latestNotificationTest(name);
    const queuedAt = state.notificationTestQueued[name];
    const fresh = latest && (!queuedAt || Date.parse(latest.at) >= Date.parse(queuedAt));
    if (fresh) {
      const tone = latest.result === "delivered" ? "is-ok" : "is-warn";
      buttons.push(`<span class="test-result ${tone}">Test ${esc(latest.result)} · ${fmtClock(latest.at)}</span>`);
    } else if (queuedAt) {
      buttons.push(`<span class="test-result">Test queued</span>`);
    }
    const action = destination.paused ? "resume-notification" : "pause-notification";
    buttons.push(`<button type="button" class="btn btn-ghost btn-sm" data-action="${action}" data-destination="${esc(name)}"${disabled}>${destination.paused ? "Resume" : "Pause"} ${esc(label)}</button>`);
  }
  return buttons.join("");
}

function notificationWindowForms(status) {
  const timezone = status.timezone ?? "UTC";
  const destinations = Object.entries(status.destinations ?? {}).filter(([, item]) => item.configured);
  if (!destinations.length) return "";
  const disabled = state.busy !== null ? " disabled" : "";
  const forms = destinations.map(([name, destination]) => {
    const label = NOTIFICATION_LABELS[name] ?? name;
    const saved = destination.pause_windows_source === "saved";
    const windows = (destination.pause_windows ?? []).join(", ");
    return `<form class="window-form" data-windows-form="${esc(name)}" data-windows-value="${esc(windows)}">
      <label class="field"><span>${esc(label)} quiet hours (${esc(timezone)})</span>
        <input type="text" name="windows" value="${esc(windows)}" placeholder="22:00-07:00, 12:00-12:30" autocomplete="off" spellcheck="false"${disabled}>
        <small class="hint">Daily HH:MM-HH:MM windows; leave empty for no scheduled pause.</small></label>
      <div class="form-actions">
        <button type="submit" class="btn btn-sm"${disabled}>Save hours</button>
        ${saved ? `<button type="button" class="btn btn-ghost btn-sm" data-action="reset-notification-windows" data-destination="${esc(name)}"${disabled}>Use configured</button>` : ""}
        <span class="muted">${saved ? "Saved in Aegis" : "From configuration"}</span>
      </div>
    </form>`;
  });
  return `<div class="window-forms">${forms.join("")}</div>`;
}

function historyOptions(values, selected) {
  return values
    .map(([value, label]) => `<option value="${esc(value)}"${value === selected ? " selected" : ""}>${esc(label)}</option>`)
    .join("");
}

function historyQuery(limit = "20") {
  const query = new URLSearchParams({limit});
  if (state.notificationHistoryFilters.destination) query.set("destination", state.notificationHistoryFilters.destination);
  if (state.notificationHistoryFilters.result) query.set("result", state.notificationHistoryFilters.result);
  if (state.notificationHistoryFilters.since) query.set("since", state.notificationHistoryFilters.since);
  if (state.notificationHistoryFilters.until) query.set("until", state.notificationHistoryFilters.until);
  return query.toString();
}

function notificationHistoryHtml(history) {
  const filters = state.notificationHistoryFilters;
  const destinationOptions = historyOptions(
    [["", "All destinations"], ...Object.entries(NOTIFICATION_LABELS)],
    filters.destination,
  );
  const resultOptions = historyOptions(
    [["", "All results"], ["delivered", "Delivered"], ["failed", "Failed"], ["dropped", "Dropped"]],
    filters.result,
  );
  const controls = `<div class="history-filters">
    <label>Destination<select data-history-filter="destination">${destinationOptions}</select></label>
    <label>Result<select data-history-filter="result">${resultOptions}</select></label>
    <label>From<input type="date" data-history-filter="since" value="${esc(filters.since)}"></label>
    <label>To<input type="date" data-history-filter="until" value="${esc(filters.until)}"></label>
    <button type="button" class="btn btn-ghost btn-sm" data-action="clear-notification-history"${state.busy !== null ? " disabled" : ""}>Clear history</button>
    <a class="btn btn-ghost btn-sm" href="/api/notifications/history/export?${esc(historyQuery("100"))}" data-action="download" data-url="/api/notifications/history/export?${esc(historyQuery("100"))}" download>Export CSV</a>
  </div>`;
  const deliveries = history?.deliveries ?? [];
  const rows = deliveries.map((item) => {
    const detail = `${fmtStamp(item.at)}${item.incident_id ? ` · ${item.incident_id}` : ""}`;
    return healthRow(
      `${NOTIFICATION_LABELS[item.destination] ?? item.destination} · ${item.event || "notification.test"}`,
      item.result === "delivered" ? true : "warn",
      detail,
      item.result,
    );
  });
  const empty = filters.destination || filters.result ? "No deliveries match these filters." : "No deliveries yet.";
  return `<div class="history-head"><h3 class="history-title">Recent deliveries</h3>${controls}</div>${rows.length ? `<ul class="health-list">${rows.join("")}</ul>` : `<p class="muted">${empty}</p>`}`;
}

function engineRows(engine) {
  const tone = ENGINE_TONES[engine.state] ?? false;
  const age = engine.last_success_age_seconds;
  const rows = [
    healthRow("Engine loop", tone, engine.reason ?? `polls every ${engine.poll_seconds}s, cycle timeout ${engine.cycle_timeout_seconds}s`, engine.state),
    healthRow("Last successful cycle", engine.last_success_at != null, engine.last_success_at ? fmtClock(engine.last_success_at) : "none yet", age == null ? "—" : `${Math.round(age)}s ago`),
    healthRow("Consecutive failures", engine.consecutive_failures === 0, `${engine.failures_total} failed of ${engine.cycles_total} cycles`, String(engine.consecutive_failures)),
    healthRow("Last error", !engine.consecutive_failures, engine.last_error_at ? fmtClock(engine.last_error_at) : "never", engine.last_error ?? "none"),
  ];
  for (const [name, signal] of Object.entries(engine.signals ?? {})) {
    rows.push(healthRow(`signal ${name}`, signal === "ok" ? true : signal === "breaching" ? false : "warn", signal === "unavailable" ? "cannot be read, so it is not treated as healthy" : "alert signal", pretty(signal)));
  }
  for (const [name, breaker] of Object.entries(engine.breakers)) {
    const wait = breaker.retry_in_seconds ? `, retry in ${Math.round(breaker.retry_in_seconds)}s` : "";
    rows.push(healthRow(`${name} circuit`, breaker.state === "closed" ? true : breaker.state === "half_open" ? "warn" : false, `circuit breaker${wait}`, pretty(breaker.state)));
  }
  return rows;
}

function logRowHtml(entry) {
  const level = String(entry.level ?? "info").toLowerCase();
  const extras = ["route", "status", "duration_ms", "fault", "dependency", "request_id"].filter((k) => entry[k] != null).map((k) => `${k}=${entry[k]}`).join(" ");
  const title = `${entry.ts} ${level} ${entry.service ?? ""} ${entry.message ?? ""} ${extras}`.trim();
  return `<div class="log-row" title="${esc(title)}"><span class="log-time">${esc(fmtClock(entry.ts))}</span><span class="lvl-${esc(level)}">${esc(level)}</span><span class="log-svc">${esc(entry.service ?? "—")}</span><span>${esc(entry.message ?? "")}${extras ? ` <span class="log-meta">${esc(extras)}</span>` : ""}</span></div>`;
}

function renderLogs() {
  if (!state.logs) {
    setHtml("logs", pendingHtml("telemetry", 4));
    return;
  }
  const level = $("log-level").value;
  const search = $("log-search").value.trim().toLowerCase();
  const rows = state.logs.filter((e) => (!level || String(e.level ?? "").toLowerCase() === level) && (!search || JSON.stringify(e).toLowerCase().includes(search)));
  setText("log-count", String(rows.length));
  setHtml("logs", rows.length ? rows.map(logRowHtml).join("") : emptyHtml("No log lines", state.logs.length ? "Nothing matches the current filters." : "No structured logs are available from this control plane yet.", "telemetry"));
}

// Offer every service logs have come from; which services exist is the catalog's business.
function syncLogServices(logs) {
  const select = $("log-service");
  const known = new Set([...select.options].map((option) => option.value));
  for (const service of new Set(logs.map((entry) => entry.service).filter((name) => typeof name === "string" && name))) {
    if (known.has(service)) continue;
    const option = document.createElement("option");
    option.value = service;
    option.textContent = service;
    select.append(option);
  }
}

function renderTelemetry() {
  setHtml("tel-metrics", state.metrics ? metricsListHtml(state.metrics, {spark: true}) : pendingHtml("telemetry", 4));
  setHtml("tel-sources", state.ready ? `<ul class="health-list">${readyRows(state.ready).join("")}</ul>` : pendingHtml("telemetry", 3));
  renderLogs();
}

async function loadTelemetry() {
  const [metrics, ready, logs] = await Promise.all([getJson("/api/metrics"), fetchReady(), getJson(logUrl())]);
  state.metrics = metrics;
  state.ready = ready;
  state.logs = logs;
  syncLogServices(logs);
  recordSamples(metrics);
  delete state.errors.telemetry;
}

// ── Runbooks ───────────────────────────────────────────────────────────────────
function runbookRefs(slug) {
  return (state.incidents ?? []).filter((i) => (i.data?.investigation?.evidence ?? []).some((e) => e.source === "runbook" && e.label === slug));
}

function renderRunbooks() {
  if (!state.runbooks) {
    setHtml("runbooks", pendingHtml("runbooks", 3));
    return;
  }
  setText("rb-count", String(state.runbooks.length));
  if (!state.runbooks.length) {
    setHtml("runbooks", emptyHtml("No runbooks found", "Add Markdown files to the runbook directory and they appear here.", "runbooks"));
    return;
  }
  setHtml("runbooks", `<div class="runbook-grid">${state.runbooks.map((rb) => {
    const refs = runbookRefs(rb.slug);
    const links = refs.slice(0, 3).map((i) => `<li><a href="${incidentHref(i.id)}">${esc(i.title)}</a></li>`).join("");
    return `<article class="runbook"><h3>${esc(rb.title)}</h3><small>runbooks/${esc(rb.slug)}.md</small>
      ${refs.length ? `<small>Cited by ${refs.length} incident${refs.length === 1 ? "" : "s"}</small><ul>${links}</ul>` : "<small>Not cited by any incident yet</small>"}</article>`;
  }).join("")}</div>`);
}

async function loadRunbooks({poll}) {
  // The list is static between deploys; poll cycles only need it once.
  if (poll && state.runbooks) return;
  const [runbooks, list] = await Promise.all([getJson("/api/runbooks"), getJson(`/api/incidents?limit=${INCIDENT_LIMIT}`)]);
  state.runbooks = runbooks;
  state.incidents = sortIncidents(list.incidents);
  state.incidentsTotal = list.pagination.total;
  delete state.errors.runbooks;
}

// ── Audit log ──────────────────────────────────────────────────────────────────
const KNOWN_AUDIT_ACTIONS = [
  "audit_export", "approve", "batch_approve", "execute", "execute_replayed", "execute_dry_run", "execute_failed",
  "execute_refused", "remediation_verified", "remediation_escalated", "chaos_inject", "investigate",
  "engine_run_once", "incident_resolve", "notification_test", "notification_pause", "notification_resume",
  "notification_resume_all", "notification_history_clear", "principal_create",
  "principal_rotate", "principal_disable", "principal_enable",
];

function syncAuditActions(entries) {
  const select = $("audit-action");
  const known = new Set([...select.options].map((o) => o.value));
  for (const action of [...KNOWN_AUDIT_ACTIONS, ...entries.map((e) => e.action)]) {
    if (known.has(action)) continue;
    known.add(action);
    select.add(new Option(pretty(action), action));
  }
}

function auditRowHtml(entry) {
  const {action, at, incident_id: incidentId, approver, ...rest} = entry;
  const target = incidentId ? `<a href="${incidentHref(incidentId)}">${esc(incidentId)}</a>` : esc(rest.service ?? "—");
  const details = Object.entries(rest).filter(([k]) => k !== "id" && (k !== "service" || incidentId)).map(([k, v]) => `<span class="chip">${esc(k)}=${esc(v)}</span>`).join("");
  return `<tr><td class="nowrap"><time datetime="${esc(at)}">${esc(fmtStamp(at))}</time></td><td><span class="badge">${esc(pretty(action))}</span></td><td>${esc(approver ?? "—")}</td><td>${target}</td><td><span class="kv">${details}</span></td></tr>`;
}

function auditBlockedHtml() {
  return `<div class="state state-locked">${iconSvg("lock")}<h3>Audit log restricted</h3><p>Your role cannot read the audit trail. An auditor, approver or admin can.</p></div>`;
}

function renderAudit() {
  $("audit-filters").hidden = !can("audit:read");
  if (!can("audit:read")) {
    setText("audit-count", "—");
    setHtml("audit", auditBlockedHtml());
    return;
  }
  if (!state.audit) {
    setHtml("audit", pendingHtml("audit", 4));
    return;
  }
  const action = $("audit-action").value;
  const rows = state.audit.entries.filter((e) => !action || e.action === action);
  setText("audit-count", `${state.audit.total}`);
  setHtml("audit", rows.length
    ? `<div class="table-wrap"><table><caption class="sr-only">Audit log, newest first</caption><thead><tr><th scope="col">Time</th><th scope="col">Action</th><th scope="col">Approver</th><th scope="col">Target</th><th scope="col">Details</th></tr></thead><tbody>${rows.map(auditRowHtml).join("")}</tbody></table></div>`
    : emptyHtml("No audit entries", state.audit.entries.length ? "No entries match this action." : "Approvals, executions and fault injections are recorded here once they happen.", "audit"));
}

async function loadAudit() {
  // Without the permission the request would only be refused, so do not ask.
  if (!can("audit:read")) {
    delete state.errors.audit;
    return;
  }
  const action = $("audit-action").value;
  const filter = action ? `&action=${encodeURIComponent(action)}` : "";
  const audit = await getJson(`/api/audit?limit=${encodeURIComponent($("audit-limit").value)}${filter}`);
  state.audit = audit;
  syncAuditActions(audit.entries);
  delete state.errors.audit;
}

// ── Settings ───────────────────────────────────────────────────────────────────
function syncSettingsForm() {
  const key = $("api-key");
  const approver = $("approver");
  if (document.activeElement !== key) key.value = getApiKey();
  if (document.activeElement !== approver) approver.value = storageGet("aegis-approver");
  approver.placeholder = DEFAULT_APPROVER;
  setText("key-status", getApiKey() ? "A key is stored for this tab." : "No key stored.");
  $("auto-refresh").checked = state.autoRefresh;
}

function renderRunOnce() {
  const result = state.runOnce;
  if (!result) {
    setHtml("run-once-result", "");
    return;
  }
  const items = result.fired.map((i) => `<li><a href="${incidentHref(i.id)}">${esc(i.title)}</a> <span class="badge status-${esc(i.status)}">${esc(pretty(i.status))}</span></li>`).join("");
  setHtml("run-once-result", result.fired.length
    ? `<strong>${result.fired.length} rule${result.fired.length === 1 ? "" : "s"} fired at ${esc(fmtClock(result.at.toISOString()))}</strong><ul class="checks">${items}</ul>`
    : `<strong>No rules fired at ${esc(fmtClock(result.at.toISOString()))}.</strong> Everything is within thresholds.`);
}

// ── Guided setup ───────────────────────────────────────────────────────────────
async function loadSetup() {
  state.setup = await getJson("/api/setup/status");
  delete state.errors.setup;
}

const setupBackendRow = (name, backend, found) =>
  healthRow(name, backend.reachable, backend.reachable ? found : backend.error, backend.reachable ? "connected" : "unreachable");

const setupServiceRow = (job) => `<div class="field" data-setup-row="${esc(job)}">
  <label><input type="checkbox" checked> <strong>${esc(job)}</strong></label>
  <div class="field-row">
    <label class="field"><span>Error rate above</span><input type="number" data-setup-error min="0.001" max="1" step="any" value="0.05"></label>
    <label class="field"><span>p95 latency above (s)</span><input type="number" data-setup-latency min="0.001" max="3600" step="any" value="1"></label>
  </div></div>`;

function setupNotificationsHtml(status) {
  if (!status.notifications.length) {
    return `<p class="muted">No destination is configured. Set one in the environment (see docs/notifications.md), then re-check.</p>`;
  }
  const names = status.notifications.map((name) => NOTIFICATION_LABELS[name] ?? name).join(", ");
  const button = can("notifications")
    ? `<div class="form-actions"><button type="button" class="btn" data-action="test-notification" data-destination="all"${state.busy !== null ? " disabled" : ""}>Send test notification</button></div>`
    : `<p class="muted">Your role cannot send a test. Ask an admin.</p>`;
  return `<p>Configured: <strong>${esc(names)}</strong>. A test goes to every configured destination without opening an incident.</p>${button}`;
}

function setupChecklistHtml(status) {
  const {prometheus, loki, catalog, notifications} = status;
  return `<ul class="health-list">${[
    healthRow("Prometheus", prometheus.reachable, "Metrics source", prometheus.reachable ? "connected" : "not connected"),
    healthRow("Loki", loki.reachable, "Log source", loki.reachable ? "ready" : "not ready"),
    healthRow("Service catalog", catalog.demo ? "warn" : true, "Set AEGIS_CATALOG_PATH to your catalog file", catalog.demo ? "bundled demo" : `${catalog.services} services`),
    healthRow("Notifications", notifications.length ? true : "warn", "At least one destination", notifications.length ? `${notifications.length} configured` : "none"),
    healthRow("API key", status.api_key_set ? true : "warn", "AEGIS_API_KEY protects every action", status.api_key_set ? "set" : "not set"),
  ].join("")}</ul>`;
}

function renderSetup() {
  const status = state.setup;
  if (!status) {
    setHtml("setup-connect", state.errors.setup ? errorHtml(state.errors.setup) : loadingHtml(2));
    return;
  }
  const {prometheus, loki} = status;
  setHtml("setup-connect", `<ul class="health-list">${setupBackendRow("Prometheus", prometheus, `${prometheus.jobs.length} scrape jobs found`)}${setupBackendRow("Loki", loki, "Ready")}</ul>`);
  setHtml("setup-services", prometheus.jobs.length
    ? prometheus.jobs.map(setupServiceRow).join("")
    : `<p class="muted">No scrape jobs found. Connect Prometheus first, then re-check.</p>`);
  setDisabled("setup-generate", state.busy !== null || !prometheus.jobs.length);
  setHtml("setup-notifications", setupNotificationsHtml(status));
  setHtml("setup-checklist", setupChecklistHtml(status));
}

async function generateSetupCatalog(event) {
  event.preventDefault();
  const services = [...document.querySelectorAll("#setup-services [data-setup-row]")]
    .filter((row) => row.querySelector('input[type="checkbox"]').checked)
    .map((row) => ({
      name: row.dataset.setupRow,
      error_rate_threshold: Number(row.querySelector("[data-setup-error]").value),
      p95_latency_seconds: Number(row.querySelector("[data-setup-latency]").value),
    }));
  if (!services.length) {
    toast("Select at least one service.", "warn");
    return;
  }
  await perform("setup-catalog", async () => {
    const result = await post("/api/setup/catalog", {services});
    $("setup-catalog-text").value = result.catalog;
    $("setup-catalog").hidden = false;
    toast(`Catalog generated for ${result.services} service${result.services === 1 ? "" : "s"}.`);
  });
}

async function copySetupCatalog() {
  const field = $("setup-catalog-text");
  try {
    await navigator.clipboard.writeText(field.value);
    toast("Catalog copied.");
  } catch {
    field.select();
    toast("Could not copy automatically. The text is selected: press Ctrl+C.", "warn");
  }
}

// ── Named principals ───────────────────────────────────────────────────────────
async function loadPrincipals() {
  try {
    state.principals = await getJson("/api/principals");
  } catch (error) {
    // The demo has no shared key, and a non-admin token cannot manage principals.
    if (error.status !== 403 && error.status !== 503) throw error;
    state.principals = {unavailable: error.status === 403
      ? "Admin access is required to manage principals."
      : "Set AEGIS_API_KEY on the control plane to manage principals."};
  }
}

function principalRows(principals) {
  return principals.map((principal) => {
    const enabled = principal.disabled
      ? '<span class="badge status-closed">disabled</span>'
      : '<span class="badge">enabled</span>';
    const toggle = principal.disabled
      ? `<button type="button" class="btn btn-sm" data-action="enable-principal" data-id="${principal.id}">Enable</button>`
      : `<button type="button" class="btn btn-sm" data-action="disable-principal" data-id="${principal.id}">Disable</button>`;
    return `<li class="principal-row"><span><strong>${esc(principal.name)}</strong> <span class="badge">${esc(principal.role)}</span> ${enabled}</span><span class="form-actions">${toggle}<button type="button" class="btn btn-ghost btn-sm" data-action="rotate-principal" data-id="${principal.id}">Rotate token</button></span></li>`;
  }).join("");
}

function principalsHtml(principals) {
  if (!principals) return pendingHtml("settings", 2);
  if (principals.unavailable) return `<p class="muted">${esc(principals.unavailable)}</p>`;
  if (!principals.principals.length) return '<p class="muted">No named principals yet. The shared API key still works as an admin credential.</p>';
  return `<ul class="principal-list">${principalRows(principals.principals)}</ul>`;
}

function showPrincipalToken(result) {
  setHtml("principal-token", `<strong>New token for ${esc(result.principal.name)} (${esc(result.principal.role)})</strong><p class="muted">Copy it now; it is stored only as a hash and cannot be shown again.</p><code class="principal-token">${esc(result.token)}</code>`);
}

async function createPrincipal(event) {
  event.preventDefault();
  const name = $("principal-name").value.trim();
  if (!APPROVER_PATTERN.test(name)) {
    toast("Principal name must start with a letter or digit and use letters, digits, space and . _ @ + - (2 to 80 characters).", "error");
    $("principal-name").focus();
    return;
  }
  await perform("create-principal", async () => {
    const result = await post("/api/principals", {name, role: $("principal-role").value});
    $("principal-name").value = "";
    showPrincipalToken(result);
    toast(`Principal ${result.principal.name} created. Copy its token now.`);
  });
}

async function rotatePrincipal(id) {
  const confirmed = await confirmDialog({
    title: "Rotate this token?",
    message: "The current token stops working immediately. Update any script that uses it.",
    confirmLabel: "Rotate token",
    danger: true,
  });
  if (!confirmed) return;
  await perform(`rotate-principal:${id}`, async () => {
    const result = await post(`/api/principals/${encodeURIComponent(id)}/rotate`);
    showPrincipalToken(result);
    toast(`Token rotated for ${result.principal.name}. Copy the new token now.`);
  });
}

async function setPrincipalDisabled(id, disabled) {
  const path = disabled
    ? `/api/principals/${encodeURIComponent(id)}/disable`
    : `/api/principals/${encodeURIComponent(id)}/enable`;
  await perform(`${disabled ? "disable" : "enable"}-principal:${id}`, async () => {
    await post(path);
    toast(`Principal ${disabled ? "disabled" : "enabled"}.`);
  });
}

function renderSettings() {
  setText("session-role", roleText());
  $("sign-out").hidden = state.session?.source !== "oidc";
  setDisabled("run-once", state.busy !== null);
  // A detection cycle is an engine action, so only a role that may run engines sees it.
  $("run-once").hidden = !can("engine:run");
  renderRunOnce();
  setHtml("set-engine-status", state.engine ? `<ul class="health-list">${engineRows(state.engine).join("")}</ul>` : "");
  setHtml("set-notifications", state.notifications ? `<ul class="health-list">${notificationRows(state.notifications).join("")}</ul>` : pendingHtml("settings", 3));
  setHtml("set-notification-controls", state.notifications ? notificationControls(state.notifications) : "");
  // Polling re-renders this view, so never replace the editor while its text is being typed.
  const typing = document.activeElement?.matches("input") && $("set-notification-windows").contains(document.activeElement);
  if (state.notifications && !typing) {
    const host = $("set-notification-windows");
    setHtml("set-notification-windows", notificationWindowForms(state.notifications));
    // The DOM is patched, not replaced, so a reused input keeps its old text: resync it.
    for (const form of host.querySelectorAll("[data-windows-form]")) {
      const input = form.elements.windows;
      if (input && input.value !== form.dataset.windowsValue) input.value = form.dataset.windowsValue ?? "";
    }
  }
  setHtml("set-notification-history", state.notificationHistory ? notificationHistoryHtml(state.notificationHistory) : "");
  const mayManagePrincipals = can("principals");
  $("principal-form").hidden = !mayManagePrincipals;
  setHtml("set-principals", mayManagePrincipals
    ? principalsHtml(state.principals)
    : `<p class="muted">Your role cannot manage principals. Ask an admin.</p>`);
  setHtml("set-ai", state.ai ? `<p>${esc(state.ai.message)}</p>` : pendingHtml("settings", 1));
  setHtml("set-license", state.license ? licenseHtml(state.license) : pendingHtml("settings", 1));
  if (!state.ready) {
    setHtml("set-health", pendingHtml("settings", 4));
    return;
  }
  const live = state.live ? healthRow("Liveness", true, "GET /healthz", "ok") : healthRow("Liveness", false, "GET /healthz", "down");
  setHtml("set-health", `<ul class="health-list">${live}${healthRow("Readiness", state.ready.status === "ok", "GET /readyz", state.ready.status)}${readyRows(state.ready).join("")}</ul>`);
}

async function loadSettings() {
  await loadPrincipals();
  const pendingTests = Object.keys(state.notificationTestQueued).length > 0;
  const [ready, live, ai, history, testHistory] = await Promise.all([
    fetchReady(),
    fetchLive(),
    getJson("/api/ai"),
    getJson(`/api/notifications/history?${historyQuery()}`),
    ...(pendingTests ? [getJson("/api/notifications/history?limit=100")] : []),
  ]);
  state.ready = ready;
  state.live = live;
  state.ai = ai;
  state.notificationHistory = history;
  if (testHistory) state.notificationTestHistory = testHistory;
  for (const [destination, queuedAt] of Object.entries(state.notificationTestQueued)) {
    const latest = latestNotificationTest(destination);
    if (latest && Date.parse(latest.at) >= Date.parse(queuedAt)) delete state.notificationTestQueued[destination];
  }
  delete state.errors.settings;
}

async function testNotification(destination) {
  await perform(`test-notification:${destination}`, async () => {
    state.notificationTestQueued[destination] = new Date().toISOString();
    try {
      const result = await post("/api/notifications/test", {destination});
      toast(`Test notification queued for ${result.queued.map((name) => NOTIFICATION_LABELS[name] ?? name).join(", ")}.`);
    } catch (error) {
      delete state.notificationTestQueued[destination];
      throw error;
    }
  });
}

async function resumeAllNotifications() {
  await perform("resume-all-notifications", async () => {
    await post("/api/notifications/resume-all");
    toast("All configured notifications resumed.");
  });
}

async function clearNotificationHistory() {
  const confirmed = await confirmDialog({
    title: "Clear delivery history?",
    message: "This removes the Settings delivery log. The append-only audit trail is not affected.",
    confirmLabel: "Clear history",
    danger: true,
  });
  if (!confirmed) return;
  await perform("clear-notification-history", async () => {
    const result = await post("/api/notifications/history/clear");
    state.notificationTestHistory = null;
    state.notificationTestQueued = {};
    toast(`Cleared ${result.cleared} delivery record${result.cleared === 1 ? "" : "s"}.`);
  });
}

async function setNotificationPaused(destination, paused) {
  await perform(`${paused ? "pause" : "resume"}-notification:${destination}`, async () => {
    const path = paused
      ? `/api/notifications/${encodeURIComponent(destination)}/pause`
      : `/api/notifications/${encodeURIComponent(destination)}/resume`;
    await post(path);
    toast(`${NOTIFICATION_LABELS[destination] ?? destination} notifications ${paused ? "paused" : "resumed"}.`);
  });
}

async function saveNotificationWindows(destination, windows) {
  await perform(`notification-windows:${destination}`, async () => {
    state.notifications = await post(`/api/notifications/${encodeURIComponent(destination)}/windows`, {windows});
    toast(`${NOTIFICATION_LABELS[destination] ?? destination} quiet hours saved.`);
  });
}

async function resetNotificationWindows(destination) {
  await perform(`notification-windows:${destination}`, async () => {
    state.notifications = await post(`/api/notifications/${encodeURIComponent(destination)}/windows`, {reset: true});
    toast(`${NOTIFICATION_LABELS[destination] ?? destination} quiet hours reset to configuration.`);
  });
}

function saveSettings(event) {
  event.preventDefault();
  const approver = $("approver").value.trim() || DEFAULT_APPROVER;
  if (!APPROVER_PATTERN.test(approver)) {
    toast("Approver name must start with a letter or digit and use letters, digits, space and . _ @ + - (2 to 80 characters).", "error");
    $("approver").focus();
    return;
  }
  const stored = storageSet("aegis-api-key", $("api-key").value.trim()) && storageSet("aegis-approver", approver === DEFAULT_APPROVER ? "" : approver);
  updateKeyChip();
  syncSettingsForm();
  if (stored) toast("Settings saved for this tab.");
  else toast("Could not store settings in this browser.", "error");
  refresh();
}

async function signOut() {
  try {
    await post("/auth/logout");
  } catch (error) {
    toast(error.message, "error");
    return;
  }
  state.session = null;
  toast("Signed out.");
  refresh();
}

function clearKey() {
  storageSet("aegis-api-key", "");
  $("api-key").value = "";
  updateKeyChip();
  syncSettingsForm();
  toast("API key cleared.");
  // Permissions follow the key: without one the control plane is in open demo mode.
  refresh();
}

async function runEngineOnce() {
  await perform("run-once", async () => {
    const result = await post("/api/engine/run-once");
    state.runOnce = {at: new Date(), fired: result.fired};
    toast(result.fired.length ? `Engine ran: ${result.fired.length} rule${result.fired.length === 1 ? "" : "s"} fired.` : "Engine ran: no rules fired.");
  });
}

// ── Routing and refresh ────────────────────────────────────────────────────────
const VIEWS = {
  overview: {load: loadOverview, render: renderOverview},
  incidents: {load: loadIncidents, render: renderIncidents},
  chaos: {render: renderChaos},
  telemetry: {load: loadTelemetry, render: renderTelemetry},
  runbooks: {load: loadRunbooks, render: renderRunbooks},
  audit: {load: loadAudit, render: renderAudit},
  setup: {load: ({poll}) => (poll && state.setup ? undefined : loadSetup()), render: renderSetup},
  settings: {load: loadSettings, render: renderSettings},
};

const renderCurrent = () => VIEWS[state.route.name].render();

function parseRoute() {
  const [name, id] = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  if (!Object.hasOwn(ROUTES, name)) return {name: "overview", id: null};
  try {
    return {name, id: name === "incidents" && id ? decodeURIComponent(id) : null};
  } catch {
    return {name, id: null};
  }
}

function applyRoute(initial) {
  const previous = state.route;
  const next = parseRoute();
  if (state.session?.role === "auditor" && !auditorViews.has(next.name)) {
    location.replace("#/incidents");
    return;
  }
  state.route = next;
  if (next.name !== "incidents" || next.id !== state.detail.id) state.detail = {id: next.name === "incidents" ? next.id : null, incident: null};
  for (const name of Object.keys(ROUTES)) $(`view-${name}`).hidden = name !== next.name;
  for (const link of document.querySelectorAll(".nav a")) {
    if (link.dataset.route === next.name) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  setText("page-title", ROUTES[next.name].title);
  setText("page-eyebrow", ROUTES[next.name].eyebrow);
  document.title = `${ROUTES[next.name].title} · Aegis`;
  if (next.name === "settings") syncSettingsForm();
  if (!initial) {
    if (previous.name !== next.name) $("page-title").focus({preventScroll: true});
    if (previous.name !== next.name || (next.id !== previous.id && matchMedia("(max-width: 900px)").matches)) window.scrollTo(0, 0);
  }
  renderCurrent();
  refresh();
}

const ENGINE_PILLS = {
  ok: ["engine online", "pill"],
  degraded: ["engine degraded", "pill pill-warn"],
  stalled: ["engine stalled", "pill pill-bad"],
  stopped: ["engine stopped", "pill pill-bad"],
};

function renderEnginePill() {
  let label = "connecting";
  let className = "pill pill-muted";
  let title = "";
  if (state.connected === false) {
    label = "disconnected";
    className = "pill pill-bad";
  } else if (state.connected) {
    const engine = state.engine?.state;
    [label, className] = ENGINE_PILLS[engine] ?? (engine ? [`engine ${engine}`, "pill pill-bad"] : ENGINE_PILLS.ok);
    title = state.engine?.reason ?? "";
  }
  setText("engine-status", label);
  setClass("engine-status", className);
  if ($("engine-status").title !== title) $("engine-status").title = title;
}

function renderNotificationPill() {
  const status = state.notifications;
  let label = "notifications";
  let className = "pill pill-muted";
  let title = "";
  if (status) {
    const destinations = Object.values(status.destinations ?? {});
    const configured = destinations.filter((item) => item.configured).length;
    const active = destinations.filter((item) => item.active).length;
    const paused = destinations.filter((item) => item.paused).length;
    const scheduled = destinations.filter((item) => item.scheduled_pause).length;
    const scheduledLabel = Object.entries(status.destinations ?? {})
      .filter(([, item]) => item.scheduled_pause)
      .map(([name, item]) => `${NOTIFICATION_LABELS[name] ?? name} ${(item.pause_windows ?? []).join(", ")}`.trim())
      .join("; ");
    const failed = destinations.reduce((sum, item) => sum + (item.failed ?? 0), 0);
    if (!status.enabled || configured === 0) {
      label = "notifications off";
      title = "No notification destinations are configured.";
    } else if (!status.worker_running) {
      label = "notifications stopped";
      className = "pill pill-bad";
      title = "The notification worker is not running.";
    } else if (status.scheduled_pause && active === 0) {
      label = "notifications quiet";
      className = "pill pill-warn";
      const resumes = status.next_pause_change ? ` Resumes at ${fmtClockIn(status.next_pause_change, status.timezone)} ${status.timezone ?? "UTC"}.` : "";
      title = `Scheduled pause: ${scheduledLabel}.${resumes}`;
    } else if (active === 0) {
      label = "notifications paused";
      className = "pill pill-warn";
      title = `${configured} configured, all paused.`;
    } else {
      label = active < configured ? `notifications ${active}/${configured}` : "notifications online";
      className = failed ? "pill pill-warn" : "pill";
      title = `${active} active · ${paused} paused · ${scheduled} scheduled · ${status.queue_depth ?? 0} queued${failed ? ` · ${failed} failed` : ""}`;
    }
  }
  setText("notification-status", label);
  setClass("notification-status", className);
  if ($("notification-status").title !== title) $("notification-status").title = title;
}

// The page's own load decides connectivity; a failed engine read keeps the last known state.
async function loadEngineStatus() {
  try {
    state.engine = await getJson("/api/engine/status");
  } catch {
    return;
  }
  renderEnginePill();
}

async function loadNotificationStatus() {
  try {
    state.notifications = await getJson("/api/notifications/status");
  } catch {
    return;
  }
  renderNotificationPill();
}

function setConnection(ok) {
  const previous = state.connected;
  state.connected = ok;
  renderEnginePill();
  const now = new Date().toLocaleTimeString([], {hour12: false});
  setText("last-updated", ok ? `Updated ${now}` : `Failed ${now}`);
  if (previous === true && !ok) toast("Lost connection to the control plane.", "error");
  if (previous === false && ok) toast("Connection restored.");
}

let inFlight = null;
let queued = false;

function refresh({poll = false} = {}) {
  if (inFlight) {
    queued = true;
    return inFlight;
  }
  const name = state.route.name;
  inFlight = (async () => {
    try {
      await loadSession();
      if (state.session?.role === "auditor") {
        if (!auditorViews.has(name)) {
          location.replace("#/incidents");
          return;
        }
        // Settings retains only the local credential and sign-out controls.
        if (name !== "settings") await VIEWS[name].load?.({poll});
      } else {
        await Promise.all([VIEWS[name].load?.({poll}), loadEngineStatus(), loadNotificationStatus(), loadCatalog(), loadLicense()]);
      }
      setConnection(true);
    } catch (error) {
      state.errors[name] = error;
      // A 401 or 404 means the server answered; only transport and 5xx failures are an outage.
      setConnection(error.status > 0 && error.status < 500);
    }
    if (state.route.name === name) VIEWS[name].render();
  })().finally(() => {
    inFlight = null;
    if (queued) {
      queued = false;
      refresh();
    }
  });
  return inFlight;
}

// ── Events ─────────────────────────────────────────────────────────────────────
const ACTIONS = {
  refresh: () => refresh(),
  approve: ({id}) => approveIncident(id),
  execute: ({id}) => executeIncident(id),
  investigate: ({id}) => investigateIncident(id),
  resolve: ({id}) => resolveIncident(id),
  "batch-approve": () => batchApprove(),
  export: ({format}) => exportIncidents(format),
  download: ({url}) => download(url),
  "audit-export": ({format}) => {
    const params = new URLSearchParams({format});
    for (const key of ["since", "until"]) {
      const value = $(`audit-${key}`).value;
      if (value) params.set(key, value);
    }
    return download(`/api/audit/export?${params}`);
  },
  "run-once": () => runEngineOnce(),
  "setup-copy": () => copySetupCatalog(),
  "test-notification": ({destination}) => testNotification(destination),
  "pause-notification": ({destination}) => setNotificationPaused(destination, true),
  "resume-notification": ({destination}) => setNotificationPaused(destination, false),
  "resume-all-notifications": () => resumeAllNotifications(),
  "clear-notification-history": () => clearNotificationHistory(),
  "reset-notification-windows": ({destination}) => resetNotificationWindows(destination),
  "rotate-principal": ({id}) => rotatePrincipal(Number(id)),
  "disable-principal": ({id}) => setPrincipalDisabled(Number(id), true),
  "enable-principal": ({id}) => setPrincipalDisabled(Number(id), false),
  "clear-key": () => clearKey(),
  "sign-out": () => signOut(),
  "prompt-key": async () => {
    if (await askForKey("The control plane requires an API key for this view.")) refresh();
  },
};

document.addEventListener("click", (event) => {
  const target = event.target.closest("[data-action]");
  if (!target || target.disabled) return;
  const action = ACTIONS[target.dataset.action];
  if (!action) return;
  event.preventDefault();
  action(target.dataset);
});

document.addEventListener("change", (event) => {
  const filter = event.target.closest("[data-history-filter]");
  if (!filter) return;
  state.notificationHistoryFilters[filter.dataset.historyFilter] = filter.value;
  refresh();
});

document.addEventListener("submit", (event) => {
  const form = event.target.closest("[data-windows-form]");
  if (!form) return;
  event.preventDefault();
  saveNotificationWindows(form.dataset.windowsForm, form.elements.windows.value.trim());
});

$("chaos-form").addEventListener("submit", injectFault);
$("key-form").addEventListener("submit", saveSettings);
$("principal-form").addEventListener("submit", createPrincipal);
$("setup-form").addEventListener("submit", generateSetupCatalog);
$("chaos-intensity").addEventListener("input", (event) => { event.target.dataset.touched = "1"; });
for (const radio of document.querySelectorAll('input[name="fault"]')) {
  radio.addEventListener("change", () => {
    const intensity = $("chaos-intensity");
    if (!intensity.dataset.touched) intensity.value = radio.value === "latency" ? "1.2" : "1";
  });
}
$("key-dialog-input").addEventListener("keydown", (event) => {
  if (event.key !== "Enter") return;
  event.preventDefault();
  $("key-dialog").close("save");
});

for (const id of ["inc-search", "inc-status", "inc-severity"]) {
  $(id).addEventListener(id === "inc-search" ? "input" : "change", renderIncidentList);
}
for (const id of ["log-search", "log-level"]) $(id).addEventListener(id === "log-search" ? "input" : "change", renderLogs);
$("log-service").addEventListener("change", () => { state.logs = null; renderLogs(); refresh(); });
$("log-limit").addEventListener("change", () => refresh());
$("audit-action").addEventListener("change", () => { renderAudit(); refresh(); });
$("audit-limit").addEventListener("change", () => refresh());
$("auto-refresh").addEventListener("change", (event) => {
  state.autoRefresh = event.target.checked;
  storageSet("aegis-auto-refresh", state.autoRefresh ? "" : "off");
  toast(state.autoRefresh ? "Automatic refresh on." : "Automatic refresh paused. Use the refresh button to update.", "ok");
});

window.addEventListener("hashchange", () => applyRoute(false));
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state.autoRefresh) refresh();
});

// ── Start ──────────────────────────────────────────────────────────────────────
state.autoRefresh = storageGet("aegis-auto-refresh") !== "off";
syncAuditActions([]);
updateKeyChip();
applyRoute(true);
setInterval(() => {
  if (!document.hidden && state.autoRefresh) refresh({poll: true});
}, POLL_MS);
