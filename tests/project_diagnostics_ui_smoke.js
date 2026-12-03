const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = path.join(__dirname, "..", "wiresift", "desktop_html");
const app = fs.readFileSync(path.join(root, "app.js"), "utf8");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const localeContext = { window: {} };
vm.runInNewContext(fs.readFileSync(path.join(root, "locales.js"), "utf8"), localeContext);

function section(start, end) {
  const first = app.indexOf(start);
  const last = app.indexOf(end, first);
  assert(first >= 0 && last > first, `${start}..${end}`);
  return app.slice(first, last);
}

assert.match(html, /id="activity-project"/);
const stages = ["request_head", "request_rejected", "origin_connect", "dns_resolution", "upstream_connect",
  "upstream_request_write", "upstream_response_head", "upstream_response_body_read", "upstream_auth",
  "origin_tls", "client_tls", "request_body_read",
  "origin_request_write", "origin_response_head", "client_response_write", "origin_response_body_read",
  "client_response_body_write", "response_body_write", "response_shutdown", "listener", "listener_bind",
  "tunnel", "capture_lifecycle"];
const reasons = ["connection_reset", "client_disconnected", "broken_pipe", "timeout", "unexpected_eof", "invalid_http",
  "io_error", "http_400", "http_403", "http_405", "http_407", "http_408", "http_417",
  "http_431", "http_501", "http_502", "http_503", "http_504", "http_505", "http_error",
  "tls_error", "sni_mismatch", "cancelled", "buffer_overflow", "worker_panic", "connection_refused",
  "header_too_large", "unsupported_http_version", "unsupported_transfer_encoding", "unsupported_upgrade",
  "unsupported_expectation", "address_in_use", "address_unavailable", "permission_denied", "bind_failed",
  "dns_lookup_failed", "dns_worker_unavailable", "no_addresses", "too_many_addresses",
  "destination_rejected", "upstream_rejected",
  "invalid_server_name", "ca_issue_failed", "certificate_missing", "certificate_unknown_issuer",
  "certificate_expired", "certificate_name_mismatch", "certificate_revoked", "certificate_invalid"];
for (const locale of ["en", "pl", "de", "fr", "pt-BR"]) {
  for (const key of ["activityForProject", "activityOpenProject", "activityFailureCode",
    "activityFailureStage", "activityFailureHost", "activityFailureReason",
    "captureDiagnosticDrops", "captureDiagnosticDropsWarning",
    "diag_event_diagnostic_details_dropped", "diag_detail_diagnostic_details_dropped",
    ...stages.map(value => `diag_stage_${value}`), ...reasons.map(value => `diag_reason_${value}`)]) {
    assert.ok(localeContext.window.wiresiftLocales[locale][key], `${locale}.${key}`);
  }
}

const requests = [];
const state = { project: "First project", locale: "en" };
const activity = { events: [], selected: null, request: null, loading: false, error: "" };
const detailPanel = { children: [], replaceChildren(...children) { this.children = children; },
  append(...children) { this.children.push(...children); } };
const context = {
  state, activity, projectGeneration: 1,
  activityEvents: new Map([["proxy_network_failed", "proxy/warning"],
    ["tls_verification_failed", "tls/warning"],
    ["diagnostic_details_dropped", "capture/warning"]]),
  activityModules: { proxy: "activityModuleCapture" },
  activitySeverities: { warning: "activitySeverityWarning" },
  validProjectId: value => typeof value === "string" && /^[1-9]\d*$/.test(value),
  tr: key => localeContext.window.wiresiftLocales[state.locale][key] ?? "",
  $: id => { assert.equal(id, "activity-event-details"); return detailPanel; },
  node: (tag, text, className) => ({ tag, text, className, children: [],
    append(...children) { this.children.push(...children); } }),
  valuesList: fields => ({ fields }),
  syncActivityControls: () => {}, renderActivityRows: () => {},
  send: (data, isCurrent) => new Promise(resolve => requests.push({ data, isCurrent, resolve })),
};
vm.runInNewContext([
  section("  function usableActivityDetail(", "  function activityEventTitle("),
  section("  function activityEventTitle(", "  function selectActivityEvent("),
  section("  async function loadActivity()", "  function syncActivityControls()"),
  "globalThis.hooks = { usableActivityEvent, activityDetailLabel, renderActivityDetails, loadActivity };",
].join("\n"), context);

const captureContext = {
  capture: { snapshot: null },
  humanNumber: value => String(value),
  tr: (key, tokens = {}) => (localeContext.window.wiresiftLocales.en[key] ?? "")
    .replace(/\{(\w+)\}/g, (_, name) => String(tokens[name] ?? "")),
};
vm.runInNewContext([
  section("  function captureCounts(", "  function browserListenerAddresses("),
  section("  function usableCapture(", "  function acceptCaptureReply("),
  "globalThis.captureHooks = { captureCounts, usableCapture };",
].join("\n"), captureContext);

const event = host => ({
  timeUtc: "2026-12-03T17:00:00.000Z", event: "proxy_network_failed", module: "proxy",
  severity: "warning", session: null, count: "1",
  detail: { code: "proxy_network_failed", stage: "response_body_write", host, reason: "client_disconnected" },
});

async function main() {
  const stopped = { state: "stopped", address: "", saved: 0, skipped: 0, failed: 2,
    writerFailed: false, diagnosticDrops: 3 };
  assert.equal(captureContext.captureHooks.usableCapture(stopped), true);
  assert.equal(captureContext.captureHooks.usableCapture({ ...stopped, diagnosticDrops: -1 }), false);
  assert.equal(captureContext.captureHooks.captureCounts(stopped),
    "Saved 0 · Skipped 0 · Failed 2 · Diagnostics not saved 3");
  assert.equal(context.hooks.usableActivityEvent(event("example.com")), true);
  assert.equal(context.hooks.usableActivityEvent({
    timeUtc: "2026-12-03T17:00:00.000Z", event: "diagnostic_details_dropped", module: "capture",
    severity: "warning", session: null, count: "3",
  }), true);
  assert.equal(context.hooks.usableActivityEvent({ ...event("example.com"), detail: {
    ...event("example.com").detail, host: "example.com/private?token=secret",
  } }), false);
  state.locale = "pl";
  assert.equal(context.hooks.activityDetailLabel("stage", "origin_response_body_read"),
    "Odczyt treści odpowiedzi serwera (origin_response_body_read)");
  assert.equal(context.hooks.activityDetailLabel("reason", "future_reason"), "future_reason");
  state.locale = "en";
  activity.events = [{ ...event("example.com"), key: "selected" }];
  activity.selected = "selected";
  context.hooks.renderActivityDetails();
  assert.equal(detailPanel.children[0].text, "Client disconnected");
  assert.equal(detailPanel.children[1].text, "example.com · Send response body");
  assert.equal(detailPanel.children.some(child => child.className === "activity-next-check"), true);
  const fields = detailPanel.children.find(child => child.fields).fields;
  assert.equal(fields.find(field => field.name === "Host").value, "example.com");
  assert.equal(fields.find(field => field.name === "Stage").value,
    "Send response body (response_body_write)");
  assert.equal(fields.find(field => field.name === "Observed reason").value,
    "Client disconnected (client_disconnected)");
  activity.events = [{ ...event("example.com"), key: "client", detail: {
    code: "proxy_network_failed", stage: "client_tls", host: "example.com", reason: "ca_issue_failed",
  } }];
  activity.selected = "client";
  context.hooks.renderActivityDetails();
  assert.equal(detailPanel.children[0].text, "Could not issue the local TLS certificate");
  assert.equal(detailPanel.children[1].text, "example.com · TLS with client");
  activity.events = [{ ...event("example.com"), key: "origin", event: "tls_verification_failed",
    module: "tls", detail: {
      code: "tls_verification_failed", stage: "origin_tls", host: "example.com",
      reason: "certificate_unknown_issuer",
    } }];
  activity.selected = "origin";
  context.hooks.renderActivityDetails();
  assert.equal(detailPanel.children[0].text, "Certificate issuer is not trusted");
  assert.equal(detailPanel.children[1].text, "example.com · TLS with destination");
  activity.events = [];
  activity.selected = null;

  const first = context.hooks.loadActivity();
  assert.equal(JSON.stringify(requests[0].data), JSON.stringify({ action: "diagnostics" }));
  assert.equal(requests[0].isCurrent(), true);

  // The old project's worker may finish after a different project opens.
  context.projectGeneration++;
  state.project = "Second project";
  Object.assign(activity, { request: null, loading: false, events: [], selected: null, error: "" });
  requests[0].resolve({ ok: true, events: [event("first.example")] });
  await first;
  assert.equal(requests[0].isCurrent(), false);
  assert.equal(activity.events.length, 0);

  const second = context.hooks.loadActivity();
  requests[1].resolve({ ok: true, events: [event("second.example")] });
  await second;
  assert.equal(activity.events.length, 1);
  assert.equal(activity.events[0].detail.host, "second.example");
  assert.equal(activity.loading, false);

  state.project = "";
  context.projectGeneration++;
  await context.hooks.loadActivity();
  assert.equal(requests.length, 2);
  assert.equal(activity.events.length, 0);
  context.hooks.renderActivityDetails();
  assert.equal(detailPanel.children[0].text, "Open a project to view its diagnostics.");
  console.log("Project diagnostics isolation and structured detail passed");
}

main().catch(error => { console.error(error); process.exitCode = 1; });
