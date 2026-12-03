const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const htmlRoot = path.join(__dirname, "..", "wiresift", "desktop_html");
const app = fs.readFileSync(path.join(htmlRoot, "app.js"), "utf8");
const html = fs.readFileSync(path.join(htmlRoot, "index.html"), "utf8");
const localeSource = fs.readFileSync(path.join(htmlRoot, "locales.js"), "utf8");
const localeContext = { window: {} };
vm.runInNewContext(localeSource, localeContext);
const locales = localeContext.window.wiresiftLocales;

assert.match(html, /id="browser-open"/);
assert.match(html, /id="network-tls-help"/);
assert.doesNotMatch(html, /id="browser-ca-setup"|id="browser-ca-acknowledge"/);
assert.doesNotMatch(app, /browserCaAcknowledge|caSetupRequired|caImportPath/);
for (const code of ["en", "pl", "de", "fr", "pt-BR"]) {
  for (const key of ["browserCaAutomatic", "browserOpened", "browserHttpsTunnelOnly", "networkTlsHelp", "browser_ca_unavailable", "browser_ca_invalid"]) {
    assert.ok(locales[code][key], `${code}.${key}`);
  }
}

function section(start, end) {
  const first = app.indexOf(start);
  const last = app.indexOf(end, first);
  assert(first >= 0 && last > first, `${start}..${end}`);
  return app.slice(first, last);
}

function element(initial = {}) {
  return { hidden: false, disabled: false, dataset: {}, textContent: "", selectedIndex: 0,
    setAttribute(name, value) { this[name] = value; }, removeAttribute(name) { delete this[name]; },
    ...initial };
}
const elements = new Map();
for (const id of ["browser-controls", "browser-listener", "browser-listener-field", "browser-open", "browser-status"]) {
  elements.set(id, element({ id }));
}
elements.get("browser-listener").replaceChildren = function (...children) {
  this.children = children;
  this.selectedIndex = children.length ? 0 : -1;
};
elements.get("browser-open").closest = () => null;

let addresses = ["127.0.0.1:8080"];
let reply = { ok: true };
const sent = [];
const context = {
  browserAvailable: true, browserLauncher: { version: -1, pending: false, outcome: "" },
  browserErrors: new Set(["browser_launch_failed", "browser_ca_unavailable", "browser_ca_invalid"]), captureVersion: 0,
  capture: { pending: "", uncertain: false }, listenerSettings: { network: { tlsInspection: true } },
  browserListenerAddresses: () => addresses, listenerName: () => "Local proxy",
  node: (_tag, text) => ({ textContent: text, value: "" }),
  $: id => { assert(elements.has(id), id); return elements.get(id); },
  tr: key => locales.en[key] ?? key,
  send: async request => { sent.push(request); return reply; },
  document: { activeElement: {}, body: {} },
};
vm.runInNewContext([
  section("  function syncBrowserControls()", "  function syncCaptureControls()"),
  "globalThis.hooks = { syncBrowserControls, openBrowser };",
].join("\n"), context);
const captureErrorContext = {
  capture: { snapshot: null, uncertain: false, error: "" },
  dropChangedProject: () => { throw new Error("unexpected project reset"); },
};
vm.runInNewContext([
  section("  const errorCodes = new Set([", "  const historyWindowLimit"),
  section("  function reportedError(", "  function usableCapture("),
  section("  function acceptCaptureReply(", "  async function updateCapture("),
  "globalThis.acceptCaptureReply = acceptCaptureReply;",
].join("\n"), captureErrorContext);

async function main() {
  const { syncBrowserControls, openBrowser } = context.hooks;
  syncBrowserControls();
  assert.equal(elements.get("browser-open").disabled, false);
  assert.equal(elements.get("browser-status").textContent, locales.en.browserCaAutomatic);
  assert.equal(elements.get("browser-open")["aria-describedby"], "browser-status");

  await openBrowser({ currentTarget: elements.get("browser-open") });
  assert.equal(JSON.stringify(sent), JSON.stringify([{ action: "browserOpen", listenerIndex: 0 }]));
  assert.equal(elements.get("browser-status").textContent, locales.en.browserOpened);
  assert.equal(elements.get("browser-status").dataset.state, "opened");

  context.listenerSettings.network.tlsInspection = false;
  syncBrowserControls();
  assert.equal(elements.get("browser-status").textContent, locales.en.browserHttpsTunnelOnly);

  reply = { ok: false, error: "browser_launch_failed" };
  await openBrowser({ currentTarget: elements.get("browser-open") });
  assert.equal(elements.get("browser-status").dataset.state, "error");
  assert.equal(elements.get("browser-status").textContent, locales.en.browser_launch_failed);

  reply = { ok: false, error: "browser_ca_unavailable" };
  await openBrowser({ currentTarget: elements.get("browser-open") });
  assert.equal(elements.get("browser-status").textContent, locales.en.browser_ca_unavailable);

  for (const error of ["browser_ca_unavailable", "browser_ca_invalid"]) {
    captureErrorContext.capture.error = "";
    captureErrorContext.acceptCaptureReply({ ok: false, error }, "captureStart");
    assert.equal(captureErrorContext.capture.error, error);
    assert.ok(locales.en[error]);
  }

  context.captureVersion++;
  addresses = [];
  syncBrowserControls();
  assert.equal(elements.get("browser-open").disabled, true);
  console.log("Bundled browser launch, automatic CA status, and capture reset passed");
}

main().catch(error => { console.error(error); process.exitCode = 1; });
