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

function section(start, end) {
  const first = app.indexOf(start);
  const last = app.indexOf(end, first);
  assert(first >= 0 && last > first, `${start}..${end}`);
  return app.slice(first, last);
}

for (const id of ["browser-ca-setup", "browser-ca-path", "browser-ca-fingerprint", "browser-ca-error",
  "browser-ca-acknowledge"]) assert.match(html, new RegExp(`id="${id}"`));
for (const id of ["browser-ca-path", "browser-ca-fingerprint"]) {
  assert.match(html, new RegExp(`<input id="${id}"[^>]*readonly`));
}
const keys = ["browserCaSetupSummary", "browserCaSetupTitle", "browserCaSetupIntro", "browserCaImportSteps",
  "browserCaPublicFile", "browserCaFingerprint", "browserCaCopyHint", "browserCaUnverified",
  "browserCaAcknowledge", "browserCaAcknowledged"];
for (const code of ["en", "pl", "de", "fr", "pt-BR"]) {
  for (const key of keys) assert.ok(locales[code][key], `${code}.${key}`);
  assert.match(locales[code].browserCaUnverified, /HTTPS/);
}

function element(initial = {}) {
  return { hidden: false, disabled: false, dataset: {}, textContent: "", value: "", selectedIndex: 0,
    setAttribute(name, value) { this[name] = value; }, removeAttribute(name) { delete this[name]; },
    ...initial };
}
const elements = new Map();
for (const id of ["browser-controls", "capture-controls", "browser-listener", "browser-listener-field",
  "browser-open", "browser-ca-setup", "browser-ca-path", "browser-ca-fingerprint", "browser-ca-error",
  "browser-ca-acknowledge", "browser-status"]) elements.set(id, element());
elements.get("browser-listener").replaceChildren = function (...children) {
  this.children = children;
  this.selectedIndex = children.length ? 0 : -1;
};
elements.get("browser-open").closest = () => null;

let addresses = ["127.0.0.1:8080"];
let reply = { ok: true, caSetupRequired: true, sha256: "a".repeat(64),
  caImportPath: "/tmp/WireSift-CA.pem" };
const context = {
  browserAvailable: true, browserLauncher: { version: -1, pending: false, outcome: "",
    caSha256: "", caImportPath: "", setupError: "" },
  browserErrors: new Set(["browser_ca_invalid"]), captureVersion: 0,
  capture: { pending: "", uncertain: false }, listenerSettings: { network: { tlsInspection: true } },
  browserListenerAddresses: () => addresses, listenerName: () => "Local proxy",
  node: (_tag, text) => ({ textContent: text, value: "" }),
  $: id => { assert(elements.has(id), id); return elements.get(id); },
  tr: key => locales.en[key] ?? key,
  send: async () => reply,
  document: { activeElement: {}, body: {} },
};
vm.runInNewContext([
  section("  function syncBrowserControls()", "  function syncCaptureControls()"),
  "globalThis.hooks = { syncBrowserControls, openBrowser, acknowledgeBrowserCa };",
].join("\n"), context);

async function main() {
  const { syncBrowserControls, openBrowser, acknowledgeBrowserCa } = context.hooks;
  syncBrowserControls();
  await openBrowser({ currentTarget: elements.get("browser-open") });
  assert.equal(elements.get("browser-ca-setup").hidden, false, "manual fallback opens its inline guide");
  assert.equal(elements.get("browser-ca-path").value, reply.caImportPath);
  assert.equal(elements.get("browser-ca-fingerprint").value, reply.sha256);
  assert.equal(elements.get("browser-ca-acknowledge").disabled, false);
  assert.equal(elements.get("browser-status").textContent, locales.en.browserCaSetupSummary);
  assert.ok(!elements.get("browser-status").textContent.includes(reply.caImportPath), "long path stays out of toolbar");
  elements.get("capture-controls").hidden = true;
  syncBrowserControls();
  assert.equal(elements.get("browser-ca-setup").hidden, true, "other workspaces hide the Proxy guide");
  elements.get("capture-controls").hidden = false;
  syncBrowserControls();
  assert.equal(elements.get("browser-ca-setup").hidden, false, "returning to Proxy restores the guide");

  reply = { ok: false, error: "browser_ca_invalid" };
  await acknowledgeBrowserCa();
  assert.equal(elements.get("browser-ca-setup").hidden, false, "failed confirmation keeps instructions visible");
  assert.equal(elements.get("browser-ca-error").hidden, false);
  assert.equal(elements.get("browser-ca-path").value, "/tmp/WireSift-CA.pem");

  reply = { ok: true };
  await acknowledgeBrowserCa();
  assert.equal(elements.get("browser-ca-setup").hidden, true);
  assert.equal(elements.get("browser-status").textContent, locales.en.browserCaAcknowledged);
  assert.equal(elements.get("browser-ca-path").value, "");
  assert.equal(elements.get("browser-ca-fingerprint").value, "");

  reply = { ok: true, caSetupRequired: true, sha256: "b".repeat(64),
    caImportPath: "/tmp/other-profile-ca.pem" };
  await openBrowser({ currentTarget: elements.get("browser-open") });
  assert.equal(elements.get("browser-ca-setup").hidden, false);
  context.captureVersion++;
  addresses = [];
  elements.get("capture-controls").hidden = true;
  syncBrowserControls();
  assert.equal(elements.get("browser-ca-setup").hidden, true, "capture stop hides fallback");
  assert.equal(elements.get("browser-ca-path").value, "", "capture stop clears private profile path");
  assert.equal(context.browserLauncher.caSha256, "", "capture stop clears old fingerprint");

  addresses = ["127.0.0.1:8080"];
  elements.get("capture-controls").hidden = false;
  await openBrowser({ currentTarget: elements.get("browser-open") });
  context.captureVersion++;
  syncBrowserControls();
  assert.equal(elements.get("browser-ca-setup").hidden, true, "project switch resets setup state");
  assert.equal(elements.get("browser-ca-path").value, "");
  console.log("Browser CA fallback panel, retry, reset, and five locale catalogs passed");
}

main().catch(error => { console.error(error); process.exitCode = 1; });
