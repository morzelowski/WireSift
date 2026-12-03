const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
const start = app.indexOf("  async function runVariations() {");
const end = app.indexOf("  function variantBodySize(", start);
assert(start >= 0 && end > start);
const globalStart = app.indexOf("  function renderVariationsGlobalStatus() {");
const globalEnd = app.indexOf("  function renderVariations() {", globalStart);
assert(globalStart >= 0 && globalEnd > globalStart);

async function exercise(approved, cancelBeforeDispatch = false) {
  const dispatched = [];
  const target = "https://different.test";
  const item = { origin: target, message: "POST /check HTTP/1.1\n\nx", payloads: ["x"],
    parsed: { method: "POST", path: "/check", headers: [], body: new Uint8Array([120]) } };
  const variants = { prepared: [item], sourceOrigin: "https://source.test", sourceId: "42", running: false,
    results: [], selectedResult: 0, selectedPreview: 0, followNewest: true,
    runId: 0, cancelled: false, paused: false, outcome: "",
    pendingAttempt: null, pendingDispatched: false, deadlineTimer: null, planCount: 1 };
  const context = {
    variants, state: { project: "synthetic.wiresift" }, replayAttempt: 0,
    replayLocked: () => false, approveVariationsTargets: async cases => {
      assert.equal(cases, variants.prepared);
      return approved;
    },
    renderVariations: () => {}, syncControls: () => {}, waitVariations: async () => {},
    recordVariationResult: result => {
      variants.results.push(result);
      if (variants.followNewest) variants.selectedResult = variants.results.length - 1;
    },
    cancelVariations: () => { variants.cancelled = true; variants.outcome = "variationsCancelling"; },
    comparison: null, closeComparison: () => {}, focusWorkspace: () => {},
    send: async (request, isCurrent) => {
      if (cancelBeforeDispatch) {
        variants.cancelled = true;
        variants.outcome = "variationsCancelling";
        assert.equal(isCurrent(), false);
        return { ok: false, error: "busy" };
      }
      assert.equal(isCurrent(), true);
      dispatched.push(request);
      return { ok: true, status: 201, reason: "Created", headers: [], bodyPreviewBytes: 2,
        bodyBytes: 2, bodyBase64: "T0s=", durationMs: 8 };
    },
    recordedBodyBytes: reply => Uint8Array.from(Buffer.from(reply.bodyBase64, "base64")),
    showBytes: bytes => ({ value: Buffer.from(bytes).toString("utf8") }),
    byteString: bytes => String.fromCharCode(...bytes), btoa, reportedError: () => "replay_failed",
    literal: value => typeof value === "string" ? value : "", tr: key => key, headerLimit: 100,
    setTimeout, clearTimeout, Date, callNative: async () => ({ ok: true }),
  };
  vm.runInNewContext(app.slice(start, end)
    + "\nglobalThis.run = runVariations; globalThis.close = closeVariants;", context);
  await context.run();
  return { variants, dispatched, context };
}

(async () => {
  const denied = await exercise(false);
  assert.equal(denied.dispatched.length, 0);
  const allowed = await exercise(true);
  assert.equal(allowed.dispatched.length, 1);
  assert.equal(allowed.dispatched[0].id, "42");
  assert.equal(allowed.dispatched[0].origin, "https://different.test");
  assert.equal(allowed.dispatched[0].bodyBase64, "eA==");
  assert.equal(allowed.variants.results[0].response, "HTTP/1.1 201 Created\n\nOK\n");
  assert.equal(allowed.variants.outcome, "variationsFinished");
  const unsent = await exercise(true, true);
  assert.equal(unsent.dispatched.length, 0);
  assert.equal(unsent.variants.results.length, 0);
  assert.equal(unsent.variants.outcome, "variationsCancelled");
  const statusButton = { hidden: true, textContent: "" };
  allowed.context.$ = () => statusButton;
  allowed.context.tr = key => key;
  allowed.context.humanNumber = String;
  vm.runInNewContext(app.slice(globalStart, globalEnd)
    + "\nglobalThis.globalStatus = renderVariationsGlobalStatus;", allowed.context);
  allowed.variants.running = allowed.variants.open = true;
  allowed.variants.outcome = "variationsRunning";
  allowed.context.close(false);
  allowed.context.globalStatus();
  assert.equal(allowed.variants.cancelled, false);
  assert.equal(allowed.variants.running, true);
  assert.equal(allowed.variants.open, false);
  assert.equal(statusButton.hidden, false);
  assert.equal(statusButton.textContent, "variationsRunning");
  console.log("Authorized series uses source-verified replay and retains its result");
})().catch(error => { console.error(error); process.exitCode = 1; });
