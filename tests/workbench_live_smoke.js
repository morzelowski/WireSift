const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
function section(start, end) {
  const first = app.indexOf(start);
  const last = app.indexOf(end, first);
  assert(first >= 0 && last > first, `${start}..${end}`);
  return app.slice(first, last);
}

const elements = new Map([
  ["workbench-storage-status", { dataset: {}, textContent: "" }],
  ["workbench-retry-load", { hidden: true, disabled: false }],
  ["workbench-save", { disabled: true }],
]);
const capture = { pending: "", uncertain: false, snapshot: { state: "running" } };
const workbench = {
  pending: null,
  storage: { phase: "ready", revision: 1, savedRevision: 0, saving: false, saved: false,
    restored: false, error: "" },
};
const context = {
  capture, workbench, variants: { running: false }, state: { project: "Synthetic.wiresift", projectAction: null },
  idPattern: /^[1-9]\d{0,18}$/,
  workspaceBusy: () => false,
  workspaceLocked: () => capture.snapshot?.state === "running" || capture.pending !== "" || capture.uncertain,
  tr: key => key,
  $: id => elements.get(id),
};
vm.runInNewContext([
  section("  const replayEnvironmentLocked =", "  const readLocked ="),
  section("  function validProjectId(", "  function emptyOrganizer("),
  section("  function renderWorkbenchStorage()", "  function renderWorkbench()"),
  "globalThis.hooks = { replayLocked, replaySourceId, renderWorkbenchStorage };",
].join("\n"), context);
const { replayLocked, replaySourceId, renderWorkbenchStorage } = context.hooks;

assert.equal(replayLocked(), false);
assert.equal(replaySourceId({ id: "7" }), "7");
assert.equal(replaySourceId({ id: "variant-1", sourceId: "7" }), "7");
assert.equal(replaySourceId({ id: "variant-1", sourceId: "not-an-id" }), null);
renderWorkbenchStorage();
assert.equal(elements.get("workbench-save").disabled, true);
assert.match(elements.get("workbench-storage-status").textContent, /workbenchSaveAfterCapture/);

capture.snapshot.state = "stopped";
renderWorkbenchStorage();
assert.equal(elements.get("workbench-save").disabled, false);
assert.doesNotMatch(elements.get("workbench-storage-status").textContent, /workbenchSaveAfterCapture/);
capture.pending = "start";
assert.equal(replayLocked(), true);
capture.pending = "";
capture.uncertain = true;
assert.equal(replayLocked(), true);
capture.uncertain = false;
workbench.pending = { attempt: "1" };
assert.equal(replayLocked(), true, "Variants must stay locked while Workbench replay is pending");
workbench.pending = null;

async function checkQueuedReplay() {
  const draft = { id: "7", origin: "http://127.0.0.1:8081", sourceOrigin: "http://127.0.0.1:8081",
    requestText: "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", requestView: "raw",
    incomplete: false, headersIncomplete: false, history: [], historyIndex: -1, localOutcome: "", error: "" };
  const pendingWorkbench = { drafts: new Map([[draft.id, draft]]), active: draft.id, pending: null,
    approving: false, notice: "", storage: { saving: false } };
  let dispatches = 0;
  let rendered = "";
  const queued = {
    workbench: pendingWorkbench, state: { project: "Synthetic.wiresift", projectAction: null },
    variants: { running: false }, capture: { pending: "", uncertain: false, snapshot: { state: "running" } },
    workspaceBusy: () => false, captureActive: () => true,
    replaySourceId: value => value.id, replayOrigin: () => true,
    parseEditableRequest: () => ({ method: "GET", path: "/", headers: [], body: new Uint8Array() }),
    workbenchEditor: value => ({ origin: value.origin, requestText: value.requestText, requestView: value.requestView }),
    byteString: () => "", btoa: () => "", recordedBodyBytes: () => new Uint8Array([111, 107]),
    showBytes: () => ({ value: "ok", format: "text" }), literal: value => value,
    workbenchChanged: () => {},
    syncControls: () => {
      const response = draft.history.at(-1)?.response;
      if (response) rendered = queued.hooks.responseMessage(response, "raw");
    },
    bridgeQueue: new Map(), nativeReading: false, queueMicrotask,
    captureActions: new Set(), projectOpening: {}, apiInvalidatingActions: new Set(),
    trafficStatistics: { sample: null, attempt: null }, resourceAnalysis: { selection: null },
    callNative: async request => {
      assert.equal(request.action, "replay");
      assert.equal(pendingWorkbench.pending?.draft, draft);
      assert.equal(queued.hooks.replayLocked(), true, "other replay entry points stay locked");
      dispatches++;
      return { ok: true, status: 201, reason: "Created", headers: [], bodyBytes: 2, durationMs: 1 };
    },
    replayAttempt: 0, replayHistoryLimit: 20, headerLimit: 100,
  };
  vm.runInNewContext([
    section("  const replayEnvironmentLocked =", "  const readLocked ="),
    section("  function responseBodyBytes(", "  function renderWorkbenchStorage()"),
    section("  async function sendReplay()", "  async function cancelReplay()"),
    section("  async function readNext()", "  function reportedError("),
    "globalThis.hooks = { sendReplay, responseMessage, replayLocked };",
  ].join("\n"), queued);
  await queued.hooks.sendReplay();
  assert.equal(dispatches, 1, "queued replay must reach the native bridge while pending");
  assert.equal(pendingWorkbench.pending, null);
  assert.equal(draft.history.length, 1);
  assert.match(rendered, /HTTP\/1\.1 201 Created\n\nok/);
}

checkQueuedReplay().then(() => {
  console.log("Workbench live replay, queued dispatch, variant source, and deferred Save controls passed");
}).catch(error => { console.error(error); process.exitCode = 1; });
