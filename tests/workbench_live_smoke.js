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
  section("  const replayLocked =", "  const readLocked ="),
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

console.log("Workbench live replay, variant source, and deferred Save controls passed");
