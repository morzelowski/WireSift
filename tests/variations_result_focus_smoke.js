const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
const start = app.indexOf("  function recordVariationResult(result) {");
const end = app.indexOf("  function renderVariations() {", start);
assert(start >= 0 && end > start);

const document = { activeElement: null };
const rows = {
  children: [], dataset: {},
  get childElementCount() { return this.children.length; },
  append(row) { this.children.push(row); },
  replaceChildren() { this.children = []; document.activeElement = null; },
  querySelectorAll() { return this.children.map(row => row.children[0].children[0]); },
};
function node(tag, value = "") {
  return { tagName: tag, textContent: value, dataset: {}, children: [],
    append(child) { this.children.push(child); },
    setAttribute(name, value) { this[name] = value; },
  };
}
function cell(row, value) { const item = node("td", value); row.append(item); return item; }
const variants = { results: [], followNewest: true, selectedResult: 0 };
const context = { variants, document, state: { locale: "en" }, $: () => rows, node, cell,
  tr: key => key, humanNumber: String, renderVariations: () => {} };
vm.runInNewContext(app.slice(start, end)
  + "\nglobalThis.record = recordVariationResult; globalThis.select = selectVariationResult;"
  + "globalThis.renderRows = renderVariationResultRows; globalThis.focusResult = focusVariationResult;", context);
const make = number => ({ payloads: [String(number)], error: "", status: 200 + number,
  bodyBytes: number, durationMs: number, message: `request-${number}`, response: `response-${number}` });

context.record(make(1));
context.renderRows();
const firstButton = rows.children[0].children[0].children[0];
context.record(make(2));
context.renderRows();
assert.equal(variants.selectedResult, 1);
assert.equal(rows.children[0].children[0].children[0], firstButton);

document.activeElement = firstButton;
context.select(0);
context.record(make(3));
context.renderRows();
assert.equal(variants.selectedResult, 0);
assert.equal(variants.followNewest, false);
assert.equal(document.activeElement, firstButton);
assert.equal(rows.children[0].children[0].children[0], firstButton);
assert.equal(firstButton["aria-pressed"], "true");
assert.equal(rows.children[2].children[2].textContent, "203");
const calls = [];
context.focusResult({
  focus(options) { calls.push(["focus", options.preventScroll]); },
  scrollIntoView(options) { calls.push(["scroll", options.block, options.inline]); },
});
assert.deepEqual(calls, [["focus", true], ["scroll", "nearest", "nearest"]]);
console.log("New results preserve an explicitly focused earlier row and selection");
