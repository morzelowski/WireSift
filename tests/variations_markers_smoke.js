const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
const start = app.indexOf("  function renderVariationMarkers(field) {");
const end = app.indexOf("  function renderVariationsGlobalStatus() {", start);
assert(start >= 0 && end > start);
const control = { value: "GET /item/42 HTTP/1.1\n\n", selectionStart: 10, selectionEnd: 12,
  scrollTop: 200, scrollHeight: 600, clientHeight: 200, scrollLeft: 0, scrollWidth: 100, clientWidth: 100 };
let revealed = null;
const preview = { children: [], scrollTop: 0, scrollLeft: 0, scrollHeight: 1000, clientHeight: 180,
  scrollWidth: 100, clientWidth: 100,
  replaceChildren(...children) { this.children = children; this.scrollTop = 0; },
  querySelector() { return { scrollIntoView: options => { revealed = options; } }; } };
const positions = [{ field: "message", start: 10, end: 12 }];
const context = {
  variants: { positions }, document: { activeElement: control,
    createTextNode: text => ({ tagName: "#text", textContent: text }) },
  $: id => id === "variations-message" ? control : preview,
  node: (tag, text) => ({ tagName: tag, textContent: text, className: "", title: "", dataset: {} }),
  tr: (key, values) => `${key} ${values.number}`,
};
vm.runInNewContext(app.slice(start, end)
  + "\nglobalThis.render = renderVariationMarkers; globalThis.syncScroll = syncVariationMarkerScroll;"
  + "globalThis.reveal = revealVariationMarker;", context);
context.render("message");
assert.equal(preview.children.find(child => child.tagName === "mark")?.textContent, "42");
assert.equal(preview.children.find(child => child.tagName === "mark")?.className, "variations-current-selection");
context.syncScroll("message");
assert.equal(preview.scrollTop, 410);
context.render("message");
assert.equal(preview.scrollTop, 410);
context.reveal("message", 1);
assert.equal(revealed.block, "nearest");

control.selectionStart = 4;
control.selectionEnd = 9;
context.render("message");
assert.equal(preview.children.find(child => child.tagName === "span")?.textContent, "/item");
assert.equal(preview.children.find(child => child.tagName === "mark")?.textContent, "42");

positions[0] = { field: "message", start: 10, end: 10 };
control.selectionStart = control.selectionEnd = 0;
context.render("message");
assert.equal(preview.children.find(child => child.tagName === "mark")?.textContent, "│");
console.log("Marked request preview follows positions and current selection");
