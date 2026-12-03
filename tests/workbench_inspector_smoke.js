const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
const start = app.indexOf("  function workbenchEncodedRows(");
const end = app.indexOf("  function workbenchCookieRows(", start);
assert(start >= 0 && end > start);
const context = {};
vm.runInNewContext(app.slice(start, end) + "\nglobalThis.parse = workbenchEncodedRows;", context);

const rows = context.parse("bad=%FF&flag&empty=&name=hello+world&utf=%C5%BC&broken=%GG").rows;
assert.equal(rows.length, 6);
assert.equal(rows[0].value, "%FF");
assert.equal(rows[0].decode, "invalid");
assert.equal(rows[1].rawValue, null);
assert.equal(rows[1].value, null);
assert.equal(rows[2].rawValue, "");
assert.equal(rows[2].value, "");
assert.equal(rows[3].value, "hello world");
assert.equal(rows[3].rawValue, "hello+world");
assert.equal(rows[4].value, "ż");
assert.equal(rows[4].decode, "decoded");
assert.equal(rows[5].value, "%GG");
assert.equal(rows[5].decode, "invalid");

const query = Array.from({ length: 193 }, (_, index) => `field${index}=value${index}`).join("&");
const all = context.parse(query).rows;
assert.equal(all.length, 193, "all parsed query fields remain available");

const cookieStart = app.indexOf("  function workbenchCookieRows(");
const cookieEnd = app.indexOf("  function workbenchResponseHeaders(", cookieStart);
const responseCookieStart = app.indexOf("  function workbenchResponseCookies(");
const windowStart = app.indexOf("  function workbenchFieldWindow(", responseCookieStart);
const windowEnd = app.indexOf("  function workbenchDetailGroup(", windowStart);
assert(cookieStart >= 0 && cookieEnd > cookieStart && responseCookieStart >= 0
  && windowStart > responseCookieStart && windowEnd > windowStart);
vm.runInNewContext([
  app.slice(cookieStart, cookieEnd),
  app.slice(responseCookieStart, windowStart),
  app.slice(windowStart, windowEnd),
  "globalThis.cookies = workbenchCookieRows; globalThis.responseCookies = workbenchResponseCookies;",
  "globalThis.fieldWindow = workbenchFieldWindow;",
].join("\n"), context);
const cookiePairs = Array.from({ length: 193 }, (_, index) => `cookie${index}=value${index}`).join("; ");
assert.equal(context.cookies([["Cookie", cookiePairs]]).rows.length, 193);
const setCookies = Array.from({ length: 193 }, (_, index) => ({ name: "Set-Cookie", value: `cookie${index}=value${index}; Path=/` }));
assert.equal(context.responseCookies(setCookies).rows.length, 193);

let window = context.fieldWindow(all.length);
const visited = new Set();
while (true) {
  assert(window.end - window.start <= 128, "the Inspector DOM stays bounded");
  for (const row of all.slice(window.start, window.end)) visited.add(row.name);
  if (window.end === all.length) break;
  window = context.fieldWindow(all.length, window, "more");
}
assert.equal(visited.size, all.length, "each parsed field is reachable through Show more");
assert(context.fieldWindow(all.length, window, "earlier").start < window.start);

console.log("Workbench Inspector preserves all raw, malformed, and paged fields within a bounded DOM");
