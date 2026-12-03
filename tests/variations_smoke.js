const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { plan, limits } = require("../wiresift/desktop_html/variations.js");

const source = {
  origin: "https://example.test",
  message: "POST /item/a HTTP/1.1\nHost: example.test\nContent-Length: 1\n\nx",
};
const pathStart = source.message.indexOf("/item/a") + 6;
const bodyStart = source.message.lastIndexOf("x");
const positions = [
  { field: "message", start: pathStart, end: pathStart + 1 },
  { field: "message", start: bodyStart, end: bodyStart + 1 },
];
const base = { ...source, positions, sets: [["one", "two"], ["α", "β"]] };

const sequential = plan({ ...base, mode: "sequential" });
assert.equal(sequential.count, 4);
assert.deepEqual(sequential.cases.map(item => item.payloads), [
  ["one", null], ["two", null], [null, "one"], [null, "two"],
]);
assert.match(sequential.cases[2].message, /Content-Length: 3\n\none$/);

const shared = plan({ ...base, mode: "shared" });
assert.equal(shared.count, 2);
assert.match(shared.cases[0].message, /POST \/item\/one HTTP\/1\.1/);
assert.match(shared.cases[0].message, /Content-Length: 3\n\none$/);

const parallel = plan({ ...base, mode: "parallel" });
assert.deepEqual(parallel.cases.map(item => item.payloads), [["one", "α"], ["two", "β"]]);
assert.match(parallel.cases[0].message, /Content-Length: 2\n\nα$/);

const combinations = plan({ ...base, mode: "combinations" });
assert.deepEqual(combinations.cases.map(item => item.payloads), [
  ["one", "α"], ["one", "β"], ["two", "α"], ["two", "β"],
]);
assert.equal(plan({ ...base, mode: "parallel", positions: [positions[0], positions[0]] }).error, "overlap");
assert.equal(plan({ ...base, mode: "shared", sets: [["bad\rvalue"]] }).error, "payloads");
assert.equal(plan({ ...base, mode: "sequential", positions: Array.from({ length: 5 }, () => positions[0]) }).error, "invalid");
assert.equal(plan({ ...base, mode: "combinations", sets: [Array(11).fill("a"), Array(10).fill("b")] }).error, "limit");
assert.equal(limits.requests, 100);

const target = plan({ origin: source.origin, message: source.message,
  positions: [{ field: "origin", start: 8, end: source.origin.length }], sets: [["local.test"]], mode: "shared" });
assert.equal(target.cases[0].origin, "https://local.test");
assert.match(target.cases[0].message, /\nHost: local\.test\n/);
const customHost = plan({ origin: source.origin, message: source.message,
  positions: [{ field: "origin", start: 8, end: source.origin.length }], sets: [["local.test:8443"]],
  mode: "shared", syncHost: false });
assert.match(customHost.cases[0].message, /\nHost: example\.test\n/);
const editedTarget = plan({ origin: "https://local.test:8443", hostReference: source.origin,
  message: source.message, positions: [positions[0]], sets: [["z"]], mode: "shared" });
assert.match(editedTarget.cases[0].message, /\nHost: local\.test:8443\n/);
const missingHost = plan({ origin: source.origin, message: "GET / HTTP/1.1\n\n",
  positions: [{ field: "origin", start: 8, end: source.origin.length }], sets: [["local.test"]],
  mode: "shared", syncHost: false });
assert.equal(missingHost.cases[0].message, "GET / HTTP/1.1\n\n");

const crlfMessage = "POST /item/a HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\na\r\nb";
const crlfCase = plan({ origin: source.origin, message: crlfMessage,
  positions: [{ field: "message", start: crlfMessage.indexOf("/item/a") + 6,
    end: crlfMessage.indexOf("/item/a") + 7 }], sets: [["z"]], mode: "shared" }).cases[0];
assert.equal(crlfCase.message, crlfMessage.replace("/item/a", "/item/z"));
const crlfTarget = plan({ origin: source.origin, message: crlfMessage,
  positions: [{ field: "origin", start: 8, end: source.origin.length }], sets: [["local.test"]], mode: "shared" });
assert.match(crlfTarget.cases[0].message, /\r\nHost: local\.test\r\nContent-Length: 4\r\n\r\na\r\nb$/);
const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
const first = app.indexOf("  function editableMessageParts(");
const last = app.indexOf("  function editableRequestBytes(", first);
assert(first >= 0 && last > first);
const context = { utf8Encoder: new TextEncoder(), utf8Decoder: new TextDecoder("utf-8", { fatal: true }) };
vm.runInNewContext(app.slice(first, last) + "\nglobalThis.parse = editableMessageParts;", context);
assert.equal(Buffer.from(context.parse({ requestView: "raw", requestText: crlfCase.message }).body).toString(), "a\r\nb");
console.log("Request variation positions, modes, byte lengths and bounds passed");
