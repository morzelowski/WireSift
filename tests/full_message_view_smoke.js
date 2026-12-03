const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "..", "wiresift", "desktop_html", "app.js"), "utf8");
const start = app.indexOf("  function fullMessageBodyText(");
const end = app.indexOf("  function renderPreview(", start);
assert(start >= 0 && end > start);
const context = {
  hexByte: value => value.toString(16).padStart(2, "0"),
  readBase64: value => Uint8Array.from(Buffer.from(value, "base64")),
};
vm.runInNewContext(app.slice(start, end) + "\nglobalThis.hooks = { fullMessageBodyText, fullMessageBodyParts, fullMessageChunkText, usableFullChunk, loadFullMessage };", context);
const { fullMessageBodyText, fullMessageBodyParts, fullMessageChunkText, usableFullChunk, loadFullMessage } = context.hooks;

assert.equal(fullMessageBodyText(Uint8Array.from([0x61, 0x0d, 0x0a, 0xc5, 0xbc, 0xff])), "a\\r\nż\\xff");
const first = new Uint8Array(32768).fill(0x61);
first[first.length - 1] = 0xe2;
const second = Uint8Array.from([0x82, 0xac, 0x62]);
const acrossBoundary = fullMessageBodyParts([{ offset: 0, bytes: first }, { offset: 32768, bytes: second }]);
assert.equal(acrossBoundary[0].slice(-2), "a€");
assert.equal(acrossBoundary[1], "b");
const shiftedWindow = fullMessageBodyParts([{ offset: 32768, bytes: second }]);
assert.equal(shiftedWindow[0], "\\x82\\xacb");
assert.match(fullMessageChunkText({ offset: 32, bytes: Uint8Array.from([0, 0xff, 65]) }, "hex"),
  /^00000020  00 ff 41\s+\.\.A$/);
const reply = { ok: true, id: "9", side: "response", offset: 0, nextOffset: 3,
  availableBytes: 3, totalBytes: 9, complete: false, bodyBase64: "YQ0K" };
assert.equal(Buffer.from(usableFullChunk(reply, "9", "response", 0)).toString(), "a\r\n");
assert.equal(usableFullChunk({ ...reply, nextOffset: 4 }, "9", "response", 0), null);
assert.equal(usableFullChunk(reply, "10", "response", 0), null);

const queueKeys = [];
context.projectGeneration = 1;
context.messageChunkBytes = 32768;
context.proxy = { message: { id: "9" }, fullMessage: {} };
context.target = { message: { id: "9" }, fullMessage: {} };
context.current = () => null;
context.send = (request, _active, key) => {
  queueKeys.push(key);
  return Promise.resolve(request.action === "messageHead"
    ? { ok: true, id: "9", side: "request", firstLine: "GET / HTTP/1.1", headers: [], headComplete: true }
    : { ok: true, id: "9", side: "request", offset: 0, nextOffset: 0,
      availableBytes: 0, totalBytes: 0, complete: true, bodyBase64: "" });
};
Promise.all([
  loadFullMessage(context.proxy, "request", "9"),
  loadFullMessage(context.target, "request", "9"),
]).then(() => {
  assert.deepEqual(queueKeys, ["messageHead:proxy:request", "messageHead:target:request",
    "messageChunk:proxy:request", "messageChunk:target:request"]);
  console.log("Full-message viewer preserves UTF-8 boundaries and separate workspace reads");
}).catch(error => { console.error(error); process.exitCode = 1; });
