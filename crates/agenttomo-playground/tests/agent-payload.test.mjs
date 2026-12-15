import assert from "node:assert/strict";
import { test } from "node:test";
import { loadAgentPayload } from "../src/assets/agent-payload.mjs";
import { AgentView } from "../src/assets/agent-view.mjs";
import { AgentModel } from "../src/assets/agent-model.mjs";

const MiB = 1024 * 1024;
const read = (captured_bytes, signal, download = true, offset = 10) => loadAgentPayload(
  new URL("https://sandbox.test/api/sessions/session/agent-payload"), "reader",
  { status: "complete", captured_bytes, offset, encoding: "json" }, signal, download);

test("32 to 128 MiB downloads preserve exact ranges and split UTF-8 sequences", async t => {
  const first = new Blob([new Uint8Array(32 * MiB - 1), new Uint8Array([0xc3])]);
  const middle = new Blob([new Uint8Array([0xa9]), new Uint8Array(32 * MiB - 1)]);
  const ranges = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(options.headers.Authorization, "Bearer reader");
    assert.equal(url.searchParams.has("token"), false);
    const length = Number(url.searchParams.get("length"));
    const offset = Number(url.searchParams.get("offset"));
    ranges.push([offset, length]);
    return new Response((offset === 10 ? first : middle).slice(0, length));
  });
  for (const [length, expected] of [
    [33554432, [[10, 33554432]]],
    [33554433, [[10, 33554432], [33554442, 1]]],
    [134217728, [[10, 33554432], [33554442, 33554432], [67108874, 33554432], [100663306, 33554432]]],
  ]) {
    ranges.length = 0;
    const body = await read(length);
    assert.deepEqual(ranges, expected);
    assert.equal(body.size, length);
    if (length > 33554432) assert.equal(await body.slice(33554431, 33554433).text(), "é");
  }
});

test("an oversized answer offers a download without automatic rendering", async () => {
  const model = new AgentModel();
  const view = Object.assign(Object.create(AgentView.prototype), {
    model, renderChat() {}, updateControls() {},
    load: async () => { throw Error("unexpected automatic read"); },
  });
  view.add({kind: "agent.message", data: {
    task_id: "t", item_id: "m", preview: "preview",
    payload: {status: "complete", offset: 0, captured_bytes: 33554433, encoding: "json"},
  }});
  await new Promise(setImmediate);
  const message = model.task("t").messages.get("m");
  assert.equal(message.partial, true);
  assert.match(message.captureError, /display limit/);
  assert.equal(message.text, "preview");
});

test("invalid ranges, unavailable content and length mismatches remain distinct", async t => {
  t.mock.method(globalThis, "fetch", async () => new Response('"ok"'));
  assert.equal(await read(4, undefined, false), "ok");
  await assert.rejects(read(134217729), /Invalid/);
  await assert.rejects(read(10, undefined, true, Number.MAX_SAFE_INTEGER), /Invalid/);
  await assert.rejects(read(5), /length/);
  await assert.rejects(read(33554433, undefined, false), /display limit/);
  t.mock.method(globalThis, "fetch", async () => new Response(null, {status: 404}));
  await assert.rejects(read(4), /HTTP 404/);
});

test("cancelled downloads stop before requesting the next range", async t => {
  const controller = new AbortController();
  let reads = 0;
  t.mock.method(globalThis, "fetch", async () => {
    reads++;
    controller.abort();
    return new Response(new Uint8Array(32 * MiB));
  });
  await assert.rejects(read(33554433, controller.signal), {name: "AbortError"});
  assert.equal(reads, 1);
});
