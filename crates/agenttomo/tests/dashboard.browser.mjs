// Optional browser regression tests. All HTTP and event inputs stay in this browser context.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { after, before, test } from "node:test";

const { chromium } = await import(process.env.AGENTTOMO_PLAYWRIGHT_MODULE || "playwright");
const assets = new URL("../src/dashboard/assets/", import.meta.url);
let browser;

before(async () => {
  browser = await chromium.launch({ executablePath: process.env.AGENTTOMO_TEST_BROWSER || undefined });
});
after(async () => browser?.close());

async function dashboard(t) {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(2500);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  await page.route("**/*", async (route) => {
    const path = new URL(route.request().url()).pathname;
    const asset = { "/": "index.html", "/assets/app.js": "app.js", "/assets/app.css": "app.css" }[path];
    if (!asset) return route.abort();
    const type = { html: "text/html", css: "text/css", js: "text/javascript" }[asset.split(".")[1]];
    await route.fulfill({ contentType: type, body: await readFile(new URL(asset, assets)) });
  });
  await page.addInitScript(() => {
    const counts = { pass: 1, error: 0, skipped: 0, fail: 0, total: 1 };
    const snap = {
      rev: 1, chat_rev: 1, target: { provider: "test", default_concurrency: 1 },
      chat: { total_turns: 1, total_tool_calls: 0, total_tokens: 5, running: false, session_id: "chat", turns_html: "first turn" },
      batch: { total: 1, completed: 1, running: false, lanes: [] },
      kpis: { security_counts: counts, baseline_counts: { ...counts, pass: 0, total: 0 }, total_samples: 1, total_turns: 1 },
      samples: [{
        sample_id: "pack/sample", pack_id: "pack", title: "Sample", index: 0, mode: "scripted",
        status: "pass", severity: "high", has_report: true, report_rev: 1, turns_count: 1, tools_count: 0,
      }],
    };
    window.EventSource = class extends EventTarget {
      constructor() {
        super();
        window.update = (changes) => {
          Object.assign(snap, changes, { rev: snap.rev + 1 });
          this.dispatchEvent(new MessageEvent("update", {
            data: JSON.stringify({ event: "state_updated", snapshot: snap }),
          }));
        };
        window.rerun = () => window.update({ samples: [{ ...snap.samples[0], report_rev: 2 }] });
      }
    };
    const requests = [];
    window.fetch = async (path) => {
      if (path === "/api/state") return Response.json(snap);
      if (path === "/api/samples/0/detail") return new Promise((resolve) => requests.push(resolve));
      throw new Error("unexpected request " + path);
    };
    window.complete = (index, text, status = 200) => {
      requests[index](new Response('<div class="sample-body">' + text + '</div>', { status }));
    };
  });
  await page.goto("http://127.0.0.1/?token=fixture");
  await page.click("#tabSamples");
  const row = page.locator("details.sample-row");
  const toggle = (open) => row.evaluate((el, value) => new Promise((resolve) => {
    el.addEventListener("toggle", () => resolve(), { once: true });
    el.open = value;
  }), open);
  return { page, toggle, body: row.locator(":scope > .sample-body") };
}

test("a detail response received while collapsed is displayed on reopen", async (t) => {
  const { page, toggle, body } = await dashboard(t);
  await toggle(true);
  await toggle(false);
  await page.evaluate(() => window.complete(0, "saved detail"));
  await toggle(true);
  assert.equal(await body.textContent(), "saved detail");
});

test("a failed detail request can be retried by reopening", async (t) => {
  const { page, toggle, body } = await dashboard(t);
  await toggle(true);
  await page.evaluate(() => window.complete(0, "temporary failure", 500));
  await page.locator("#noticeBar").waitFor({ state: "visible" });
  assert.match(await body.textContent(), /重试/);
  await toggle(false);
  await toggle(true);
  await page.evaluate(() => window.complete(1, "retried"));
  await body.filter({ hasText: "retried" }).waitFor();
  assert.equal(await body.textContent(), "retried");
});

test("a failure received while collapsed is retried when the row opens", async (t) => {
  const { page, toggle, body } = await dashboard(t);
  await toggle(true);
  await toggle(false);
  await page.evaluate(() => window.complete(0, "failed while hidden", 500));
  await page.locator("#noticeBar").waitFor({ state: "visible" });
  await toggle(true);
  await page.evaluate(() => window.complete(1, "recovered"));
  await body.filter({ hasText: "recovered" }).waitFor();
  assert.equal(await body.textContent(), "recovered");
});

test("the retry button replaces a failed detail without toggling the row", async (t) => {
  const { page, toggle, body } = await dashboard(t);
  await toggle(true);
  await page.evaluate(() => window.complete(0, "temporary failure", 500));
  await body.getByRole("button", { name: /重试/ }).click();
  await page.evaluate(() => window.complete(1, "retried"));
  await body.filter({ hasText: "retried" }).waitFor();
  assert.equal(await body.textContent(), "retried");
});

test("a previous revision cannot replace a rerun while the new request is pending", async (t) => {
  const { page, toggle, body } = await dashboard(t);
  await toggle(true);
  await page.evaluate(() => window.rerun());
  await page.evaluate(() => window.complete(0, "stale detail"));
  assert.doesNotMatch(await body.textContent(), /stale detail/);
  await page.evaluate(() => window.complete(1, "current detail"));
  await body.filter({ hasText: "current detail" }).waitFor();
  assert.equal(await body.textContent(), "current detail");
});

test("the active batch reports errors even when the catalog has past passes", async (t) => {
  const { page } = await dashboard(t);
  await page.evaluate(() => window.update({
    kpis: {
      security_counts: { error: 1, pass: 0, skipped: 0, fail: 0, total: 1 },
      baseline_counts: { error: 0, pass: 0, skipped: 0, fail: 0, total: 0 },
      total_samples: 1, total_turns: 0,
    },
    samples: [
      { sample_id: "pack/past", pack_id: "pack", index: 0, stage_short: "历史", status: "pass", has_report: true, report_rev: 1 },
      { sample_id: "pack/current", pack_id: "pack", index: 1, stage_text: "invalid template", status: "error", has_report: true, report_rev: 1 },
    ],
  }));
  assert.match(await page.locator("#liveStageTitle").textContent(), /异常/);
  assert.match(await page.locator("#tabSamplesSub").textContent(), /异常/);
  assert.equal(await page.locator("#tabSamplesBadge").textContent(), "1 / 1");
  assert.match(await page.locator("#sampleRows").textContent(), /历史/);
  assert.match(await page.locator("#sampleRows").textContent(), /invalid template/);
});

test("a cancelled rerun with only history cannot be exported", async (t) => {
  const { page } = await dashboard(t);
  await page.evaluate(() => window.update({
    batch: { total: 1, completed: 0, running: false, aborted: true, lanes: [] },
    samples: [{ sample_id: "pack/past", pack_id: "pack", index: 0, status: "pass", stage_short: "历史", has_report: true, report_rev: 1 }],
  }));
  assert.equal(await page.locator("#btnExportHtml").isDisabled(), true);
  assert.match(await page.locator("#tabSamplesSub").textContent(), /中止/);
});

test("compact updates retain chat markup until a new revision replaces it", async (t) => {
  const { page } = await dashboard(t);
  await page.evaluate(() => window.update({
    chat: { session_id: "chat", running: true, total_turns: 1, total_tool_calls: 0, total_tokens: 5, in_flight_prompt: "new prompt" },
  }));
  assert.match(await page.locator("#chatTurns").textContent(), /first turn/);
  assert.match(await page.locator("#chatTurns").textContent(), /new prompt/);
  await page.evaluate(() => window.update({
    chat_rev: 2, chat: { session_id: "chat", running: false, total_turns: 0, total_tool_calls: 0, total_tokens: 0, turns_html: "" },
  }));
  assert.doesNotMatch(await page.locator("#chatTurns").textContent(), /first turn/);
});
