// The demo end to end with the real engine: it builds the baseline, analyses the live day and
// must reach the Python engine's digest.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { start, skip, tab, DEMO } = require("./_pw.cjs");

const why = skip || (fs.existsSync(path.join(DEMO, "manifest.json")) ? false : "no demo data: run python -m exchangeprint demo --out docs/demo/data");
describe("demo", { skip: why }, () => {
  let s;
  before(async () => { s = await start(); });
  after(async () => { await s.close(); });

  test("the browser engine agrees with the Python engine", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo");
    assert.match(await page.getByTestId("parity").innerText(), /identical to the Python engine/, await page.getByTestId("parity").getAttribute("title"));
    assert.ok(await page.evaluate(() => window.__exchangeprint.api.runs[0].model.summary().anomalies) > 0);
    for (const name of ["Anomalies", "Patterns", "Campaigns", "Threat senders", "Mailboxes", "Graph"]) await tab(page, name);
    await page.locator(".ep-graph canvas").first().waitFor();
    assert.deepEqual(errors, []);
  });
});
