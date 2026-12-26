// Building a baseline and analysing: from files and from Splunk windows, with a mock engine that
// records its calls. Cancel, the row cap, tuning, and settings.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { start, skip, tab } = require("./_pw.cjs");

const trace = (name) => ({ name, mimeType: "application/json", buffer: Buffer.from('{"MessageTraceId":"1"}\n') });
const inSplunk = { fn: () => { window.$C = { LOCALE: "en-US", USERNAME: "ana", APP: "exchangeprint", SPLUNKD_PATH: "/en-US/splunkd/__raw", MRSPARKLE_PORT_NUMBER: "8000" }; } };

describe("data and settings", { skip }, () => {
  let s;
  before(async () => { s = await start({ mock: true }); });
  after(async () => { await s.close(); });
  const recorded = (page) => page.evaluate(async () => (await window.__exchangeprint.api.engine.call("recorded")).calls);
  const finished = (page, status = "done") => page.waitForSelector(`[data-testid="job-panel"][data-status="${status}"]`);

  test("files: build, tune, analyse", async () => {
    const { page, errors } = await s.open("?source=files");
    const analyse = page.getByRole("button", { name: "Analyse", exact: true });
    assert.equal(await analyse.isDisabled(), true, "nothing to compare with yet");
    await page.getByTestId("file-input").setInputFiles([trace("week1.jsonl"), trace("week2.jsonl")]);
    await page.getByRole("button", { name: "Build the baseline" }).click();
    await finished(page);
    assert.match(await page.getByTestId("baseline").innerText(), /1,480/);
    await page.getByRole("button", { name: "Check the threshold" }).click();
    await page.getByRole("button", { name: "Apply it" }).click();
    await page.waitForFunction(() => /outlier 0\.620/.test(document.querySelector('[data-testid="baseline"]').innerText));
    await page.getByTestId("file-input").setInputFiles(trace("today.jsonl"));
    await analyse.click();
    await page.getByTestId("tiles").waitFor();
    assert.equal(await page.locator("#tab-overview").getAttribute("aria-selected"), "true");
    const calls = await recorded(page);
    assert.deepEqual(calls.filter((c) => c.args.files).map((c) => [c.method, c.args.files]), [["buildBaseline", ["week1.jsonl", "week2.jsonl"]], ["detect", ["today.jsonl"]]]);
    assert.deepEqual(errors, []);
  });

  test("a job can be cancelled and leaves things as they were", async () => {
    const { page } = await s.open("?source=files");
    await page.getByTestId("file-input").setInputFiles(trace("slow.jsonl"));
    await page.getByRole("button", { name: "Build the baseline" }).click();
    await page.getByTestId("job-panel").getByText("Reading files").first().waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    await finished(page, "cancelled");
    assert.equal(await page.getByTestId("baseline").count(), 0);
    assert.equal(await page.getByTestId("files").locator("li").count(), 1, "the files stay chosen");
  });

  test("Splunk: a window above the row cap offers choices and fetches nothing by itself", async () => {
    const { page } = await s.open("?source=splunk", { init: inSplunk });
    assert.match(await page.getByTestId("pills").innerText(), /source Splunk/);
    await page.getByRole("button", { name: "Build the baseline" }).click();
    const over = page.getByTestId("over-cap");
    assert.match(await over.innerText(), /2,400,000 events/);
    assert.equal((await recorded(page)).filter((c) => c.method === "buildBaseline").length, 1);
    await over.getByRole("button", { name: /newest 980,000/ }).click();
    await finished(page);
    const last = (await recorded(page)).filter((c) => c.method === "buildBaseline").at(-1).args;
    assert.equal(last.latest - last.earliest, 5 * 86400);
    assert.equal(last.latest % 86400, 0, "whole UTC days");
    await page.getByLabel("Analysis: from (UTC)").fill("2026-03-12T00:00");
    await page.getByLabel("Analysis: to (UTC)").fill("2026-03-11T00:00");
    assert.equal(await page.getByRole("button", { name: "Analyse", exact: true }).isDisabled(), true);
  });

  test("settings are checked by the engine and saved", async () => {
    const { page } = await s.open("?source=files");
    await tab(page, "Settings");
    await page.locator('textarea[name="own_domains"]').fill("contoso.com\ncontoso.de, contoso.fr");
    await page.locator('input[name="outlier_threshold"]').fill("");
    await page.getByRole("button", { name: "Save settings" }).click();
    assert.match(await page.locator(".ep-err").innerText(), /outlier_threshold/);
    await page.locator('input[name="outlier_threshold"]').fill("0.65");
    await page.getByRole("button", { name: "Save settings" }).click();
    await page.getByText("Settings saved").waitFor();
    const sent = (await recorded(page)).filter((c) => c.method === "setConfig").at(-1).args.config;
    assert.deepEqual(sent.own_domains, ["contoso.com", "contoso.de", "contoso.fr"]);
    assert.equal(sent.outlier_threshold, 0.65);
    await page.getByRole("button", { name: /Delete everything/ }).click();
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    await page.waitForFunction(() => document.querySelector('textarea[name="own_domains"]').value === "");
  });
});
