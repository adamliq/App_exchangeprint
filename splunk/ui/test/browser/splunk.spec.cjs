// The Data tab inside Splunk Web, end to end with the real engine: window, timed REST searches,
// baseline, threshold, analysis. A mock splunkd answers from the demo's mail flow; the report must
// be the one the Python engine made from the same events.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { start, skip, tab, DEMO } = require("./_pw.cjs");
const { demoEvents, splunkd, inSplunk, gz, EXPORT } = require("./_splunkd.cjs");

const why = skip || (!fs.existsSync(path.join(DEMO, "manifest.json")) ? "no demo data: run python -m exchangeprint demo --out docs/demo/data" : false);

describe("the Data tab in Splunk", { skip: why }, () => {
  let s;
  const calls = [], state = { lose: () => false };
  before(async () => { s = await start({ routes: splunkd(demoEvents(), calls, state) }); });
  after(async () => { await s.close(); });
  const finished = async (page, status) => {
    await page.waitForSelector('[data-testid="job-panel"]:not([data-status="running"])', { timeout: 120000 });
    const panel = page.getByTestId("job-panel");
    assert.equal(await panel.getAttribute("data-status"), status, await panel.innerText());
  };
  const days = async (page, name, from, to) => { await page.getByLabel(`${name}: from (UTC)`).fill(from); await page.getByLabel(`${name}: to (UTC)`).fill(to); };

  test("baseline, threshold and analysis from Splunk give the Python engine's report", { timeout: 300000 }, async () => {
    const { page, errors } = await s.open("?source=splunk", { init: inSplunk });
    await tab(page, "Settings");
    await page.getByLabel("Settings file").setInputFiles(path.join(DEMO, "config.json"));
    await page.getByText(/config\.json imported/).waitFor();
    await tab(page, "Data");
    await days(page, "Baseline", "2026-12-04T00:00", "2026-12-14T00:00");
    await days(page, "Analysis", "2026-12-14T00:00", "2026-12-15T00:00");
    await page.getByRole("button", { name: "Build the baseline" }).click();
    await finished(page, "done");
    await page.getByRole("button", { name: "Check the threshold" }).click();
    await page.getByRole("button", { name: "Apply it" }).click();
    await page.waitForFunction((t) => window.__exchangeprint.api.config.outlier_threshold !== t, 0.7);
    await page.getByRole("button", { name: "Analyse", exact: true }).click();
    await page.getByTestId("tiles").waitFor({ timeout: 120000 });
    const got = await page.evaluate(() => JSON.parse(JSON.stringify(window.__exchangeprint.api.runs[0].model.r)));
    assert.deepEqual(got, JSON.parse(gz("report.json.gz")));
    await tab(page, "Threat IPs");
    await page.locator(".ep-vt-row").first().click();
    const link = new URL(await page.getByTestId("ip-panel").getByRole("link", { name: "Open raw events in Search" }).getAttribute("href"), page.url()), top = got.ips[0];
    assert.match(link.searchParams.get("q"), new RegExp(`^\`exchangeprint_base\` "${top.key}" \\| eval ip=.*"FromIP"`));
    assert.ok(Number(link.searchParams.get("earliest")) <= top.first_seen && Number(link.searchParams.get("latest")) >= top.last_seen);
    assert.ok(calls.length >= 12 && calls.every((c) => c.csrf === "tok" && c.path === `/en-US/splunkd/__raw/servicesNS/-/exchangeprint/${EXPORT}`));
    assert.deepEqual([...new Set(calls.map((c) => /`(\w+)`/.exec(c.search)[1]))].sort(), ["exchangeprint_census", "exchangeprint_rows"]);
    assert.deepEqual(errors, []);
  });

  test("a search that loses events is refused, and the baseline stays", { timeout: 300000 }, async () => {
    const { page } = await s.open("?source=splunk", { init: inSplunk });
    await days(page, "Baseline", "2026-12-04T00:00", "2026-12-05T00:00");
    await page.getByRole("button", { name: "Build the baseline" }).click();
    await finished(page, "done");
    const before = await page.getByTestId("baseline").innerText();
    state.lose = (e) => Math.floor(e.time) % 50 === 0;
    await days(page, "Baseline", "2026-12-05T00:00", "2026-12-06T00:00");
    await page.getByRole("button", { name: "Rebuild the baseline" }).click();
    await finished(page, "failed");
    state.lose = () => false;
    assert.match(await page.getByTestId("job-panel").innerText(), /events that Splunk counted arrived/);
    assert.equal(await page.getByTestId("baseline").innerText(), before);
  });
});
