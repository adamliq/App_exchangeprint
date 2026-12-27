// The page on the hand-made report: every view in both themes, filters, panels, search, keyboard,
// the allow-list, escaping of hostile subjects, and no request to another origin.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { start, skip, tab, FIXTURE } = require("./_pw.cjs");

const TABS = ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat senders", "Mailboxes", "Graph", "Investigate", "Data", "Settings"];

describe("the page", { skip }, () => {
  let s;
  before(async () => { s = await start({ mock: true }); });
  after(async () => { await s.close(); });
  const rows = (page) => page.locator(".ep-vt-row");

  test("every view renders in both themes, without errors, overflow or foreign requests", async () => {
    for (const colorScheme of ["light", "dark"]) {
      const { page, ctx, errors } = await s.openReport({ options: { colorScheme } });
      const foreign = [];
      ctx.on("request", (r) => { if (!/^(data|blob):/.test(r.url()) && !r.url().startsWith(s.server.url)) foreign.push(r.url()); });
      assert.equal(await page.locator(".ep-root").getAttribute("data-theme"), colorScheme);
      for (const name of TABS) {
        await tab(page, name);
        await page.waitForTimeout(100);
        assert.ok((await page.locator("#ep-panel").innerText()).length > 80, `${name} is empty`);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name} is wider than the window`);
        assert.equal(await page.locator("button:not([aria-label])").evaluateAll((b) => b.filter((x) => !x.textContent.trim()).length), 0, `${name} has a button without a name`);
      }
      assert.deepEqual(errors, []);
      assert.deepEqual(foreign, []);
    }
  });

  test("anomalies: filter, sort, open a session, follow its campaign", async () => {
    const { page } = await s.openReport();
    await page.getByRole("button", { name: /Likely malicious/ }).click();
    assert.equal(await page.getByLabel("Verdict", { exact: true }).inputValue(), "likely_malicious");
    await page.getByRole("button", { name: "Clear filters" }).click();
    assert.match(await page.locator(".ep-card h2").first().innerText(), /Anomalies \(15\)/);
    await page.getByRole("button", { name: "All sessions" }).click();
    assert.match(await page.locator(".ep-card h2").first().innerText(), /Sessions \(105\)/);
    await page.getByRole("button", { name: "Anomalies", exact: true }).click();
    await page.getByLabel("Filter entity, text or signal").fill("reply to a suspect");
    await page.waitForFunction(() => document.querySelectorAll(".ep-vt-row").length === 1);
    await rows(page).first().click();
    const panel = page.getByTestId("session-panel");
    assert.match(await panel.innerText(), /Mailbox wrote to a suspect sender/);
    await panel.getByRole("button", { name: "K0001" }).click();
    assert.match(await page.getByTestId("kc-full").innerText(), /Full chain \(inferred\)/);
    assert.match(await page.locator("#ep-panel").innerText(), /Inferred from mail flow alone/);
  });

  test("a hostile subject stays text everywhere", async () => {
    const { page } = await s.openReport({ init: { fn: () => { window.alert = () => { window.__pwned = true; }; } } });
    await page.getByRole("searchbox").first().fill('onerror=alert');
    await page.keyboard.press("Enter");
    await rows(page).first().click();
    assert.match(await page.getByTestId("session-panel").innerText(), /onerror=alert\(1\)/);
    await tab(page, "Threat senders");
    await page.getByRole("gridcell", { name: /^ms-security@c0ntoso-login/ }).click();
    assert.match(await page.getByTestId("sender-panel").innerText(), /<img src=x/);
    assert.equal(await page.locator('img[src="x"]').count(), 0);
    assert.equal(await page.evaluate(() => window.__pwned), undefined);
  });

  test("search: slash focuses, bad input explains itself, a query never enters the address bar", async () => {
    const { page } = await s.openReport();
    await page.keyboard.press("/");
    await page.keyboard.type("300.1.1.1");
    await page.keyboard.press("Enter");
    assert.match(await page.locator(".ep-search .err").innerText(), /not a valid one/);
    await page.keyboard.press("Escape");
    assert.equal(await page.locator(".ep-search .err").count(), 0);
    await page.keyboard.press("/");
    await page.keyboard.type("alex.wilber@contoso.com");
    await page.keyboard.press("Enter");
    await page.getByTestId("lookup-summary").waitFor();
    assert.equal(new URL(page.url()).hash, "#investigate");
    assert.ok(!page.url().includes("alex"));
  });

  test("keyboard: tabs with arrows, table rows with arrows and Enter", async () => {
    const { page } = await s.openReport();
    await page.locator("#tab-overview").focus();
    await page.keyboard.press("ArrowRight");
    assert.equal(await page.locator("#tab-anomalies").getAttribute("aria-selected"), "true");
    assert.equal(await page.locator('[role="tab"][tabindex="0"]').count(), 1);
    await rows(page).first().focus();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await page.waitForSelector('.ep-vt-row[aria-rowindex="3"][aria-selected="true"]');
    await page.getByTestId("session-panel").waitFor();
  });

  test("the allow-list hides a finding, never a conflict, and can be undone", async () => {
    const { page } = await s.openReport();
    await tab(page, "Settings");
    const add = async (item) => {
      await page.getByTestId("al-add").click();
      await page.getByTestId("al-item").fill(item);
      await page.getByTestId("al-save").click();
      assert.match(await page.getByRole("alert").first().innerText(), /reason/i);
      await page.getByTestId("al-reason").fill("our own tool");
      await page.getByTestId("al-save").click();
      await page.getByTestId("al-dialog").waitFor({ state: "detached" });
    };
    await add("scanner@fourthcoffee.com");
    await add("c0ntoso-login.com");
    await tab(page, "Overview");
    assert.match(await page.getByTestId("tiles").innerText(), /Anomalies\s+14/);
    assert.match(await page.getByTestId("al-conflict-banner").innerText(), /look-alike domain/);
    await page.getByTestId("al-toggle").click();
    await tab(page, "Anomalies");
    assert.equal(await page.getByTestId("al-badge").count(), 1);
    assert.ok(await page.getByTestId("al-conflict").count() >= 1);
    await tab(page, "Settings");
    for (const item of ["scanner@fourthcoffee.com", "c0ntoso-login.com"]) await page.getByRole("button", { name: `Remove ${item}` }).click();
    await tab(page, "Overview");
    assert.match(await page.getByTestId("tiles").innerText(), /Anomalies\s+15/);
    assert.equal(await page.getByTestId("al-note").count(), 0);
  });

  test("the overview names the unit of its figures", async () => {
    const { page } = await s.openReport();
    const names = await page.locator(".ep-mixlegend").evaluateAll((l) => l.map((x) => x.parentElement.parentElement.querySelector("h3")?.textContent));
    assert.deepEqual(names.slice(0, 2), ["Recipient rows by status", "Messages by direction"]);
    assert.equal(await page.getByText(/^Recipient rows\. /).count(), 0);
  });

  test("a dialog keeps the focus inside and gives it back", async () => {
    const { page } = await s.openReport();
    await tab(page, "Settings");
    await page.getByRole("button", { name: /Delete everything/ }).click();
    const inside = () => page.evaluate(() => !!document.activeElement.closest('[role="dialog"]'));
    for (let i = 0; i < 6; i++) { assert.ok(await inside()); await page.keyboard.press("Tab"); }
    await page.keyboard.press("Escape");
    assert.equal(await page.getByRole("dialog").count(), 0);
    assert.match(await page.evaluate(() => document.activeElement.textContent), /Delete everything/);
  });

  test("what the engine could not cover is said: left out of clustering, no usable address, unreadable times", async () => {
    const { page, errors } = await s.openReport();
    assert.equal(await page.getByTestId("cluster-skipped").count(), 0);
    const r = JSON.parse(require("node:fs").readFileSync(FIXTURE, "utf8")), a = r.anomalies[0];
    r.cluster_skipped = 1234;
    r.parse_stats = { ...r.parse_stats, bad_time: 7, truncated: 1 };
    a.features = { ...a.features, source_ips: ["198.51.100.7"], n_ips: 3, no_ip: 5 };
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles({ name: "report.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(r)) });
    await page.getByTestId("cluster-skipped").waitFor();
    assert.match(await page.getByTestId("cluster-skipped").innerText(), /1,234 sessions were left out/);
    assert.match(await page.locator(".ep-card", { hasText: "Field coverage" }).innerText(), /date far from all others: 7 \u00b7 files that end in the middle/);
    await page.getByTestId("search").fill(a.entity);
    await page.keyboard.press("Enter");
    await page.locator(".ep-vt-row").first().click();
    assert.match(await page.getByTestId("sources").innerText(), /198\.51\.100\.7 and 2 more; 5 messages without a usable address/);
    assert.deepEqual(errors, []);
  });

  test("a file that is no report gives a message and changes nothing", async () => {
    const { page } = await s.openReport();
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles({ name: "report.json", mimeType: "application/json", buffer: Buffer.from('{"a":1}') });
    assert.match(await page.locator(".ep-toast.error").innerText(), /not an exchangeprint report/);
    assert.equal(await page.getByTestId("runs").locator("tbody tr").count(), 1);
  });
});
