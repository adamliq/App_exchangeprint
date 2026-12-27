// The demo end to end with the real engine: it builds the baseline, analyses the live day and
// must reach the Python engine's digest. The published page (docs/demo) is opened as plain files
// below a folder, as a static host serves it.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { start, skip, tab, DEMO } = require("./_pw.cjs");

const PAGE = path.dirname(DEMO);
const why = skip || (!fs.existsSync(path.join(DEMO, "manifest.json")) ? "no demo data: run python -m exchangeprint demo --out docs/demo/data"
  : !fs.existsSync(path.join(PAGE, "index.html")) ? "no demo page: run node build.mjs --demo" : false);
const TABS = ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat senders", "Threat IPs", "Mailboxes", "Graph", "Investigate", "Data", "Settings"];

describe("demo", { skip: why }, () => {
  let s;
  before(async () => { s = await start({ roots: { "/some/folder/demo/": PAGE, "/App_exchangeprint/": path.join(PAGE, "..", "..") } }); });
  after(async () => { await s.close(); });
  const parity = (page) => page.getByTestId("parity").innerText();
  const summary = (page) => page.evaluate(() => window.__exchangeprint.api.runs[0].model.summary().anomalies);

  test("the browser engine agrees with the Python engine", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo");
    assert.match(await parity(page), /identical to the Python engine/, await page.getByTestId("parity").getAttribute("title"));
    assert.ok(await summary(page) > 0);
    const o = await page.evaluate(() => { const m = window.__exchangeprint.api.runs[0].model; return { status: m.overview().status, rows: m.summary().rows }; });
    const rest = o.rows - ["delivered", "quarantined", "spam", "failed"].reduce((n, k) => n + (o.status[k] || 0), 0);
    assert.ok(rest > 0);
    assert.match(await page.getByTestId("status-rest").innerText(), new RegExp(`^${rest} more rows`), "the statuses and the note add up to all rows");
    for (const name of ["Anomalies", "Patterns", "Campaigns", "Threat senders", "Threat IPs", "Mailboxes", "Graph"]) await tab(page, name);
    await page.locator(".ep-graph canvas").first().waitFor();
    assert.deepEqual(errors, []);
  });

  test("varied and changing wording: from the pattern to its sessions and their evidence", { timeout: 180000 }, async () => {
    for (const options of [{}, { colorScheme: "dark" }, { viewport: { width: 390, height: 844 } }]) {
      const { page, errors } = await s.open("?source=demo", { options });
      await tab(page, "Patterns");
      await page.locator(".ep-vt-row", { hasText: "Suspected adaptive phishing" }).click();
      const text = await page.locator("#ep-panel").innerText();
      assert.match(text, /AI involvement unconfirmed/);
      assert.match(text, /AI use by itself is no sign of malice/);
      await page.getByRole("button", { name: "List its sessions" }).click();
      await page.locator(".ep-vt-row", { hasText: "notice@staff-desk-portal.example" }).click();
      const seen = page.getByTestId("wording-evidence");
      assert.match(await seen.innerText(), /AI involvement is unconfirmed/);
      assert.match(await seen.innerText(), /also over other sessions than this one/);
      assert.match(await page.getByTestId("wording-varied").innerText(), /20 different wordings in 20 messages/);
      assert.match(await page.getByTestId("wording-varied").innerText(), /named by 19 of 20 subjects; English word list/);
      assert.equal(await page.getByTestId("wording-adapted").count(), 0);
      await page.locator(".ep-vt-row", { hasText: /office@/ }).click();
      await page.getByTestId("wording-adapted").waitFor();
      assert.match(await page.getByTestId("wording-adapted").innerText(), /Changed after a block: wording, sender address, sender domain, source network\./);
      assert.ok(await page.getByTestId("wording-adapted").locator("tbody tr").count() >= 3);
      const rounds = await page.getByTestId("wording-adapted").locator("tbody tr").allInnerTexts();
      assert.deepEqual(rounds.map((x) => Number(x.trim().split(/\s/)[0])), rounds.map((_, i) => i + 1));
      assert.deepEqual(rounds.map((x) => x.includes("(got through)")).slice(0, 3), [false, false, true]);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "wider than the window");
      assert.deepEqual(errors, []);
      if (process.env.EP_SHOTS) {
        const name = options.colorScheme || options.viewport?.width || "light";
        await seen.screenshot({ path: path.join(process.env.EP_SHOTS, `adapted-${name}.png`) });
        await page.locator(".ep-vt-row", { hasText: "notice@staff-desk-portal.example" }).click();
        await page.getByTestId("wording-varied").waitFor();
        await seen.screenshot({ path: path.join(process.env.EP_SHOTS, `varied-${name}.png`) });
        await page.screenshot({ path: path.join(process.env.EP_SHOTS, `page-${name}.png`) });
        await tab(page, "Patterns");
        await page.locator(".ep-vt-row", { hasText: "Suspected adaptive phishing" }).click();
        await page.screenshot({ path: path.join(process.env.EP_SHOTS, `pattern-${name}.png`) });
      }
    }
  });

  test("the published page works below a folder, on a phone's width, and asks no other host", { timeout: 180000 }, async () => {
    const { page, ctx, errors } = await s.open("some/folder/demo/", { options: { viewport: { width: 390, height: 844 } }, ready: false });
    const away = [];
    ctx.on("request", (r) => { if (!/^(data|blob):/.test(r.url()) && !r.url().startsWith(`${s.server.url}/some/folder/demo/`)) away.push(r.url()); });
    await page.waitForFunction(() => window.__exchangeprintReady || window.__exchangeprintError, null, { timeout: 120000 });
    assert.match(await parity(page), /identical to the Python engine/);
    for (const name of TABS) {
      await tab(page, name);
      await page.waitForTimeout(150);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name} is wider than the window`);
    }
    await tab(page, "Anomalies");
    await page.locator(".ep-vt-row").first().click();
    await page.waitForFunction(() => document.querySelector('[data-testid="session-panel"]').getBoundingClientRect().top < innerHeight, null, { timeout: 5000 });
    assert.deepEqual(errors, []);
    assert.deepEqual(away, []);
  });

  test("the page at the top of the repository runs the demo below a folder, as GitHub Pages serves it", { timeout: 180000 }, async () => {
    const { page, ctx, errors } = await s.open("App_exchangeprint/", { ready: false });
    const away = [];
    ctx.on("request", (r) => { if (!/^(data|blob):/.test(r.url()) && !r.url().startsWith(`${s.server.url}/App_exchangeprint/`)) away.push(r.url()); });
    await page.waitForFunction(() => window.__exchangeprintReady || window.__exchangeprintError, null, { timeout: 120000 });
    assert.match(await parity(page), /identical to the Python engine/);
    assert.equal(page.workers().length, 1, "the engine runs in its worker");
    await tab(page, "Threat IPs");
    assert.deepEqual(errors, []);
    assert.deepEqual(away, []);
  });

  test("the test switches: engine on the page, nothing stored", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo&xp_thread=page&xp_storage=memory");
    assert.match(await parity(page), /identical to the Python engine/);
    assert.equal(page.workers().length, 0, "no worker");
    await tab(page, "Settings");
    await page.getByRole("button", { name: "Add..." }).or(page.getByRole("button", { name: "Add\u2026" })).click();
    await page.getByTestId("al-dialog").getByRole("textbox").first().fill("info@fabrikam.com");
    await page.getByTestId("al-reason").fill("known partner");
    await page.getByTestId("al-save").click();
    await page.getByTestId("al-table").waitFor();
    assert.deepEqual(await page.evaluate(async () => [(await indexedDB.databases()).length, Object.keys(localStorage)]), [0, ["exchangeprint:theme"]], "nothing but the theme is kept");
    assert.deepEqual(errors, []);
  });

  test("the demo leaves a visitor's own baseline and settings alone", { timeout: 180000 }, async () => {
    const day = (n) => Array.from({ length: 6 }, (_, i) => JSON.stringify({ MessageTraceId: `t${n}-${i}`, Received: `2025-12-0${n}T1${i}:00:00`, SenderAddress: "sam@fabrikam.example",
      RecipientAddress: "a@contoso.com", Subject: "Weekly report", Status: "Delivered", FromIP: "192.0.2.10", Size: 1000 })).join("\n");
    const { page, ctx, errors } = await s.open("?source=files");
    await tab(page, "Settings");
    await page.locator('textarea[name="vips"]').fill("jane.doe");
    await page.getByRole("button", { name: "Save settings" }).click();
    await page.getByText("Settings saved.").waitFor();
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles({ name: "own.jsonl", mimeType: "application/json", buffer: Buffer.from([1, 2, 3].map(day).join("\n")) });
    await page.getByRole("button", { name: "Build the baseline" }).click();
    await page.waitForSelector('[data-testid="job-panel"][data-status="done"]');
    const kept = (p) => p.evaluate(() => { const { api } = window.__exchangeprint; return [api.storage, api.baseline, api.config]; });
    const mine = await kept(page);
    assert.equal(mine[0], "indexeddb");
    const demo = await ctx.newPage();
    await demo.goto(`${s.server.url}/?source=demo`);
    await demo.waitForFunction(() => window.__exchangeprintReady || window.__exchangeprintError, null, { timeout: 120000 });
    assert.equal((await kept(demo))[0], "memory");
    assert.equal(await demo.getByText("Browser storage is not available").count(), 0);
    await page.reload();
    await page.waitForFunction(() => window.__exchangeprintReady, null, { timeout: 120000 });
    assert.deepEqual(await kept(page), mine);
    assert.deepEqual(errors, []);
  });

  test("a domain and a network row lead to their anomalies and their graph", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo");
    for (const kind of ["Domain", "Source network"]) {
      await tab(page, "Threat senders");
      await page.getByRole("button", { name: kind, exact: true }).click();
      await page.locator(".ep-vt-row").first().click();
      const panel = page.getByTestId("sender-panel"), list = panel.getByRole("button", { name: /^List its \d+ anomal/ });
      const n = Number(/\d+/.exec(await list.innerText())[0]);
      await panel.getByRole("button", { name: "Show in graph" }).click();
      await page.locator(".ep-graph canvas").first().waitFor();
      await tab(page, "Threat senders");
      await page.getByRole("button", { name: kind, exact: true }).click();
      await page.locator(".ep-vt-row").first().click();
      await list.click();
      assert.match(await page.locator(".ep-card h2").first().innerText(), new RegExp(`\\(${n}\\)`));
      await page.getByTestId("entity-filter").waitFor();
      await page.getByRole("button", { name: "Clear filters" }).click();
      assert.equal(await page.getByTestId("entity-filter").count(), 0);
    }
    assert.deepEqual(errors, []);
  });

  test("a threat IP: its anomalies, its export and an allow-list entry that covers the row alone", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo", { options: { acceptDownloads: true } });
    await tab(page, "Threat IPs");
    const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export CSV" }).click()]);
    const model = await page.evaluate(() => { const { r } = window.__exchangeprint.api.runs[0].model; return { ips: r.ips.length, malicious: r.ip_totals.all.likely_malicious - r.ip_totals.shared.likely_malicious - r.ip_totals.freemail.likely_malicious }; });
    assert.equal(fs.readFileSync(await file.path(), "utf8").trim().split("\r\n").length, model.ips + 1);
    const tile = page.getByTestId("ip-tiles").getByRole("button", { name: /^Likely malicious/ });
    assert.match(await tile.innerText(), new RegExp(`\\n${model.malicious}\\n`));
    // the only row with a finding that no conflict protects: a mailbox that wrote from one more network
    await page.getByLabel(/^Filter address/).fill("198.18.180.215");
    await page.locator(".ep-vt-row").first().click();
    const panel = page.getByTestId("ip-panel");
    await panel.getByRole("button", { name: /^Allow-list/ }).click();
    await page.getByTestId("al-reason").fill("branch office");
    await page.getByTestId("al-save").click();
    await page.getByTestId("al-dialog").waitFor({ state: "detached" });
    await page.getByLabel(/^Filter address/).fill("198.18.180.215");
    assert.equal(await page.locator(".ep-vt-row").count(), 0, "hidden");
    // Investigate still finds it, marked, and opens its panel
    await page.getByTestId("search").fill("198.18.180.215");
    await page.keyboard.press("Enter");
    const card = page.locator(".ep-card", { hasText: "Source addresses (1)" });
    await card.getByTestId("al-badge").waitFor();
    await card.getByRole("button", { name: "198.18.180.215" }).click();
    await page.getByTestId("ip-row-hidden").waitFor();
    assert.equal(await panel.locator("h2").innerText(), "198.18.180.215");
    assert.equal(await page.locator(".ep-vt-row").count(), 0);
    await page.getByTestId("al-toggle").click();
    assert.equal(await page.locator(".ep-vt-row").count(), 1, "and shown when asked for");
    assert.equal(await page.getByTestId("al-badge").first().isVisible(), true);
    assert.deepEqual(errors, []);
  });

  test("allow-list: hides a finding, never a conflict; export, remove, import", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo", { options: { acceptDownloads: true } });
    const before = await summary(page);
    const allow = async (q) => {
      await tab(page, "Anomalies");
      await page.getByPlaceholder("Filter entity").fill(q);
      await page.locator(".ep-vt-row", { hasText: q }).first().click();
      await page.getByRole("button", { name: /^Allow-list/ }).click();
      await page.getByTestId("al-reason").fill("checked by phone");
      await page.getByTestId("al-save").click();
      await page.getByTestId("al-dialog").waitFor({ state: "detached" });
    };
    await allow("erp-batch@contoso.com");
    await allow("info@cont0so.example");
    await page.waitForFunction((n) => window.__exchangeprint.api.runs[0].model.summary().anomalies === n, before - 1);
    await tab(page, "Overview");
    assert.match(await page.getByTestId("al-conflict-banner").innerText(), /info@cont0so\.example \(full kill chain, look-alike domain/);
    await tab(page, "Settings");
    const card = page.locator(".ep-card", { has: page.getByTestId("al-table") });
    const [file] = await Promise.all([page.waitForEvent("download"), card.getByRole("button", { name: "Export CSV" }).click()]);
    const saved = fs.readFileSync(await file.path());
    for (const item of ["erp-batch@contoso.com", "info@cont0so.example"]) {
      await page.getByRole("button", { name: `Remove ${item}` }).click();
      await page.getByRole("button", { name: `Remove ${item}` }).waitFor({ state: "detached" });
    }
    assert.equal(await summary(page), before);
    await page.getByLabel("Allow-list file").setInputFiles({ name: "allowlist.csv", mimeType: "text/csv", buffer: saved });
    await page.getByTestId("al-import").getByRole("button", { name: "Import" }).click();
    await page.getByTestId("al-table").waitFor();
    assert.equal(await page.getByTestId("al-table").locator("tbody tr").count(), 2);
    await page.waitForFunction((n) => window.__exchangeprint.api.runs[0].model.summary().anomalies === n, before - 1);
    // the demo keeps its baseline in memory, but the list survives a reload, and the page must say so
    assert.doesNotMatch(await card.innerText(), /until this tab closes/);
    await page.reload();
    await page.waitForFunction(() => window.__exchangeprintReady || window.__exchangeprintError, null, { timeout: 120000 });
    await tab(page, "Settings");
    assert.equal(await page.getByTestId("al-table").locator("tbody tr").count(), 2);
    assert.deepEqual(errors, []);
  });
});
