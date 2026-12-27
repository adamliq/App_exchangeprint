// The page on the hand-made report: every view in both themes, filters, panels, search, keyboard,
// the allow-list, escaping of hostile subjects, and no request to another origin.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { start, skip, tab, FIXTURE } = require("./_pw.cjs");

const TABS = ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat senders", "Threat IPs", "Mailboxes", "Graph", "Investigate", "Data", "Settings"];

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

  const tile = (page, name) => page.getByTestId("ip-tiles").getByRole("button", { name });
  const heading = (page) => page.locator(".ep-card h2").filter({ hasText: /^Threat IPs/ }).innerText();

  test("threat IPs: every tile opens as many rows as it counts, and a shared address is never called hostile", async () => {
    const { page, errors } = await s.openReport();
    await tab(page, "Threat IPs");
    assert.equal(new URL(page.url()).hash, "#ips");
    for (const [name, n] of [["Unique IPs", 4], [/^Likely malicious/, 1], ["In new networks", 2], [/^Blocked/, 2], ["Delivered after a block", 2], ["On the threat list", 1], ["Shared services", 1], [/^Messages/, 4]]) {
      await tile(page, name).click();
      assert.equal(await heading(page), `Threat IPs (${n})`, String(name));
    }
    assert.match(await tile(page, /^Likely malicious/).innerText(), /1 shared not counted/);
    assert.equal(await page.getByTestId("ip-charts").locator("canvas").count(), 3);
    await tile(page, "Shared services").click();
    await rows(page).first().click();
    const panel = page.getByTestId("ip-panel"), text = await panel.innerText();
    assert.match(text, /Shared address\. At least 5 different sender domains/);
    assert.match(text, /85 of its 125 messages belong to findings/);
    assert.match(text, /Do not block this address/);
    assert.doesNotMatch(text, /attacker|before you block/i);
    await page.getByLabel(/^Filter address/).fill("litware");
    assert.equal(await heading(page), "Threat IPs (0)");
    await tile(page, "Unique IPs").click();
    await page.getByLabel(/^Filter address/).fill("litware");
    assert.equal(await heading(page), "Threat IPs (2)");
    assert.match(await page.getByTestId("ip-excluded").innerText(), /354 messages that are not inbound \(from your own senders, relayed, or outgoing bounces\) from 3 addresses that no finding is about, 8 messages with a private address and 4 without one\. 3 of the last two were inbound/);
    assert.deepEqual(errors, []);
  });

  test("threat IPs: a row leads to its anomalies, graph, campaign and network; a search leads back to it", async () => {
    const { page, errors } = await s.openReport();
    const pick = async () => { await tab(page, "Threat IPs"); await page.getByRole("gridcell", { name: /^198\.51\.100\.7/ }).click(); };
    const panel = page.getByTestId("ip-panel");
    await pick();
    assert.match(await panel.innerText(), /198\.51\.100\.0\/24 had no delivered mail in the baseline, which does not keep mail that was always blocked\. The baseline does not keep single addresses/);
    assert.match(await panel.innerText(), /This address is on it/);
    await panel.getByRole("button", { name: "List its 1 anomaly" }).click();
    assert.match(await page.locator(".ep-card h2").first().innerText(), /Anomalies \(1\)/);
    assert.match(await page.getByTestId("entity-filter").innerText(), /ip:198\.51\.100\.7/);
    await pick();
    await panel.getByRole("button", { name: "Show in graph" }).click();
    assert.equal(await page.getByLabel("Choose the entity").inputValue(), "ip:198.51.100.7");
    await page.locator(".ep-graph canvas").first().waitFor();
    await pick();
    await panel.getByRole("button", { name: "K0001" }).click();
    assert.equal(new URL(page.url()).hash, "#campaigns");
    await page.getByTestId("search").fill("198.51.100.7");
    await page.keyboard.press("Enter");
    assert.match(await page.getByTestId("lookup-summary").innerText(), /1 source address/);
    await page.locator(".ep-card", { hasText: "Source addresses (1)" }).getByRole("button", { name: "198.51.100.7" }).click();
    await panel.waitFor();
    assert.equal(await panel.locator("h2").innerText(), "198.51.100.7");
    assert.ok(!page.url().includes("198.51"), "an address never enters the address bar");
    await tab(page, "Threat senders");
    await page.getByRole("button", { name: "Source network", exact: true }).click();
    await rows(page).filter({ hasText: "198.51.100.0/24" }).click({ position: { x: 20, y: 10 } });   // not on the investigate icon
    await page.getByTestId("sender-panel").getByRole("button", { name: "Show it" }).click();
    assert.equal(await heading(page), "Threat IPs (1)");
    assert.deepEqual(errors, []);
  });

  test("threat IPs: an IP entry of the allow-list hides a row, never one on the threat list, and can be undone", async () => {
    const { page } = await s.openReport();
    const allow = async (ip) => {
      await tab(page, "Threat IPs");
      await page.getByRole("gridcell", { name: new RegExp(`^${ip.replace(/\./g, "[.]")}`) }).click();
      await page.getByTestId("ip-panel").getByRole("button", { name: /^Allow-list/ }).click();
      await page.getByTestId("al-reason").fill("our own relay");
      await page.getByTestId("al-save").click();
      await page.getByTestId("al-dialog").waitFor({ state: "detached" });
    };
    await allow("198.51.100.7");
    assert.equal(await heading(page), "Threat IPs (4)");
    assert.equal(await page.getByTestId("al-conflict").first().isVisible(), true);
    await tab(page, "Settings");
    await page.getByRole("button", { name: "Remove 198.51.100.7/32" }).click();
    await tab(page, "Threat IPs");
    assert.equal(await page.getByTestId("al-conflict").count(), 0);
    assert.match(await tile(page, /^Likely malicious/).innerText(), /\n1\n/);
  });

  test("threat IPs: free-mail servers, network findings, blocked findings and hidden rows are said, not guessed", async () => {
    const r = JSON.parse(require("node:fs").readFileSync(FIXTURE, "utf8")), by = (k) => r.ips.find((x) => x.key === k), t = r.ip_totals;
    // the listed address: its finding is a free-mail sender's now, and was blocked whole; other mail was delivered
    Object.assign(by("198.51.100.7"), { freemail: 12, freemail_finding: true, finding_delivered: 0, threat_list: null });
    t.freemail = { ...t.all, ips: 1, flagged: 1, likely_malicious: 1 };
    const net = r.anomalies.find((a) => a.kind === "net");
    Object.assign(by("203.0.113.7"), { network_findings: 1, uncredited: [net.session_id], n_senders: 7 });
    t.all.network_only = 1;
    const { page, errors } = await s.open("?source=files"), panel = page.getByTestId("ip-panel");
    await page.getByTestId("file-input").setInputFiles({ name: "r.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(r)) });
    await page.getByTestId("tiles").waitFor();
    await tab(page, "Threat IPs");
    assert.match(await tile(page, /^Likely malicious/).innerText(), /\n0\n.*1 shared, 1 free-mail not counted/);
    assert.match(await tile(page, "Unique IPs").innerText(), /2 with findings, 1 more only on their network/);
    await page.getByRole("button", { name: "With findings", exact: true }).click();
    assert.equal(await heading(page), "Threat IPs (3)");
    const cell = async (ip, text) => { const row = rows(page).filter({ hasText: ip }); assert.match(await row.innerText(), text); await row.click({ position: { x: 20, y: 10 } }); return panel.innerText(); };
    assert.doesNotMatch(await cell("198.51.100.7", /Free-mail\?/), /that (was|were) delivered, and remove|before you block/);
    const only = await cell("203.0.113.7", /Network finding/);
    assert.match(only, /none of its own, but one on its whole network/);
    await panel.getByTestId("ip-uncredited").getByRole("button", { name: net.entity }).click();
    assert.equal(new URL(page.url()).hash, "#anomalies");
    assert.match(await page.locator(".ep-side").innerText(), new RegExp(net.entity.replace(/[./]/g, "\\$&")));
    // Investigate: how many of its senders the page can name
    await page.getByTestId("search").fill("203.0.113.7");
    await page.keyboard.press("Enter");
    assert.match(await page.locator("#ep-panel").innerText(), /0 of the 7 senders that used 203\.0\.113\.7 are listed/);
    assert.match(await page.locator(".ep-card", { hasText: "Source addresses (1)" }).innerText(), /Network finding/);
    // a hidden address still opens, says so, and keeps the reason it was listed for
    await page.getByTestId("search").fill("198.51.100.7");
    await page.keyboard.press("Enter");
    const open = () => page.locator(".ep-card", { hasText: "Source addresses (1)" }).getByRole("button", { name: "198.51.100.7" }).click();
    await open();
    const list = () => panel.getByRole("button", { name: /^Allow-list/ }).click();
    await list();
    await page.getByTestId("al-reason").fill("our own relay");
    await page.locator('.ep-form input[type="date"]').fill("2099-01-02");
    await page.getByTestId("al-save").click();
    await page.getByTestId("al-dialog").waitFor({ state: "detached" });
    await list();
    assert.deepEqual([await page.getByTestId("al-reason").inputValue(), await page.locator('.ep-form input[type="date"]').inputValue()], ["our own relay", "2099-01-02"]);
    await page.keyboard.press("Escape");
    assert.deepEqual(errors, []);
  });

  test("threat IPs: a report made before the table says so, on a phone too", async () => {
    const { page, errors } = await s.openReport({ options: { viewport: { width: 390, height: 844 } } });
    await tab(page, "Threat IPs");
    await rows(page).first().click();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const r = JSON.parse(require("node:fs").readFileSync(FIXTURE, "utf8"));
    delete r.ips; delete r.ip_totals; delete r.tables_total.ips;
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles({ name: "old.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(r)) });
    await page.getByTestId("tiles").waitFor();
    await tab(page, "Threat IPs");
    assert.match(await page.locator("#ep-panel").innerText(), /earlier version/);
    await page.getByTestId("search").fill("198.51.100.7");
    await page.keyboard.press("Enter");
    await page.getByTestId("lookup-summary").waitFor();
    assert.deepEqual(errors, []);
  });

  test("the threat list takes IP addresses and networks, one per line, and refuses what would never match", async () => {
    const { page } = await s.openReport();
    await tab(page, "Settings");
    const box = page.locator('textarea[name="threat_senders"]');
    assert.match(await page.getByTestId("config-form").innerText(), /IP addresses and networks such as 198\.51\.100\.0\/24, one per line/);
    await box.fill("203[.]0[.]113[.]5\n203.0.113.5-203.0.113.9");
    await page.getByRole("button", { name: "Save settings" }).click();
    const error = await page.getByTestId("config-form").getByRole("alert").innerText();
    assert.match(error, /Not saved\. Threat list: .*without the brackets, 203\.0\.113\.5; .*write a range as a network/);
    await box.fill("203.0.113.5\n198.51.100.0/24\n2001:db8:9::/48\nbad.example");
    await page.getByRole("button", { name: "Save settings" }).click();
    await page.getByText("Settings saved.").waitFor();
    assert.deepEqual(await page.evaluate(() => window.__exchangeprint.api.config.threat_senders), ["203.0.113.5", "198.51.100.0/24", "2001:db8:9::/48", "bad.example"]);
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
