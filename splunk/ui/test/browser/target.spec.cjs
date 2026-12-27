// "Analyse one IP" with the real engine: on the demo, on files and against a mock splunkd. What the
// result says about itself on every tab, and the way back to the run on all mail.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const { start, skip, tab, DEMO, FIXTURE } = require("./_pw.cjs");
const { demoEvents, splunkd, inSplunk } = require("./_splunkd.cjs");

const why = skip || (!fs.existsSync(path.join(DEMO, "manifest.json")) ? "no demo data: run python -m exchangeprint demo --out docs/demo/data" : false);
const TABS = ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat senders", "Threat IPs", "Mailboxes", "Graph", "Investigate", "Data", "Settings"];
const ATTACK = "198.51.100.23", QUIET = "198.18.64.12", PRIVATE = "10.10.1.5", NOBODY = "192.88.99.1";

describe("analyse one IP", { skip: why }, () => {
  let s;
  const calls = [];
  before(async () => { s = await start({ routes: splunkd(demoEvents(), calls, { lose: () => false }) }); });
  after(async () => { await s.close(); });
  const finished = async (page, status = "done") => {
    await page.waitForSelector('[data-testid="job-panel"]:not([data-status="running"])', { timeout: 120000 });
    const panel = page.getByTestId("job-panel"), text = await panel.innerText();
    assert.equal(await panel.getAttribute("data-status"), status, text);
    await panel.getByRole("button", { name: "Dismiss the job summary" }).click();
    return text;
  };
  const analyse = async (page, ip, { baseline = true, from = null, status } = {}) => {
    await tab(page, "Data");
    await page.getByTestId("target-ips").fill(ip);
    if (from) await page.getByLabel("One IP: from (UTC)").fill(from);
    if (await page.getByTestId("target-baseline").isEnabled()) await page.getByTestId("target-baseline").setChecked(baseline);
    await page.getByRole("button", { name: "Analyse this address" }).click();
    return finished(page, status);
  };
  const report = (page) => page.evaluate(() => JSON.parse(JSON.stringify(window.__exchangeprint.api.current.model.r)));
  const panel = (page) => page.locator("#ep-panel").innerText();
  const banner = (page) => page.getByTestId("target-banner");

  test("from a row of Threat IPs to its own run and back; every tab says what it cannot show", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo", { options: { acceptDownloads: true, permissions: ["clipboard-read", "clipboard-write"] } });
    const full = await report(page), state = await page.evaluate(() => JSON.stringify([window.__exchangeprint.api.baseline, window.__exchangeprint.api.config]));
    await tab(page, "Threat IPs");
    await page.getByLabel(/^Filter address/).fill(ATTACK);
    await page.locator(".ep-vt-row").first().click();
    await page.getByTestId("ip-panel").getByRole("button", { name: "Analyse this IP over a longer window" }).click();
    assert.equal(await page.getByTestId("target-ips").inputValue(), ATTACK);
    assert.deepEqual([await page.getByLabel("One IP: from (UTC)").inputValue(), await page.getByLabel("One IP: to (UTC)").inputValue()], ["2026-11-15T00:00", "2026-12-15T00:00"]);
    assert.equal(await page.evaluate(() => document.activeElement.dataset.testid), "target-ips");
    await page.getByRole("button", { name: "Analyse this address" }).click();
    await finished(page);
    assert.equal(await page.locator("#tab-investigate").getAttribute("aria-selected"), "true");
    const r = await report(page), row = full.ips.find((x) => x.key === ATTACK), mine = r.ips.find((x) => x.key === ATTACK);
    assert.deepEqual([r.target.cidrs, r.target.baseline, r.learned], [[`${ATTACK}/32`], "used", undefined]);
    assert.deepEqual([mine.messages, mine.delivered, mine.blocked], [row.messages, row.delivered, row.blocked], "all its mail of the day");
    assert.match(await page.getByTestId("lookup-summary").innerText(), new RegExp(`Sessions\\s+${r.sessions}, `));
    assert.equal(await page.getByTestId("parity").count(), 0, "the digest is that of the full run");
    assert.match(await page.getByTestId("run-pill").innerText(), new RegExp(`IP ${ATTACK}`));
    for (const name of TABS) {
      await tab(page, name);
      const text = await banner(page).innerText();
      assert.match(text, new RegExp(`Only the mail from ${ATTACK} .* 2026-11-15 00:00Z . 2026-12-15 00:00Z`), name);
      assert.match(text, /not an all-clear\. Not evaluated: clusters/, name);
    }
    await banner(page).getByText("What this run covers and leaves out").click();
    assert.match(await banner(page).innerText(), /FromIP.*have no source address and could not be matched.*several addresses appears only with its mail from here/s);
    await tab(page, "Overview");
    assert.match(await page.getByTestId("tiles").innerText(), /Clusters\n+\u2013\n+not evaluated.*full chains not evaluated.*Emerging archetypes.*\u2013\n+not evaluated/s);
    await tab(page, "Patterns");
    assert.match(await page.getByTestId("patterns-skipped").innerText(), /^4 patterns with a dash were not evaluated/);
    const forwarding = page.locator(".ep-vt-row", { hasText: "Suspected automatic forwarding outside" });
    assert.match(await forwarding.innerText(), /\u2013\s+\u2013\s+\u2013/);
    await forwarding.click();
    assert.match(await panel(page), /Matches\s+Not evaluated for one address\./);
    await page.getByRole("button", { name: "Archetypes and drift" }).click();
    await page.getByTestId("not-evaluated").waitFor();
    assert.doesNotMatch(await panel(page), /Nothing new|is missing|as expected/);
    await tab(page, "Campaigns");
    assert.match(await page.getByTestId("kc-unseen").innerText(), /Engagement, Mailbox misuse/);
    assert.doesNotMatch(await page.locator(".ep-stepper").innerText(), /misuse\s+not seen/i);
    await tab(page, "Threat senders");
    await page.getByRole("button", { name: "Source network", exact: true }).click();
    await page.getByTestId("not-evaluated").waitFor();
    assert.deepEqual(await page.locator(".ep-tiles .value").allInnerTexts(), Array(6).fill("\u2013"));
    assert.equal(await page.locator('.ep-tiles [role="button"]').count(), 0);
    // a wider search than the run is not called complete
    await page.getByTestId("search").fill("198.51.100.0/24");
    await page.keyboard.press("Enter");
    assert.match(await panel(page), /holds only the mail from 198\.51\.100\.23, and all of it is shown\. The rest of what you searched was not analysed/);
    await banner(page).getByRole("button", { name: "Investigate it" }).press("Enter");
    assert.match(await panel(page), /This run is about exactly these addresses/);
    assert.equal(await page.evaluate(() => document.activeElement.id), "ep-panel", "the button is gone, the focus is not");
    await tab(page, "Mailboxes");
    assert.match(await panel(page), /Replied to a suspect\n+\u2013\n+not evaluated/);
    await page.locator(".ep-vt-row").first().click();
    await page.getByTestId("mailbox-sent-skipped").waitFor();
    await tab(page, "Threat IPs");
    assert.doesNotMatch(await panel(page), /NaN|null|undefined/);
    const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export CSV" }).click()]);
    assert.match(file.suggestedFilename(), /^exchangeprint-ip-198\.51\.100\.23_32-2026-12-14-source-ips\.csv$/);
    await tab(page, "Anomalies");
    await page.locator(".ep-vt-row").first().click();
    await page.getByRole("button", { name: "Copy LLM prompt" }).click();
    assert.match(await page.evaluate(() => navigator.clipboard.readText()), /read only the mail that came from the source address or range under study/);
    // the allow-list marks this run too
    await page.getByTestId("session-panel").getByRole("button", { name: /^Allow-list/ }).click();
    await page.getByTestId("al-reason").fill("test");
    await page.getByTestId("al-save").click();
    await page.getByTestId("al-conflict-banner").waitFor();
    await page.getByTestId("target-back").press("Enter");
    assert.equal(await banner(page).count(), 0);
    assert.equal(await page.evaluate(() => document.activeElement.id), "ep-panel", "the button is gone, the focus is not");
    assert.equal(await page.locator("#tab-anomalies").getAttribute("aria-selected"), "true", "the tab stays");
    assert.match(await page.getByTestId("parity").innerText(), /identical/);
    assert.deepEqual((await report(page)).results, full.results);
    assert.equal(await page.evaluate(() => JSON.stringify([window.__exchangeprint.api.baseline, window.__exchangeprint.api.config])), state, "nothing was learned");
    assert.deepEqual(errors, []);
  });

  test("without a baseline nothing is called new; overlap, a quiet, a private and an unknown address", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo");
    await analyse(page, ATTACK, { baseline: false });
    assert.match(await page.getByTestId("target-cold").innerText(), /nothing is compared with the past/);
    for (const name of ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat senders", "Threat IPs", "Mailboxes", "Graph"]) {
      await tab(page, name);
      if (await page.locator(".ep-vt-row").count()) await page.locator(".ep-vt-row").first().click();
      const text = await panel(page);
      assert.doesNotMatch(text, /\(new\)|\bNaN\b|undefined|does not learn Microsoft|matched the baseline|no delivered mail in the baseline/, name);
    }
    await tab(page, "Overview");
    assert.match(await panel(page), /Not compared/);

    await analyse(page, QUIET, { from: "2026-12-04T00:00" });
    const r = await report(page);
    assert.ok(r.target.against_baseline.within > 0);
    assert.match(await page.getByTestId("target-against").innerText(), /can look known because it is compared with itself/);
    assert.match(await page.getByTestId("lookup-summary").innerText(), r.anomalies.length ? /flagged/ : /no all-clear/);
    assert.equal(await page.getByRole("grid", { name: "Matching sessions" }).getAttribute("aria-rowcount"), String(r.sessions + 1), "sessions that are not flagged are listed too");
    if (!r.anomalies.length) {
      await tab(page, "Anomalies");
      await page.getByTestId("target-unflagged").getByRole("button").click();
      assert.match(await page.locator(".ep-card h2").first().innerText(), new RegExp(`Sessions \\(${r.sessions}\\)`));
    }

    await analyse(page, PRIVATE);
    await tab(page, "Threat IPs");
    assert.match(await page.getByTestId("ip-norow").innerText(), /it is private, or it sent only outgoing/);

    const open = await page.getByTestId("run-pill").innerText();
    assert.match(await analyse(page, NOBODY, { status: "empty" }), /Nothing found/);
    assert.match(await page.getByTestId("target-none").innerText(), /No message trace rows with this source address \(192\.88\.99\.1\/32\) in the window .*rows there have no source address/);
    assert.equal(await page.getByTestId("run-pill").innerText(), open, "the open run stays");
    // many addresses later the full run is still there
    for (let i = 0; i < 8; i++) await analyse(page, i % 2 ? QUIET : ATTACK);
    await page.getByTestId("target-back").click();
    assert.equal(await banner(page).count(), 0);
    assert.equal(await page.evaluate(() => window.__exchangeprint.api.current.label), "demo");
    assert.deepEqual(errors, []);
  });

  test("on a phone, in dark: the banner and every tab fit; several addresses at once", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=demo", { options: { viewport: { width: 390, height: 844 }, colorScheme: "dark" } });
    // the error can be read in both themes
    for (const theme of ["dark", "light"]) {
      await tab(page, "Data");
      await page.getByTestId("target-ips").fill("foo");
      await page.getByTestId("target-ips").blur();
      const ratio = await page.getByTestId("target-error").evaluate((el) => {
        const lum = (c) => { const [r, g, b] = c.match(/[\d.]+/g).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
        const [a, b] = [lum(getComputedStyle(el).color), lum(getComputedStyle(el.closest(".ep-card")).backgroundColor)];
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      });
      assert.ok(ratio >= 4.5, `${theme}: ${ratio}`);
      await page.getByRole("button", { name: /^Switch to the/ }).click();
    }
    assert.match(await analyse(page, `[::ffff:${ATTACK}]:25, 198.18.0.0/16, ${NOBODY}`), new RegExp(`from 198\\.18\\.0\\.0/16, ${ATTACK} in .*No rows with this source address: ${NOBODY}`));
    assert.match(await page.getByTestId("target-without").innerText(), new RegExp(`in the window: ${NOBODY}\\. Mail recorded without a source address`));
    assert.match(await page.getByTestId("lookup-summary").innerText(), /source addresses/);
    for (const name of TABS) {
      await tab(page, name);
      await page.waitForTimeout(100);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name} is wider than the window`);
    }
    await tab(page, "Threat senders");
    await page.getByRole("button", { name: "Source network", exact: true }).click();
    assert.ok(await page.locator(".ep-vt-row").count() > 0, "networks inside the range are judged");
    assert.match(await page.getByTestId("senders-networks").innerText(), /lie wholly inside/);
    assert.deepEqual(errors, []);
  });

  test("files, without any run or baseline: from the search, all dates, and the exported report opens again", { timeout: 180000 }, async () => {
    const { page, errors } = await s.open("?source=files", { options: { acceptDownloads: true } });
    await page.getByTestId("search").fill(ATTACK);
    await page.keyboard.press("Enter");
    await page.getByRole("button", { name: "Analyse this IP over a longer window" }).click();
    assert.match(await page.getByTestId("target-card").innerText(), /Choose message-trace files first/);
    await page.getByTestId("file-input").setInputFiles(["baseline.csv.gz", "live.csv.gz"].map((f) => path.join(DEMO, f)));
    await page.getByRole("button", { name: "Analyse this address" }).click();
    await finished(page);
    assert.match(await page.getByTestId("run-pill").innerText(), /\(files\)/);
    assert.match(await banner(page).innerText(), /2026-12-04 00:\d\dZ . 2026-12-14 23:\d\dZ \(all of the input\)/, "the time of the files, not of the address");
    const r = await report(page);
    assert.deepEqual([r.target.baseline, r.target.window, r.own_domains.source], ["none", null, "inferred"]);
    assert.match(await page.getByTestId("own-inferred").innerText(), /mail of this address alone, which is a weak guess/);
    assert.equal(await page.getByTestId("target-back").count(), 0, "there is no full run to go back to");
    await tab(page, "Data");
    assert.equal(await page.getByTestId("files").locator("li").count(), 2, "the files stay for the next address");
    await tab(page, "Anomalies");
    const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export JSON" }).click()]);
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles(FIXTURE);
    await page.getByTestId("tiles").waitFor();
    assert.equal(await banner(page).count(), 0, "a report without a target is a full run");
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles({ name: "report.json", mimeType: "application/json", buffer: fs.readFileSync(await file.path()) });
    await banner(page).waitFor();
    assert.deepEqual((await report(page)).target, r.target);
    await page.getByTestId("target-back").click();
    assert.equal((await report(page)).target, undefined);
    assert.deepEqual(errors, []);
  });

  test("Splunk: only the rows of the address are fetched, and the report is that of the whole export", { timeout: 300000 }, async () => {
    const { page, errors } = await s.open("?source=splunk", { init: inSplunk });
    const { page: files } = await s.open("?source=files");
    for (const p of [page, files]) {
      await tab(p, "Settings");
      await p.getByLabel("Settings file").setInputFiles(path.join(DEMO, "config.json"));
      await p.getByText(/config\.json imported/).waitFor();
      await tab(p, "Data");
    }
    await page.getByLabel("Baseline: from (UTC)").fill("2026-12-04T00:00");
    await page.getByLabel("Baseline: to (UTC)").fill("2026-12-14T00:00");
    await page.getByRole("button", { name: "Build the baseline" }).click();
    await finished(page);
    await files.getByTestId("file-input").setInputFiles(path.join(DEMO, "baseline.csv.gz"));
    await files.getByRole("button", { name: "Build the baseline" }).click();
    await finished(files);
    await files.getByTestId("file-input").setInputFiles(["baseline.csv.gz", "live.csv.gz"].map((f) => path.join(DEMO, f)));
    await files.getByLabel("Every date in the files").uncheck();
    for (const p of [page, files]) { await p.getByLabel("One IP: from (UTC)").fill("2026-09-16T00:00"); await p.getByLabel("One IP: to (UTC)").fill("2026-12-15T00:00"); }
    for (const baseline of [true, false]) {
      calls.length = 0;
      await analyse(page, `${ATTACK}, ${QUIET}`, { baseline });
      const rows = calls.filter((c) => !c.search.includes("census"));
      assert.ok(rows.length >= 12 && rows.length <= 16, `${rows.length} searches for 90 days`);
      assert.ok(rows.every((c) => c.search.includes(`TERM(${ATTACK}*)`) && c.search.includes("cidrmatch(") && !c.search.includes("exchangeprint_rows")));
      await analyse(files, `${ATTACK}, ${QUIET}`, { baseline });
      const [a, b] = [await report(page), await report(files)];
      assert.deepEqual([a.target.input.filtered_by, a.target.input.no_ip, b.target.input.filtered_by], ["splunk", null, "engine"]);
      assert.ok(b.target.input.no_ip > 0);
      delete a.target.input; delete b.target.input;
      assert.deepEqual(a, b);
      assert.ok(a.rows > 100);
    }
    await banner(page).getByText("What this run covers and leaves out").click();
    assert.match(await banner(page).innerText(), /How much of it the window holds is not known/);
    const none = await analyse(page, NOBODY, { status: "empty" });
    assert.match(none, /in the window 2026-09-16T00:00:00Z to 2026-12-15T00:00:00Z.*how much of it there is is not known/s);

    // a dropped file is read until something else is chosen, and that choice stands
    const card = page.getByTestId("target-card"), chosen = () => page.getByRole("group", { name: "Read events from" }).locator('[aria-pressed="true"]').innerText();
    await tab(page, "Data");
    await page.getByTestId("file-input").setInputFiles(path.join(DEMO, "live.csv.gz"));
    await page.getByTestId("files").waitFor();
    assert.equal(await chosen(), "Files");
    await analyse(page, QUIET);
    await tab(page, "Data");
    await page.getByRole("button", { name: "Splunk", exact: true }).click();
    await page.getByTestId("search").fill(ATTACK);
    await page.keyboard.press("Enter");
    await page.getByTestId("analyse-ip").click();
    assert.equal(await chosen(), "Splunk");
    calls.length = 0;
    await card.getByRole("button", { name: "Analyse this address" }).click();
    await finished(page);
    assert.ok(calls.length > 0 && (await report(page)).target.input.filtered_by === "splunk");
    assert.doesNotMatch(await page.getByTestId("run-pill").innerText(), /files/);
    // and an address of a run from Splunk is looked up there, whatever files lie on the Data tab
    await tab(page, "Data");
    await page.getByRole("button", { name: "Files", exact: true }).click();
    await tab(page, "Investigate");
    await page.getByTestId("analyse-ip").click();
    assert.equal(await chosen(), "Splunk");
    assert.deepEqual(errors, []);
  });
});
