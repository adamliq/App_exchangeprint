// The Data tab inside Splunk Web, end to end with the real engine: window, timed REST searches,
// baseline, threshold, analysis. A mock splunkd answers from the demo's mail flow; the report must
// be the one the Python engine made from the same events.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const { start, skip, tab, DEMO } = require("./_pw.cjs");

const why = skip || (!fs.existsSync(path.join(DEMO, "manifest.json")) ? "no demo data: run python -m exchangeprint demo --out docs/demo/data" : false);
const EXPORT = "search/v2/jobs/export";
const gz = (name) => zlib.gunzipSync(fs.readFileSync(path.join(DEMO, name))).toString("utf8");
const inSplunk = { fn: () => {
  window.$C = { LOCALE: "en-US", USERNAME: "ana", APP: "exchangeprint", SPLUNKD_PATH: "/en-US/splunkd/__raw", MRSPARKLE_PORT_NUMBER: "8000" };
  document.cookie = "splunkweb_csrf_token_8000=tok";
} };

/** The events of the demo's CSV files, with the _time that Splunk would have given them. */
function demoEvents() {
  let header;
  const events = ["baseline.csv.gz", "live.csv.gz"].flatMap((f) => {
    const [head, ...lines] = gz(f).trimEnd().split("\n");
    header = head;
    return lines.filter((l) => !l.startsWith("~end")).map((l) => {
      const received = l.slice(0, l.indexOf(",")), time = Date.parse(`${received.slice(0, 23)}Z`) / 1000;
      return { time, line: `${received},${time}${l.slice(received.length + 1)}` };
    });
  });
  assert.ok(header.startsWith("received,time,org,"));
  return { header, events };
}

/** routes of a splunkd with its export endpoint and search jobs; lose(event): rows a search leaves out. */
function splunkd({ header, events }, calls, state) {
  const jobs = [], send = (res, text, type = "application/json") => { res.writeHead(200, { "content-type": type }); res.end(text); return true; };
  return (req, res, url, body) => {
    if (!url.pathname.startsWith("/en-US/splunkd/__raw/")) return false;
    const form = new URLSearchParams(body), search = form.get("search") || "", from = Number(form.get("earliest_time")), to = Number(form.get("latest_time"));
    calls.push({ path: url.pathname, method: req.method, search, csrf: req.headers["x-splunk-form-key"] });
    const [, sid, results] = /\/jobs\/(\d+)(\/results)?$/.exec(url.pathname) || [];
    if (sid) {
      const [head, ...rows] = jobs[sid], from = Number(url.searchParams.get("offset")), n = Number(url.searchParams.get("count"));
      return results ? send(res, [head, ...rows.slice(from, from + n), ""].join("\n"), "text/csv")
        : send(res, JSON.stringify({ entry: [{ content: { dispatchState: "DONE", isDone: true, resultCount: rows.length } }] }));
    }
    const hit = events.filter((e) => e.time >= from && e.time < to), out = [];
    if (search.includes("`exchangeprint_census`")) {
      const hours = new Map();
      for (const e of hit) { const t = Math.floor(e.time / 3600) * 3600; hours.set(t, (hours.get(t) || 0) + 1); }
      out.push("t,count", ...[...hours].map(([t, n]) => `${t},${n}`), "~end,");
    } else out.push(header, ...hit.filter((e) => !state.lose(e)).map((e) => e.line), "~end,,,,,,,,,,,");
    return url.pathname.endsWith(EXPORT) ? send(res, `${out.join("\n")}\n`, "text/csv") : send(res, JSON.stringify({ sid: String(jobs.push(out) - 1) }));
  };
}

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
