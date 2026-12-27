// Shared set-up of the browser specs (node --test test/browser/*.spec.cjs, after
// node build.mjs --harness). Without Playwright or the built page a spec skips and says why.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { serve } = require("./server.cjs");

const DIST = process.env.EP_DIST || path.join(__dirname, "dist");
const DEMO = path.join(__dirname, "..", "..", "..", "..", "docs", "demo", "data");
const FIXTURE = process.env.EP_REPORT || path.join(__dirname, "..", "fixtures", "report.json");

function loadPlaywright() {
  for (const t of [process.env.PLAYWRIGHT_MODULE, "playwright", "/opt/node-tools/node_modules/playwright"].filter(Boolean)) {
    try { return require(t); } catch { /* the next one */ }
  }
  return null;
}
const pw = loadPlaywright();
const skip = !pw ? "Playwright is not installed" : !fs.existsSync(path.join(DIST, "index.html")) ? "no built page: run node build.mjs --harness" : false;

/** A browser and a server for one spec: {browser, server, open, openReport, close}. mock: serve mock-engine.mjs as the engine; roots: more folders to serve; routes(req, res, url, body): a mock splunkd, asked first. */
async function start({ mock = false, roots = {}, routes: own = null } = {}) {
  const send = (res, file, type) => { res.writeHead(200, { "content-type": type, "cache-control": "no-store" }); res.end(fs.readFileSync(file)); return true; };
  const routes = (req, res, url, body) => (own?.(req, res, url, body) ? true : mock && url.pathname === "/engine.host.mjs" ? send(res, path.join(__dirname, "mock-engine.mjs"), "text/javascript")
    : url.pathname === "/fixture-report.json" ? send(res, FIXTURE, "application/json") : false);
  const server = await serve({ roots: { "/": DIST, "/demo-data/": DEMO, ...roots }, routes });
  const browser = await pw.chromium.launch({ headless: true });
  const contexts = [];
  /** Open the page; query e.g. "?source=files". Errors of the page are collected. */
  async function open(query = "?source=files", { options = {}, init = null, ready = true } = {}) {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, reducedMotion: "reduce", colorScheme: "light", ...options });
    contexts.push(ctx);
    const page = await ctx.newPage(), errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    if (init) await page.addInitScript(init.fn, init.arg);
    await page.goto(`${server.url}/${query}`);
    if (ready) await page.waitForFunction(() => window.__exchangeprintReady || window.__exchangeprintError, null, { timeout: 120000 });
    return { page, ctx, errors };
  }
  /** Open the page with the hand-made fixture report. */
  async function openReport(opts) {
    const r = await open("?source=files", opts);
    await r.page.getByTestId("file-input").setInputFiles(FIXTURE);
    await r.page.getByTestId("tiles").waitFor();
    return r;
  }
  return { browser, server, open, openReport, async close() { for (const c of contexts) await c.close().catch(() => {}); await browser.close(); await server.close(); } };
}
const tab = (page, name) => page.getByRole("tab", { name: new RegExp(`^${name}`) }).click();

module.exports = { start, skip, tab, FIXTURE, DEMO, DIST };
