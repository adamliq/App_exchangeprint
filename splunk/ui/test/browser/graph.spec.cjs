// The graph view: drawn from the engine's layout, scopes, the same links as a table.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { start, skip, tab } = require("./_pw.cjs");

describe("graph", { skip }, () => {
  let s;
  before(async () => { s = await start({ mock: true }); });
  after(async () => { await s.close(); });
  const status = (page) => page.getByTestId("graph-status").innerText();

  test("draws on a canvas and follows the scope", async () => {
    const { page, errors } = await s.openReport();
    await tab(page, "Graph");
    await page.locator(".ep-graph canvas").first().waitFor();
    const all = await status(page);
    assert.match(all, /^\d+ nodes, \d+ links/);
    await page.getByRole("button", { name: "One campaign" }).click();
    await page.getByLabel("Choose the campaign").selectOption("K0002");
    assert.notEqual(await status(page), all);
    await page.locator(".ep-graph canvas").first().waitFor();
    assert.deepEqual(errors, []);
  });

  test("the table holds the same links and opens an entity", async () => {
    const { page } = await s.openReport();
    await tab(page, "Graph");
    await page.getByRole("button", { name: "One cluster" }).click();
    const links = Number(/(\d+) links/.exec(await status(page))[1]);
    await page.getByRole("button", { name: "Table", exact: true }).click();
    assert.equal(Number(await page.getByRole("grid").getAttribute("aria-rowcount")), links + 1);
    await page.getByRole("gridcell", { name: /^snd:info@/ }).first().click();
    await page.getByTestId("lookup-summary").waitFor();
  });

  test("a session leads to its own graph", async () => {
    const { page } = await s.openReport();
    await tab(page, "Anomalies");
    await page.locator(".ep-vt-row").first().click();
    await page.getByRole("button", { name: "Show in graph" }).click();
    assert.match(await page.getByLabel("Choose the entity").inputValue(), /^(snd|dom|net|rcp):/);
  });

  test("forced colours start with the table", async () => {
    const { page } = await s.openReport({ options: { forcedColors: "active" } });
    await tab(page, "Graph");
    await page.getByRole("grid").waitFor();
    assert.equal(await page.locator(".ep-graph").count(), 0);
  });
});
