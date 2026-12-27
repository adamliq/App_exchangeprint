// Targeted runs (DESIGN.md section 16): the grammar and the search against the vectors of the Python
// engine (tests/fixtures/target.json), and the collector against a mock splunkd. Whole reports are
// compared in tests/test_js_parity.py.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { RowCapError, SplunkSource } from "../src/ingest/collect.js";
import { SplunkClient } from "../src/ingest/rest.js";
import { csvCells, csvRecords, targetSearch } from "../src/ingest/spl.js";
import { CidrSet, normIp } from "../src/engine/config.js";
import { MESSAGES, Target, TargetError, parseTargets, splitItems } from "../src/engine/target.js";
import { buildBaseline, configFromDict, detectTarget } from "../src/engine/index.js";
import { canonical } from "../src/engine/jsonio.js";

const V = JSON.parse(readFileSync(new URL("../../../tests/fixtures/target.json", import.meta.url), "utf8"));

test("the vectors of the Python engine", () => {
  for (const [given, want] of V.split) assert.deepEqual(splitItems(given), want);
  for (const { items, ...want } of V.parse) assert.deepEqual(parseTargets(items), want, JSON.stringify(items));
  assert.deepEqual([...new Set(V.parse.flatMap((v) => v.errors.map((e) => e.code)))].sort(), Object.keys(MESSAGES).sort());
  for (const v of V.contains) {
    const t = new Target([v.cidr], [v.cidr]);
    assert.deepEqual([v.ips.map(([ip]) => [ip, t.contains(ip)]), v.nets.map(([n]) => [n, t.coversNet(n)]), t.allNets], [v.ips, v.nets, v.all_nets]);
  }
  for (const v of V.spl) assert.equal(targetSearch(v.cidrs), v.search);
  for (const bad of V.refused) assert.throws(() => targetSearch([bad]), /not a normalised range/, bad);
  assert.throws(() => targetSearch([]), /no range/);
});

test("a bad target is an error that names every item", () => {
  assert.throws(() => Target.parse("203.0.113.7, evil.example 10.0.0.0/8"), (e) => {
    assert.ok(e instanceof TargetError && e.name === "TargetError");
    assert.deepEqual(e.detail, { errors: [{ item: "evil.example", code: "chars" }, { item: "10.0.0.0/8", code: "too_broad" }] });
    return true;
  });
});

// --------------------------------------------------------------------------------- the collector

const T0 = Date.UTC(2026, 8, 1) / 1000, HOUR = 3600, DAY = 86400;
const HEADER = "received,time,org,messageid,traceid,sender,recipient,subject,status,fromip,toip,size";
const END = "~end" + ",".repeat(11);
const iso = (t) => new Date(t * 1000).toISOString().replace("Z", "");
const BAD = "203.0.113.77";
const row = (t, i, ip, time = t) => ({ time, ip, line: [iso(t), time, "contoso.onmicrosoft.com", `<${i}@mail.test>`, `trace-${i}`, "it@evil.example",
  `user${i % 7}@contoso.com`, "Reset your password", "Delivered", ip, BAD, "1234"].join(",") });

/** A splunkd that applies the cidrmatch clauses of a search; fail(kind, n) as in ingest.test.mjs */
function mock(rows, { fail = () => null, messages = [], finalizeOver = Infinity } = {}) {
  const calls = [], jobs = new Map(), count = {};
  const text = (search, a, b) => {
    const hit = rows.filter((e) => e.time >= a && e.time < b);
    if (search.includes("exchangeprint_census")) {
      const h = new Map();
      for (const e of hit) { const t = Math.floor(e.time / HOUR) * HOUR; h.set(t, (h.get(t) || 0) + 1); }
      return ["t,count", ...[...h].map(([t, n]) => `${t},${n}`), "~end,", ""].join("\n");
    }
    const set = new CidrSet([...search.matchAll(/cidrmatch\("([^"]*)"/g)].map((m) => m[1]));
    return [HEADER, ...hit.filter((e) => set.has(normIp(e.ip))).map((e) => e.line), END, ""].join("\n");
  };
  const json = (o) => new Response(JSON.stringify(o));
  const fetchImpl = async (url, { method = "GET", body = "" } = {}) => {
    const u = new URL(url, "http://splunk.test"), form = new URLSearchParams(body), search = form.get("search");
    const range = [Number(form.get("earliest_time")), Number(form.get("latest_time"))];
    calls.push({ method, search, range });
    if (u.pathname.endsWith("/jobs/export")) {
      const kind = search.includes("census") ? "census" : "rows", f = fail(kind, count[kind] = (count[kind] || 0) + 1);
      return typeof f === "number" ? new Response("{}", { status: f }) : new Response(f ?? text(search, ...range));
    }
    if (u.pathname.endsWith("/search/jobs") && method === "POST") {
      const sid = `sid${jobs.size}`;
      jobs.set(sid, { text: text(search, ...range), finalized: !search.includes("census") && range[1] - range[0] > finalizeOver });
      return json({ sid });
    }
    const [, sid, results] = /\/jobs\/([^/]+)(\/results)?$/.exec(u.pathname), job = jobs.get(sid);
    const [head, ...recs] = csvRecords(job.text);
    if (results) return new Response([head, ...recs.slice(Number(u.searchParams.get("offset"))).slice(0, Number(u.searchParams.get("count"))), ""].join("\n"));
    if (method === "DELETE") return json({});
    return json({ entry: [{ content: { dispatchState: "DONE", isDone: true, isFinalized: job.finalized, messages, resultCount: recs.length } }] });
  };
  const warnings = [];
  const client = new SplunkClient({ csrf: "tok", app: "exchangeprint", fetchImpl, pageSize: 40, backoffMs: 1, pollMs: 1 });
  return { calls, warnings, source: (opts = {}) => new SplunkSource(client, { warn: (w) => warnings.push(w), backoffMs: 1, ...opts }) };
}
/** 90 days with a message an hour, every 50th from BAD */
const quarter = Array.from({ length: 90 * 24 }, (_, i) => row(T0 + i * HOUR, i, i % 50 ? `198.51.100.${i % 200}` : BAD));
const ids = (chunks) => chunks.flatMap((c) => csvRecords(c).slice(1)).map((r) => csvCells(r)[4]);
const isRows = (c) => c.search && !c.search.includes("census");
const target = [`${BAD}/32`];

test("90 days of one address: weeks as slices, only its rows, no complaint about the count", async () => {
  const m = mock(quarter);
  const { chunks, ingest } = await m.source().collect({ earliest: T0, latest: T0 + 90 * DAY, target });
  assert.deepEqual(ids(chunks), quarter.filter((e) => e.ip === BAD).map((_, k) => `trace-${50 * k}`));
  assert.deepEqual(ingest, { source: "splunk", window: [T0, T0 + 90 * DAY], events: 2160, rows: 44, outside: 0, slices: 13, retries: 0, mode: "export",
    target, prefilter: true });
  const searched = m.calls.filter(isRows);
  assert.ok(searched.every((c) => c.search === `search ${targetSearch(target)}`));
  const ranges = searched.map((c) => c.range).sort((a, b) => a[0] - b[0]);
  assert.deepEqual([ranges[0][0], ranges.at(-1)[1]], [T0 - DAY, T0 + 91 * DAY]);
  ranges.slice(1).forEach((r, i) => assert.equal(r[0], ranges[i][1]));
  assert.deepEqual(m.warnings, []);
});

test("no more events in a slice than allowed; without index terms the slices of a full run", async () => {
  const m = mock(quarter), plan = (opts, t = target) => m.source(opts).plan({ earliest: T0, latest: T0 + 90 * DAY, cap: 5, target: t });
  const a = await plan({ targetEvents: 48 });
  assert.deepEqual([a.slices.length, a.over, a.prefilter, a.events, a.target], [45, false, true, 2160, target]);
  const b = await plan({ dayRows: 23 }, ["::/48"]);
  assert.deepEqual([b.slices.length, b.prefilter, b.over], [90 * 24, false, false]);
});

test("the cap is on the rows that arrive", async () => {
  await assert.rejects(mock(quarter).source({ concurrency: 1 }).collect({ earliest: T0, latest: T0 + 90 * DAY, cap: 20, target }), (e) => {
    assert.ok(e instanceof RowCapError && e.name === "RowCapError" && /More than 20 rows came from this source address/.test(e.message));
    assert.deepEqual([e.detail.over, e.detail.rows, e.detail.choices], [true, 21, { newest: null, cap: 40 }]);
    return true;
  });
  assert.equal((await mock(quarter).source().collect({ earliest: T0, latest: T0 + 90 * DAY, cap: 44, target })).ingest.rows, 44);
});

test("cut-off results, missing events, jobs that end early and a cancel are treated as in a full run", async () => {
  const range = { earliest: T0, latest: T0 + 30 * DAY, target }, want = Array.from({ length: 15 }, (_, k) => `trace-${50 * k}`);
  const cut = mock(quarter, { fail: (k, n) => (k === "rows" && n === 1 ? `${HEADER}\n${quarter[0].line}\n` : null) });
  const once = await cut.source().collect(range);
  assert.deepEqual([ids(once.chunks), once.ingest.retries], [want, 1]);
  await assert.rejects(mock(quarter, { fail: (k) => (k === "rows" ? `${HEADER}\n` : null) }).source({ tries: 2 }).collect(range), /could not be fetched whole after 2 tries/);
  const early = mock(quarter, { fail: () => 403, finalizeOver: 4 * DAY });
  assert.deepEqual(ids((await early.source().collect(range)).chunks), want);
  await assert.rejects(mock(quarter, { fail: () => 403, messages: [{ type: "ERROR", text: "Search results might be incomplete" }] }).source().collect(range), /might be incomplete/);
  const ctl = new AbortController();
  await assert.rejects(mock(quarter).source().collect(range, { signal: ctl.signal, onProgress: (p) => { if (p.stage === "fetch") ctl.abort(); } }), { name: "AbortError" });
});

test("an address without mail is no error of the fetch, an empty window is; rows filed hours away are found", async () => {
  const range = { earliest: T0, latest: T0 + 30 * DAY, target: ["192.88.99.1/32"] };
  const none = await mock(quarter).source().collect(range);
  assert.deepEqual([none.chunks, none.ingest.rows, none.ingest.events], [[], 0, 720]);
  await assert.rejects(mock([]).source().collect(range), /No message trace events in this window/);
  const late = mock([...quarter, row(T0 + 60, 9001, BAD, T0 - 9 * HOUR), row(T0 - 60, 9002, BAD, T0 + 60)]);
  const got = await late.source().collect({ ...range, target });
  assert.ok(ids(got.chunks).includes("trace-9001") && !ids(got.chunks).includes("trace-9002"));
  assert.deepEqual([got.ingest.outside, late.warnings], [1, []]);
});

test("fetched rows give the report of the whole export", async () => {
  const cfg = configFromDict({ own_domains: ["contoso.com"] });
  const csv = (rows) => [HEADER, ...rows.map((e) => e.line), END, ""].join("\n");
  const state = buildBaseline([csv(quarter.filter((e) => e.ip !== BAD).slice(0, 400))], cfg);
  const window = [T0 + 20 * DAY, T0 + 80 * DAY + 0.5];
  const { chunks, ingest } = await mock(quarter).source().collect({ earliest: window[0], latest: window[1], target });
  const asked = `${BAD}:25`;
  for (const opts of [{ state }, { config: cfg }]) {
    const a = detectTarget(chunks, Target.parse(asked, ingest.window, true), opts), b = detectTarget([csv(quarter)], Target.parse(asked, window), opts);
    const [x, y] = [a.target.input, b.target.input];
    delete a.target.input; delete b.target.input;
    assert.equal(canonical(a), canonical(b));
    assert.deepEqual([x.filtered_by, x.no_ip, x.records, y.filtered_by, y.no_ip, y.records, y.outside], ["splunk", null, null, "engine", 0, 1412, 719]);
    assert.deepEqual([a.target.window, a.rows, a.target.baseline], [{ start: "2026-09-21T00:00:00Z", end: "2026-11-20T00:00:00Z" }, 29, opts.state ? "used" : "none"]);
  }
  assert.throws(() => detectTarget([], Target.parse(asked, window, true), { state }), (e) => e.name === "NoTargetMail" && e.detail.input.no_ip === null
    && /in the window 2026-09-21T00:00:00Z to 2026-11-20T00:00:00Z\. Mail that the trace records without a source address/.test(e.message));
});
