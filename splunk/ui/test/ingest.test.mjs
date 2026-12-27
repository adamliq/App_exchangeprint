// src/ingest: the REST client, the searches' CSV, slices, the row cap, retries and files, against
// a mock splunkd.
import test from "node:test";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";

import { SplunkClient } from "../src/ingest/rest.js";
import { csvCells, csvObjects, csvRecords, CsvRecords, epochOf, parseCensus } from "../src/ingest/spl.js";
import { planSlices, SplunkSource, RowCapError } from "../src/ingest/collect.js";
import { chunkText, classify, filesToChunks, gunzip, gzip, inspectFile, readText } from "../src/ingest/files.js";
import { iterRecords } from "../src/engine/parser.js";
import { DemoSource, sha256Hex } from "../src/ingest/demo.js";

const T0 = Date.UTC(2025, 11, 14) / 1000, HOUR = 3600, DAY = 86400;
const HEADER = "received,time,org,messageid,traceid,sender,recipient,subject,status,fromip,toip,size";
const iso = (t) => new Date(t * 1000).toISOString().replace("Z", "");
const q = (s) => (/[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
const row = (t, i, subject = "Weekly report", time = t) => [iso(t), time, "contoso.onmicrosoft.com", `<${i}@contoso.com>`, `trace-${i}`,
  "alice@contoso.com", "bob@fabrikam.example", subject, "Delivered", "", "null", "1234"].map((x) => q(String(x))).join(",");
const END = "~end" + ",".repeat(11);

/**
 * A mock splunkd holding `events` [{time, line}]. fail(kind, n) may return a status or a body for the
 * n-th request of a kind ("export", "census") or null; messages are what every finished job says.
 */
function mock(events, { fail = () => null, finalizeOver = Infinity, messages = [], lose = () => false } = {}) {
  const calls = [], jobs = new Map(), count = {};
  const text = (search, a, b) => {
    const census = search.includes("exchangeprint_census"), hit = events.filter((e) => e.time >= a && e.time < b && (census || !lose(e)));
    if (census) {
      const h = new Map();
      for (const e of hit) { const t = Math.floor(e.time / HOUR) * HOUR; h.set(t, (h.get(t) || 0) + 1); }
      return ["t,count", ...[...h].map(([t, n]) => `${t},${n}`), "~end,", ""].join("\n");
    }
    return [HEADER, ...hit.map((e) => e.line), END, ""].join("\n");
  };
  const json = (o) => new Response(JSON.stringify(o));
  const fetchImpl = async (url, { method = "GET", body = "", headers } = {}) => {
    const u = new URL(url, "http://splunk.test"), form = new URLSearchParams(body);
    const range = [Number(form.get("earliest_time")), Number(form.get("latest_time"))];
    calls.push({ method, path: u.pathname, search: form.get("search"), range, headers });
    if (u.pathname.endsWith("/timeparser")) return json(Object.fromEntries(u.searchParams.getAll("time").map((t) => [t, String(t === "now" ? T0 + DAY : T0)])));
    if (u.pathname.endsWith("/jobs/export")) {
      const rows = !form.get("search").includes("census");
      const kind = rows ? "export" : "census", f = fail(kind, count[kind] = (count[kind] || 0) + 1);
      if (typeof f === "number") return new Response("{}", { status: f });
      const t = f ?? text(form.get("search"), ...range);
      const bytes = new TextEncoder().encode(t);
      return new Response(new ReadableStream({ start(c) { for (let i = 0; i < bytes.length; i += 777) c.enqueue(bytes.slice(i, i + 777)); c.close(); } }));
    }
    if (u.pathname.endsWith("/search/jobs") && method === "POST") {
      const sid = `sid${jobs.size}`;
      jobs.set(sid, { text: text(form.get("search"), ...range), finalized: form.get("search").includes("rows") && range[1] - range[0] > finalizeOver });
      return json({ sid });
    }
    const [, sid, results] = /\/jobs\/([^/]+)(\/results)?$/.exec(u.pathname);
    const job = jobs.get(sid);
    const [head, ...recs] = csvRecords(job.text);
    if (results) {
      const o = Number(u.searchParams.get("offset")), n = Number(u.searchParams.get("count"));
      return new Response([head, ...recs.slice(o, o + n), ""].join("\n"));
    }
    if (method === "DELETE") { job.deleted = true; return json({}); }
    return json({ entry: [{ content: { dispatchState: "DONE", isDone: true, isFinalized: job.finalized, messages, resultCount: recs.length } }] });
  };
  return { calls, jobs, client: new SplunkClient({ csrf: "tok", app: "exchangeprint", fetchImpl, pageSize: 40, backoffMs: 1, pollMs: 1 }) };
}
const events = (n, step, subject) => Array.from({ length: n }, (_, i) => ({ time: T0 + i * step, line: row(T0 + i * step, i, subject?.(i)) }));
const source = (m, opts = {}) => {
  const warnings = [];
  return { warnings, src: new SplunkSource(m.client, { warn: (w) => warnings.push(w), backoffMs: 1, ...opts }) };
};
const lines = (chunks) => chunks.flatMap((c) => csvRecords(c).slice(1));

test("CSV: quotes, commas and line breaks inside a subject, in pieces of any size", () => {
  const nasty = 'RE: "urgent", pay\r\nnow, "~end"\n~end,x';
  const text = [HEADER, row(T0, 1, nasty), row(T0, 2, ""), ""].join("\r\n");
  for (const size of [1, 2, 7, 1000]) {
    const r = new CsvRecords(), out = [];
    for (let i = 0; i < text.length; i += size) out.push(...r.push(text.slice(i, i + size)));
    out.push(...r.end());
    assert.equal(out.length, 3, `pieces of ${size}`);
    assert.equal(csvCells(out[1])[7], nasty);
    assert.equal(csvCells(out[2]).length, 12);
  }
  assert.deepEqual(csvCells('a,"",b"c,', 3), ["a", "", 'b"c']);
  assert.deepEqual(csvObjects("t,count\n1,2"), [{ t: "1", count: "2" }]);
  assert.deepEqual(csvObjects(""), []);
});

test("times: no zone is UTC, 0 to 7 decimals, offsets, epochs", () => {
  assert.equal(epochOf("2025-12-14T00:00:00"), T0);
  assert.equal(epochOf("2025-12-14T00:00:00.5000000Z"), T0 + 0.5);
  assert.equal(epochOf("2025-12-14T01:00:00+01:00"), T0);
  assert.equal(epochOf("2025-12-14 00:00:00.000 GMT"), T0);
  assert.equal(epochOf(String(T0)), T0);
  assert.ok(Number.isNaN(epochOf("")) && Number.isNaN(epochOf("yesterday")));
  assert.deepEqual(parseCensus(`t,count\n${T0 + HOUR},3\n${T0},2\n${T0 + HOUR},1\n${T0 + 2 * HOUR},0\n~end,\n`), [[T0, 2], [T0 + HOUR, 4]]);
  for (const cut of ["", "t,count\n", `t,count\n${T0},2\n`]) assert.equal(parseCensus(cut), null, "no last row: not whole");
});

test("slices: whole days, hours on a busy day, no gap or overlap, padded only at the ends", () => {
  const census = [[T0 + HOUR, 10], [T0 + DAY, 250_000], [T0 + 2 * DAY, 5]];
  const p = planSlices(census, { earliest: T0 + 1800, latest: T0 + 2 * DAY + 7200 });
  assert.equal(p.events, 250_015);
  assert.equal(p.slices.length, 1 + 24 + 1);
  assert.equal(p.slices[0].earliest, T0 + 1800 - 3600);
  assert.equal(p.slices.at(-1).latest, T0 + 2 * DAY + 7200 + 3600);
  for (let i = 1; i < p.slices.length; i++) assert.equal(p.slices[i].earliest, p.slices[i - 1].latest);
  assert.deepEqual([0, 2, -1].map((i) => p.slices.at(i).counted.events), [10, 0, 5]);
  // hours counted in a time zone at half past: one across midnight belongs to neither day for sure
  const half = planSlices([[T0 + DAY - 5400, 3], [T0 + DAY - 1800, 7], [T0 + DAY + 1800, 2]], { earliest: T0, latest: T0 + 2 * DAY });
  assert.deepEqual(half.slices.map((s) => s.counted.events), [3, 2]);
  assert.throws(() => planSlices([], { earliest: 5, latest: 5 }), /window is empty/);
});

test("the row cap: refused before fetching, with the choices", async () => {
  const m = mock(events(240, 360));                           // 10 an hour for a day
  const { src } = source(m);
  await assert.rejects(src.collect({ earliest: T0, latest: T0 + DAY, cap: 95 }), (e) => {
    assert.ok(e instanceof RowCapError);
    assert.deepEqual(e.detail.choices, { newest: { earliest: T0 + 15 * HOUR, latest: T0 + DAY, events: 90 }, cap: 100_000 });
    return true;
  });
  assert.ok(m.calls.every((c) => !c.search?.includes("exchangeprint_rows")), "no rows were fetched");
});

test("collect: every row once, each chunk with its header, macros only, CSRF and app namespace", async () => {
  const subject = (i) => (i % 3 ? `Invoice ${i}, "final"\nplease read` : "~end");
  const m = mock(events(300, 900, subject));                  // a little over three days
  const { src, warnings } = source(m, { chunkChars: 4000 });
  const seen = [];
  const { chunks, ingest } = await src.collect({ earliest: T0, latest: T0 + 3 * DAY }, { onProgress: (p) => seen.push(p) });
  const got = lines(chunks);
  assert.equal(got.length, 288);
  assert.equal(new Set(got.map((r) => csvCells(r)[4])).size, 288);
  assert.ok(chunks.length > 3 && chunks.every((c) => c.startsWith(HEADER + "\n") && c.endsWith("\n")));
  assert.deepEqual(got.map((r) => csvCells(r)[7]).slice(0, 2), ["~end", 'Invoice 1, "final"\nplease read']);
  assert.deepEqual(ingest, { source: "splunk", window: [T0, T0 + 3 * DAY], events: 288, rows: 288, outside: 4, slices: 3, retries: 0, mode: "export" });
  const rows = m.calls.filter((c) => c.search?.includes("exchangeprint_rows"));
  assert.ok(rows.every((c) => c.search === "search `exchangeprint_rows`" && c.path.includes("/servicesNS/-/exchangeprint/")));
  assert.ok(m.calls.every((c) => c.headers["X-Splunk-Form-Key"] === "tok"));
  assert.deepEqual(seen.at(-1), { stage: "fetch", done: 3, total: 3, rows: 288 });
  assert.deepEqual(warnings, []);
});

test("rows are kept by Received, not by _time; a row without a readable time is kept for the engine to count", async () => {
  const at = (received, time, i) => ({ time, line: row(received, i, "x", time) });
  const m = mock([at(T0 + 10, T0 - 1800, 1), at(T0 - 10, T0 + 1800, 2), at(T0 + DAY - 1, T0 + DAY + 600, 3), at(T0 + DAY, T0 + DAY - 5, 4),
    at(T0 + 40, T0 + 23 * HOUR, 5), { time: T0 + 50, line: `not a time,,,,trace-6${",".repeat(7)}` }]);
  const { chunks, ingest } = await source(m).src.collect({ earliest: T0, latest: T0 + DAY });
  assert.deepEqual(lines(chunks).map((r) => csvCells(r)[4]).sort(), ["trace-1", "trace-3", "trace-5", "trace-6"]);
  assert.equal(ingest.outside, 2);
});

test("a slice without the sentinel is fetched again and its partial rows are not used", async () => {
  const m = mock(events(20, 60), { fail: (k, n) => (k === "export" && n === 1 ? [HEADER, row(T0, 0), ""].join("\n") : null) });
  const { chunks, ingest } = await source(m).src.collect({ earliest: T0, latest: T0 + DAY });
  assert.equal(lines(chunks).length, 20);
  assert.equal(ingest.retries, 1);
});

test("a slice that never arrives whole fails the request", async () => {
  // exports are cut short, and the rows macro has lost its sentinel, so jobs do not help either
  const m = mock(events(20, 60), { fail: (k) => (k === "export" ? [HEADER, row(T0, 0), ""].join("\n") : null) });
  const { src, warnings } = source(m, { tries: 2 });
  await assert.rejects(src.collect({ earliest: T0, latest: T0 + DAY }), /could not be fetched whole after 2 tries.*Nothing was analysed/);
  assert.equal(warnings.length, 1);
});

test("export blocked: search jobs, paged and deleted", async () => {
  const m = mock(events(200, 60), { fail: () => 403 });
  const { src, warnings } = source(m);
  const { chunks, ingest } = await src.collect({ earliest: T0, latest: T0 + DAY });
  assert.equal(lines(chunks).length, 200);
  assert.equal(ingest.mode, "job");
  assert.match(warnings[0], /using search jobs/);
  assert.ok([...m.jobs.values()].every((j) => j.deleted));
});

test("a job that Splunk ends early is cut in half", async () => {
  const m = mock(events(200, 300), { fail: () => 403, finalizeOver: 30_000 });
  const { chunks } = await source(m).src.collect({ earliest: T0, latest: T0 + DAY });
  const ids = lines(chunks).map((r) => csvCells(r)[4]);
  assert.equal(ids.length, 200);
  assert.equal(new Set(ids).size, 200);
});

test("server errors are retried; wrong columns, an empty window and a cancel are clear errors", async () => {
  const m = mock(events(20, 60), { fail: (_, n) => (n < 3 ? 503 : null) });
  assert.equal(lines((await source(m).src.collect({ earliest: T0, latest: T0 + DAY })).chunks).length, 20);
  const bad = mock(events(20, 60), { fail: (k) => (k === "export" ? "a,b\n1,2\n" : null) });
  await assert.rejects(source(bad).src.collect({ earliest: T0, latest: T0 + DAY }), /check the macro exchangeprint_rows/);
  await assert.rejects(source(mock([])).src.collect({ earliest: T0, latest: T0 + DAY }), /No message trace events/);
  await assert.rejects(source(mock([])).src.collect({ earliest: T0 }), /Choose a start and an end/);
  const ctl = new AbortController();
  await assert.rejects(source(mock(events(20, 60))).src.collect({ earliest: T0, latest: T0 + DAY },
    { signal: ctl.signal, onProgress: (p) => { if (p.stage === "fetch") ctl.abort(); } }), { name: "AbortError" });
});

// a search that lost events without failing -------------------------------------------------

test("a finished job that says events are missing is not taken for whole", async () => {
  for (const text of ["Search results might be incomplete: the search process on peer idx3 ended prematurely.", "Unable to distribute to peer named idx3"]) {
    const m = mock(events(200, 60), { fail: () => 403, messages: [{ type: "ERROR", text }] });
    await assert.rejects(source(m).src.collect({ earliest: T0, latest: T0 + DAY }), (e) => e.message.includes(text) && /after 3 tries.*Nothing was analysed/.test(e.message));
    assert.ok([...m.jobs.values()].every((j) => j.deleted));
  }
});

test("what a job says that does not touch the rows is passed on once", async () => {
  const text = "Could not load lookup=LOOKUP-dns", m = mock(events(300, 900), { fail: () => 403, messages: [{ type: "ERROR", text }, { type: "INFO", text: "hello" }] });
  const { src, warnings } = source(m);
  assert.equal(lines((await src.collect({ earliest: T0, latest: T0 + 3 * DAY })).chunks).length, 288);
  assert.deepEqual(warnings.slice(1), [`ERROR: ${text}`]);
});

test("fewer rows than the census counted: fetched again, then refused", async () => {
  const short = [HEADER, ...events(50, 60).map((e) => e.line), END, ""].join("\n");
  const once = source(mock(events(200, 60), { fail: (k, n) => (k === "export" && n === 1 ? short : null) }));
  const { ingest } = await once.src.collect({ earliest: T0, latest: T0 + DAY });
  assert.deepEqual([ingest.rows, ingest.retries, once.warnings], [200, 1, []]);
  const m = mock(events(200, 60), { lose: (e) => e.time % 180 === 0 });
  await assert.rejects(source(m).src.collect({ earliest: T0, latest: T0 + DAY }), /only 133 of the 200 events that Splunk counted arrived/);
  // rows of the padding do not stand in for lost ones
  const early = Array.from({ length: 30 }, (_, i) => ({ time: T0 - 60 * (i + 1), line: row(T0 - 60 * (i + 1), 1000 + i) }));
  await assert.rejects(source(mock([...early, ...events(200, 60)], { lose: (e) => e.time === T0 })).src.collect({ earliest: T0, latest: T0 + DAY }), /only 199 of the 200/);
  // nor does a search that is cut in half
  await assert.rejects(source(mock(events(200, 300), { fail: () => 403, finalizeOver: 30_000, lose: (e) => e.time === T0 + 300 })).src.collect({ earliest: T0, latest: T0 + DAY }), /only 199 of the 200/);
});

test("a count that does not arrive whole is no empty window", async () => {
  const cut = (n) => (k, i) => (k === "census" && i <= n ? "" : null);
  const m = mock(events(200, 60), { fail: cut(1) });
  assert.equal((await source(m).src.collect({ earliest: T0, latest: T0 + DAY })).ingest.rows, 200);
  const jobs = source(mock(events(200, 60), { fail: cut(9) }));                      // after two cut exports, a job
  assert.deepEqual([(await jobs.src.collect({ earliest: T0, latest: T0 + DAY })).ingest.mode, jobs.warnings.length], ["job", 1]);
  await assert.rejects(source(mock(events(200, 60), { fail: cut(9) }), { tries: 2 }).src.plan({ earliest: T0, latest: T0 + DAY }), /The count of the events in this window could not be fetched whole after 2 tries/);
});

test("_time far from Received: the ends are read further, and what that cannot cover is said", async () => {
  for (const hours of [0.5, 2, 5, -5, 10, -24, 30]) {
    const minutes = Array.from({ length: 5 * 1440 }, (_, i) => T0 - 2 * DAY + i * 60);
    const m = mock(minutes.map((t, i) => ({ time: t + hours * HOUR, line: row(t, i, "x", t + hours * HOUR) })));
    const { src, warnings } = source(m), { chunks, ingest } = await src.collect({ earliest: T0, latest: T0 + DAY });
    const ids = lines(chunks).map((r) => csvCells(r)[4]);
    assert.equal(new Set(ids).size, ids.length, `${hours} h: no row twice`);
    if (Math.abs(hours) <= 24) assert.deepEqual([ids.length, warnings], [1440, []], `${hours} h`);
    else {
      assert.ok(ids.length < 1440);
      assert.match(warnings[0], /up to 30\.0 h from the time they were received.*24\.0 h beyond each end.*may be missing/);
    }
    assert.equal(ingest.rows, ids.length);
  }
  // one wrong date is no reason to read two more days
  const m = mock([...events(20, 60), { time: T0 + 5, line: row(T0 - 9000 * DAY, 99, "x", T0 + 5) }]);
  assert.equal((await source(m).src.collect({ earliest: T0, latest: T0 + DAY })).ingest.slices, 1);
});

test("Splunk time modifiers are resolved by Splunk", async () => {
  const p = await source(mock(events(5, 60))).src.plan({ earliest: "-1d@d", latest: "now" });
  assert.deepEqual([p.window, p.events, p.over], [[T0, T0 + DAY], 5, false]);
});

test("the REST client refuses another origin", () => {
  assert.throws(() => new SplunkClient({ splunkdPath: "https://elsewhere.example/x" }), /same-origin/);
  assert.throws(() => new SplunkClient({ splunkdPath: "//elsewhere.example/x" }), /same-origin/);
});

// ------------------------------------------------------------------------------------- files

const REC = { MessageTraceId: "t1", Received: "2025-12-20T14:22:18.421567", SenderAddress: "a@contoso.com", RecipientAddress: "b@fabrikam.example", Subject: "x\ny", Status: "Delivered" };
const bytes = (s) => new TextEncoder().encode(s);

test("classify: every kind of file the user may drop", () => {
  const line = JSON.stringify(REC);
  const k = (t) => { const { kind, format } = classify(t); return format ? `${kind} ${format}` : kind; };
  assert.equal(k(`${line}\n${line}\n`), "events ndjson");
  assert.equal(k(`{"preview":false,"result":${line}}\n{"lastrow":true,"result":${line}}\n`), "events ndjson");
  assert.equal(k(line), "events json");
  assert.equal(k(JSON.stringify(REC, null, 2)), "events json");
  assert.equal(k(`[${line},\n${line}]`), "events json");
  assert.equal(k(`{"value":[${line}]}`), "events json");
  assert.equal(k(`\n${HEADER}\n`), "events csv");
  assert.equal(k('"Received","SenderAddress","RecipientAddress"\n'), "events csv");
  assert.equal(k("_time,_raw\n"), "events csv");
  assert.equal(k('{"config":{},"exchangeprint_state":1}\n'), "state");
  assert.equal(k('{"anomalies":[],"exchangeprint":"0.1.0"}'), "report");
  for (const t of ["", "hello", "a,b\n1,2", "{broken"]) assert.equal(k(t), "unknown", t);
  // a subject cannot turn events into another kind
  assert.equal(k(`${JSON.stringify({ ...REC, Subject: '"exchangeprint_state":1' })}\n${line}`), "events ndjson");
});

test("gzip, several members, byte order marks, damaged files", async () => {
  assert.equal(await readText(gzipSync("one")), "one");
  assert.equal(await readText(await gzip("d\u00e9j\u00e0")), "d\u00e9j\u00e0");
  assert.equal(await readText(Buffer.concat([gzipSync("one\n"), gzipSync("two\n"), gzipSync("three\n")])), "one\ntwo\nthree\n");
  assert.equal(await readText(bytes("\ufeffa,b")), "a,b");
  assert.equal(await readText(new Uint8Array([0xff, 0xfe, 0x61, 0, 0x62, 0])), "ab");
  await assert.rejects(readText(gzipSync("x".repeat(1000)).subarray(0, 20)), /not a complete gzip file/);
});

test("chunks are self-contained and lose nothing", () => {
  const nd = Array.from({ length: 50 }, (_, i) => JSON.stringify({ ...REC, MessageTraceId: `t${i}` })).join("\n");
  const a = chunkText(nd, "ndjson", 500);
  assert.ok(a.length > 5);
  assert.equal(a.join(""), nd);
  for (const c of a) for (const l of c.trim().split("\n")) JSON.parse(l);
  const csv = [HEADER, ...Array.from({ length: 50 }, (_, i) => row(T0 + i, i, 'a, "b"\nc'))].join("\n");
  const b = chunkText(csv, "csv", 700);
  assert.ok(b.length > 5 && b.every((c) => c.startsWith(HEADER)));
  assert.deepEqual(lines(b), csvRecords(csv).slice(1));
});

test("filesToChunks names the file that does not fit; inspectFile returns a report", async () => {
  const f = (name, s) => ({ name, data: bytes(s).buffer });
  const r = await filesToChunks([f("a.csv", `${HEADER}\n${row(T0, 1)}\n`), f("b.json", JSON.stringify(REC))]);
  assert.equal(r.chunks.length, 2);
  assert.deepEqual(r.ingest, { source: "files", files: ["a.csv", "b.json"] });
  await assert.rejects(filesToChunks([f("s.json", '{"exchangeprint_state":1}')]), /s\.json is a saved baseline/);
  await assert.rejects(filesToChunks([f("n.txt", "hi")]), /n\.txt is not a message trace export/);
  await assert.rejects(filesToChunks([]), /at least one file/);
  const i = await inspectFile("r.json.gz", gzipSync('{"anomalies":[],"exchangeprint":"0.1.0"}'));
  assert.deepEqual([i.kind, i.json.anomalies], ["report", []]);
});

test("the demo source checks each file against the manifest", async () => {
  const files = { "baseline.jsonl.gz": gzipSync(JSON.stringify(REC) + "\n"), "config.json": bytes('{"own_domains":["contoso.com"]}') };
  const sha = await sha256Hex(files["baseline.jsonl.gz"]);
  const man = { config: "config.json", baseline: ["baseline.jsonl.gz"], live: ["bad.jsonl"], files: { "baseline.jsonl.gz": { sha256: sha }, "bad.jsonl": { sha256: "0" } } };
  files["manifest.json"] = bytes(JSON.stringify(man));
  files["bad.jsonl"] = bytes("{}\n");
  const demo = new DemoSource({ base: "/demo/data", fetchImpl: async (u) => { const b = files[u.replace("/demo/data/", "")]; return b ? new Response(b) : new Response("", { status: 404 }); } });
  assert.deepEqual(await demo.config(), { own_domains: ["contoso.com"] });
  const r = await demo.collect("baseline");
  assert.deepEqual([r.chunks, r.ingest.source], [[JSON.stringify(REC) + "\n"], "demo"]);
  await assert.rejects(demo.collect("live"), /sha-256 differs/);
  await assert.rejects(demo.bytes("../x"), /bad demo file name/);
  assert.throws(() => new DemoSource({ base: "https://elsewhere.example/" }), /relative/);
});
test("a file that unpacks past the limit stops there with a clear message", async (t) => {
  const bomb = await gzip("x".repeat(40 << 20));               // 40 MB from about 40 KB
  assert.ok(bomb.length < 1 << 20);
  let seen = 0, cancelled = false;
  const Real = globalThis.DecompressionStream;
  globalThis.DecompressionStream = class {
    constructor(f) {
      const d = new Real(f), r = d.readable.getReader();
      this.writable = d.writable;
      this.readable = new ReadableStream({
        async pull(c) { const { done, value } = await r.read(); if (done) c.close(); else { seen += value.length; c.enqueue(value); } },
        cancel(e) { cancelled = true; return r.cancel(e).catch(() => {}); },
      });
    }
  };
  t.after(() => { globalThis.DecompressionStream = Real; });
  await assert.rejects(gunzip(bomb, 1 << 20), /unpacks to more than 1 MB, the most this page can read; split it/);
  assert.ok(cancelled, "the stream was cancelled");
  assert.ok(seen < 4 << 20, `read ${seen} bytes`);
  await assert.rejects(filesToChunks([{ name: "big.json.gz", data: bomb }], { limit: 1 << 20 }), /^Error: big\.json\.gz: the file unpacks to more than 1 MB/);
});
test("the limit counts all gzip members together", async () => {
  const one = await gzip("y".repeat(700 << 10)), two = new Uint8Array(one.length * 2);
  two.set(one); two.set(one, one.length);
  assert.equal((await gunzip(two, 2 << 20)).length, 1400 << 10);
  await assert.rejects(gunzip(two, 1 << 20), /more than 1 MB/);
});
test("NDJSON with a damaged first line is read on, as the command line does", async () => {
  const row = (i) => JSON.stringify({ MessageTraceId: `m${i}`, Received: "2026-03-10T08:00:00", SenderAddress: "a@fabrikam.example", RecipientAddress: `r${i}@contoso.example`, Status: "Delivered", Size: 10 });
  const good = Array.from({ length: 50 }, (_, i) => row(i));
  const count = (chunks) => { const st = {}; let n = 0; for (const c of chunks) n += [...iterRecords(c, st)].length; return [n, st.bad_json ?? 0]; };
  for (const bad of ['{"MessageTraceId": "bro', '{"a":1}}', "{oops"]) {
    const text = [bad, ...good].join("\n");
    assert.deepEqual(classify(text), { kind: "events", format: "ndjson" }, bad);
    const { chunks } = await filesToChunks([{ name: "t.jsonl", data: new TextEncoder().encode(text) }]);
    assert.deepEqual(count(chunks), [50, 1], bad);
  }
  // a damaged line at any chunk border costs only itself
  for (const at of [1, 7, 20, 49]) {
    const lines = [...good]; lines.splice(at, 0, '{"MessageTraceId": "bro');
    for (const size of [1, 150, 400, 1000]) assert.deepEqual(count(chunkText(lines.join("\n"), "ndjson", size)), [50, 1], `${at}/${size}`);
  }
  // but a broken document is not taken for events
  for (const t of ['{"a": [\n{"b":1},\n{"c":2}', "{broken\nnot json", '{\n"a": 1,\n"b": }']) assert.equal(classify(t).kind, "unknown", t);
});
