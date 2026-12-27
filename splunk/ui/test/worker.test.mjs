// src/worker/host.js: the RPC methods, their order, cancelling, and what is kept, with a fake
// engine; and the page's client on the page-thread path.
import test from "node:test";
import assert from "node:assert/strict";
import { gunzipSync } from "node:zlib";
import { EngineHost, METHODS, serve } from "../src/worker/host.js";
import * as seam from "../src/worker/engine.js";
import { EngineClient } from "../src/app/engine-client.js";
import { Api } from "../src/ui/model/api.js";

const events = (n) => Array.from({ length: n }, (_, i) => JSON.stringify({ MessageTraceId: `t${i}`, RecipientAddress: "a@contoso.com" })).join("\n") + "\n";
const file = (name, text) => ({ name, data: new TextEncoder().encode(text).buffer });

/** An engine whose state is a value counting the rows it has learned. */
function fakeEngine({ slow = 0 } = {}) {
  const rows = (chunks) => chunks.join("").trim().split("\n").length;
  const wait = () => new Promise((r) => setTimeout(r, slow));
  const toText = (s) => JSON.stringify({ exchangeprint_state: 1, ...s });
  const fromText = (t) => {
    const { exchangeprint_state: v, ...s } = JSON.parse(t);
    if (v !== 1) throw new Error("not an exchangeprint state");
    return s;
  };
  return {
    defaultConfig: () => ({ threshold: 0.7 }),
    checkConfig: (c) => { if (typeof (c.threshold ?? 0.7) !== "number") throw new Error("threshold: expected a number"); return { threshold: 0.7, ...c }; },
    buildBaseline: async (chunks, config, state) => { await wait(); return { n: (state?.n || 0) + rows(chunks), config }; },
    tune: (state, apply) => { if (apply) state.config = { ...state.config, threshold: 0.8 }; return { suggested: 0.8 }; },
    detect: async (chunks, state, { learn, allow }) => { state.n += learn ? rows(chunks) : 0; await wait(); return { anomalies: [], rows: rows(chunks), allow }; },
    stateToText: toText, stateFromText: fromText, copyState: (s) => fromText(toText(s)),
    stateConfig: (s) => s.config, withConfig: (s, config) => ({ ...s, config }), stateSummary: (s) => ({ sessions: s.n }),
  };
}
async function host(opts) {
  const log = [];
  const h = new EngineHost((ev) => log.push(ev), fakeEngine(opts));
  const init = await h.call("init", { user: "u", storage: "memory" });
  return { h, log, init };
}
const files = (n) => ({ source: "files", files: [file("a.jsonl", events(n))] });

test("init, build, append, tune, detect, learn", async () => {
  const { h, log, init } = await host();
  assert.deepEqual([init.storage, init.state, init.config, init.methods], ["memory", null, { threshold: 0.7 }, METHODS]);
  await assert.rejects(h.call("detect", files(1)), /no baseline yet/);
  const built = await h.call("buildBaseline", files(5), { id: 9 });
  assert.deepEqual(built, { state: { sessions: 5 }, ingest: { source: "files", files: ["a.jsonl"] } });
  assert.deepEqual(log.filter((e) => e.type === "progress").map((e) => [e.job, e.op, e.stage]),
    [[9, "buildBaseline", "read"], [9, "buildBaseline", "sessions"], [9, "buildBaseline", "save"]]);
  assert.equal((await h.call("buildBaseline", { ...files(2), append: true })).state.sessions, 7);
  await h.call("tune", {});
  assert.equal((await h.call("getConfig")).config.threshold, 0.7);
  await h.call("tune", { apply: true });
  assert.equal((await h.call("getConfig")).config.threshold, 0.8);
  const { report } = await h.call("detect", { ...files(3), allow: [{ item: "x" }] });
  assert.deepEqual([report.rows, report.allow, h.summary().sessions], [3, [{ item: "x" }], 7]);
  await h.call("detect", { ...files(3), learn: true });
  assert.equal(h.summary().sessions, 10);
});

test("the configuration is checked, applies to the current baseline, and is merged on request", async () => {
  const { h } = await host();
  await h.call("buildBaseline", files(1));
  await assert.rejects(h.call("setConfig", { config: { threshold: "high" } }), /threshold/);
  await h.call("setConfig", { config: { threshold: 0.6 } });
  await h.call("setConfig", { config: { x: 1 }, replace: false });
  assert.deepEqual(h.state.config, { threshold: 0.6, x: 1 });
});

test("a state is exported as gzipped JSON, imported again, and kept in the store", async () => {
  const { h, log } = await host();
  await h.call("buildBaseline", files(4));
  const { name, data } = await h.call("exportState");
  assert.equal(name, "state.json.gz");
  assert.equal(JSON.parse(gunzipSync(Buffer.from(data))).exchangeprint_state, 1);
  await h.call("clear", { scope: "state" });
  await assert.rejects(h.call("exportState"), /no baseline yet/);
  assert.deepEqual((await h.call("importState", { data })).state, { sessions: 4 });
  await assert.rejects(h.call("importState", { data: file("x", "{}").data }), /not an exchangeprint state/);
  assert.equal(h.summary().sessions, 4, "a bad import leaves the state alone");

  const saved = h.store;
  const again = new EngineHost((e) => log.push(e), fakeEngine());
  again.store = saved;
  assert.ok((await saved.get("state")).length && (await saved.get("config")).threshold);
  await h.call("clear");
  assert.equal(await saved.get("state"), undefined);
});

test("exclusive methods run in order; a cancelled run changes nothing and lets the next one start", async () => {
  const { h } = await host({ slow: 30 });
  await h.call("buildBaseline", files(1));
  const ctl = new AbortController();
  h.calls.set(5, ctl);
  const first = h.call("detect", { ...files(100), learn: true }, { signal: ctl.signal, id: 5 });
  const second = h.call("buildBaseline", { ...files(1), append: true });
  setTimeout(() => h.call("cancel", { callId: 5 }), 10);
  await assert.rejects(first, { name: "AbortError" });
  assert.equal((await second).state.sessions, 2);
});

test("clear errors: before init, unknown method and source, Splunk data outside Splunk", async () => {
  await assert.rejects(new EngineHost(() => {}, fakeEngine()).call("detect"), /call init first/);
  const { h } = await host();
  await assert.rejects(h.call("constructor"), /unknown method/);
  await assert.rejects(h.call("buildBaseline", { source: "ftp" }), /unknown source/);
  await assert.rejects(h.call("plan", { earliest: 0, latest: 1 }), /not running inside Splunk/);
});

test("layoutGraph is deterministic and hands its buffer over", async () => {
  const { h } = await host();
  const args = { n: 4, src: [0, 1, 2, 2], dst: [1, 2, 3, 2], iterations: 20 };
  const [a, b] = [await h.call("layoutGraph", args), await h.call("layoutGraph", args)];
  assert.equal(a.pos.length, 8);
  assert.ok(a.pos.every(Number.isFinite));
  assert.deepEqual(a.pos, b.pos);
  assert.equal(a.transfer[0], a.pos.buffer);
});

test("serve: the message protocol", async () => {
  const out = [];
  const scope = { postMessage: (m) => out.push(m) };
  serve(scope);
  await scope.onmessage({ data: { id: 1, method: "init", args: { storage: "memory" } } });
  await scope.onmessage({ data: { id: 2, method: "nope" } });
  await scope.onmessage({ data: { type: "noise" } });
  assert.deepEqual(out[0], { type: "ready" });
  assert.equal(out[1].ok, true);
  assert.deepEqual([out[2].id, out[2].ok, out[2].error.name], [2, false, "Error"]);
  assert.equal(out.length, 3);
});

test("the client runs on the page thread when there is no worker, with progress per call", async () => {
  const c = new EngineClient("./");
  c.host = new EngineHost((ev) => c._event(ev), fakeEngine());
  c.mode = "main-thread";
  await c.init({ user: "u", storage: "memory" });
  const mine = [], all = [];
  c.on("progress", (e) => all.push(e.stage));
  await c.call("buildBaseline", files(2), { onProgress: (e) => mine.push(e.stage) });
  assert.deepEqual(mine, ["read", "sessions", "save"]);
  assert.deepEqual(all, mine);
  assert.equal(c.pending.size, 0);
});

/** Run a call and cancel it at its first progress event that `when` accepts; → {error?, result?, last}. */
async function cancelAt(h, method, args, when) {
  const ctl = new AbortController(), seen = [];
  h.emit = (ev) => { if (ev.type === "progress") { seen.push(ev); if (when(ev)) ctl.abort(); } };
  const out = { seen };
  try { out.result = await h.call(method, args, { signal: ctl.signal, id: 1 }); } catch (e) { out.error = e; }
  return out;
}
const keptBy = async (h) => ({ state: h.engine.stateToText(h.state), config: h.config, stored: Buffer.from(await h.store.get("state")).toString("hex"), storedConfig: await h.store.get("config") });

test("a cancel before the result is kept changes nothing; one after it is too late, and both say so", async () => {
  for (const [method, args] of [["buildBaseline", files(9)], ["buildBaseline", { ...files(9), append: true }], ["tune", { apply: true }], ["detect", { ...files(9), learn: true }]]) {
    const { h } = await host();
    await h.call("buildBaseline", files(4));
    const before = await keptBy(h), name = `${method} ${JSON.stringify(Object.keys(args))}`;
    const early = await cancelAt(h, method, args, (ev) => !ev.final);
    assert.equal(early.error?.name, "AbortError", name);
    assert.deepEqual(await keptBy(h), before, name);
    assert.ok(!early.seen.some((ev) => ev.stage === "save"), name);
    const late = await cancelAt(h, method, args, (ev) => ev.final);
    assert.ok(late.result, name);
    assert.deepEqual(late.seen.filter((ev) => ev.final).map((ev) => ev.stage), ["save"], name);
    const after = await keptBy(h);
    assert.notDeepEqual([after.state, after.config], [before.state, before.config], name);
    assert.deepEqual(after.storedConfig, after.config, name);
    assert.deepEqual(JSON.parse(gunzipSync(Buffer.from(after.stored, "hex"))).config, h.state.config, name);
  }
});

test("a check of the threshold can be cancelled too, and learning returns the new summary", async () => {
  const { h } = await host();
  await h.call("buildBaseline", files(4));
  assert.equal((await cancelAt(h, "tune", {}, () => true)).error?.name, "AbortError");
  assert.equal((await h.call("detect", files(3))).state, undefined);
  assert.deepEqual((await h.call("detect", { ...files(3), learn: true })).state, { sessions: 7 });
});

/** A page's client whose worker is an EngineHost in this process, a message away. */
async function pageApi(engine) {
  const c = new EngineClient("./"), scope = { postMessage: (m) => queueMicrotask(() => c._onMessage(structuredClone(m))) };
  serve(scope, engine);
  c.worker = { postMessage: (data) => setTimeout(() => scope.onmessage({ data: structuredClone(data) }), 0) };
  c.mode = "worker";
  return new Api(c, await c.init({ user: "u", storage: "memory" }));
}

test("the page learns from the engine whether a cancelled job had already changed something", async () => {
  const api = await pageApi(fakeEngine());
  await api.buildBaseline(files(4));
  const run = async (stage) => { const ctl = new AbortController(); await api.buildBaseline(files(9), { signal: ctl.signal, onProgress: (ev) => ev.stage === stage && ctl.abort() }); };
  await assert.rejects(run("read"), { name: "AbortError" });
  assert.equal(api.baseline.sessions, 4);
  await run("save");
  assert.equal(api.baseline.sessions, 9, "too late to cancel: the call ends with its result");
  await api.detect({ ...files(3), learn: true });
  assert.equal(api.baseline.sessions, 12, "learning shows at once");
});

test("a restarted worker: the page follows what its storage still holds", async () => {
  const api = await pageApi(fakeEngine());
  await api.buildBaseline(files(4));
  api.engine._startWorker = async () => { const { worker } = (await pageApi(fakeEngine())).engine; api.engine.worker = worker; api.engine.call = async () => ({ state: null, config: { threshold: 0.7 } }); };
  await api.engine._crashed("test");
  assert.equal(api.baseline, null);
});

const REAL = Array.from({ length: 6 }, (_, d) => [0, 5].map((i) => JSON.stringify({ MessageTraceId: `t${d}-${i}`, MessageId: `<${d}-${i}@fabrikam.example>`, Received: `2025-12-0${d + 1}T1${i}:00:00`,
  Organization: "contoso.onmicrosoft.com", SenderAddress: "sam@fabrikam.example", RecipientAddress: "a@contoso.com", Subject: "Weekly report", Status: "Delivered", FromIP: "192.0.2.10", Size: 1000 }))).flat().join("\n");
const real = { source: "files", files: [file("b.jsonl", REAL)] };

test("own domains: confirming the guess is enough, a correction waits for a new baseline and says so", async () => {
  const api = await pageApi();
  const own = async () => (await api.detect(real)).report.own_domains;
  await api.buildBaseline(real);
  const guess = await own();
  assert.equal(guess.source, "inferred");
  await api.setConfig({ ...api.config, own_domains: [...guess.domains].reverse() });
  assert.deepEqual([api.waiting, await own(), api.baseline.own_domains.source], [[], { ...guess, source: "configured" }, "configured"]);

  await api.setConfig({ ...api.config, own_domains: ["contoso.com", "sister.example"], subject_mode: "none", vips: ["jane.doe"] });
  assert.deepEqual(api.waiting, ["own_domains", "subject_mode"]);
  assert.deepEqual(api.config.own_domains, ["contoso.com", "sister.example"]);
  assert.deepEqual((await own()).domains, guess.domains, "still those the profiles were learned with");
  await api.tune(true);
  await api.detect({ ...real, source: "files", files: [file("n.jsonl", REAL.replaceAll("2025-12-0", "2025-12-1"))], learn: true });
  assert.deepEqual([api.waiting, api.config.vips, api.config.subject_mode], [["own_domains", "subject_mode"], ["jane.doe"], "none"], "tuning and learning keep what waits");

  await api.buildBaseline(real);
  assert.deepEqual(api.waiting, []);
  assert.deepEqual(await own(), { domains: ["contoso.com", "contoso.onmicrosoft.com", "sister.example"], source: "configured" });
  const { report } = await api.detect(real);
  assert.ok(!JSON.stringify(report).includes("eekly report"), "no subject text any more");
});

test("what waits for a new baseline is still known after a reload", async () => {
  const h = new EngineHost();
  await h.call("init", { user: "u", storage: "memory" });
  await h.call("buildBaseline", real);
  await h.call("setConfig", { config: { ...h.config, own_domains: ["other.example"], outlier_threshold: 0.66 } });
  const again = new EngineHost(), { store } = h;
  again.openStore = async () => store;
  const init = await again.call("init", { user: "u" });
  assert.deepEqual([init.config.own_domains, init.config.outlier_threshold, init.state.thresholds.outlier], [["other.example"], 0.66, 0.66]);
  assert.deepEqual(new Api(null, init).waiting, ["own_domains"]);
});

test("the seam finds every function it needs in the engine", async () => {
  assert.equal(seam.checkConfig({ outlier_threshold: 0.6 }).outlier_threshold, 0.6);
  assert.throws(() => seam.stateFromText("{}"), /not an exchangeprint state/);
  const day = (d, i) => JSON.stringify({ MessageTraceId: `t${d}-${i}`, MessageId: `<${d}-${i}@fabrikam.example>`, Received: `2025-12-0${d}T1${i}:00:00`,
    SenderAddress: "sam@fabrikam.example", RecipientAddress: "a@contoso.com", Subject: "Weekly report", Status: "Delivered", FromIP: "192.0.2.10", Size: 1000 });
  const h = new EngineHost();
  await h.call("init", { user: "u", storage: "memory" });
  await h.call("setConfig", { config: { own_domains: ["contoso.com"] } });
  const rows = [1, 2, 3, 4, 5, 6].flatMap((d) => [0, 5].map((i) => day(d, i))).join("\n");
  const { state } = await h.call("buildBaseline", { source: "files", files: [file("b.jsonl", rows)] });
  assert.ok(state.sessions >= 10, JSON.stringify(state));
  await h.call("tune", { apply: true });
  const { report } = await h.call("detect", { source: "files", files: [file("l.jsonl", day(7, 0))] });
  assert.equal(report.rows, 1);
  const { data } = await h.call("exportState");
  assert.deepEqual((await h.call("importState", { data })).state, h.summary());
});
