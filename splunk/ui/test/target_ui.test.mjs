// The page's and the worker's side of "Analyse one IP" (DESIGN.md 16.8), without a browser.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as T from "../src/engine/target.js";
import * as L from "../src/ui/labels.js";
import { EngineHost } from "../src/worker/host.js";
import { Api } from "../src/ui/model/api.js";
import { ReportModel } from "../src/ui/model/report.js";
import { checkSearch, lookup } from "../src/ui/model/lookup.js";
import { analyseLabel, checkTarget, longerWindow, readTarget, spanNote, targetOfSearch } from "../src/ui/model/target.js";

const FIXTURE = readFileSync(new URL("fixtures/report.json", import.meta.url), "utf8");
const line = (d, i, ip) => JSON.stringify({ MessageTraceId: `t${d}-${i}`, MessageId: `<${d}-${i}@fabrikam.example>`, Received: `2025-12-${String(d).padStart(2, "0")}T1${i}:00:00`,
  SenderAddress: "sam@fabrikam.example", RecipientAddress: "a@contoso.com", Subject: "Weekly report", Status: "Delivered", FromIP: ip, Size: 1000 });
const days = (from, to, ip) => Array.from({ length: to - from + 1 }, (_, k) => [0, 5].map((i) => line(from + k, i, ip))).flat();
const files = (...lines) => ({ source: "files", files: [{ name: "x.jsonl", data: new TextEncoder().encode(lines.flat(9).join("\n")).buffer }] });
const at = (d) => Date.UTC(2025, 11, d) / 1000;
const target = { ips: "192.0.2.10" };

test("every code of the engine has words, and no word is left over", () => {
  const same = (table, codes) => assert.deepEqual(Object.keys(table).sort(), [...codes].sort());
  same(L.NOT_EVALUATED_LABEL, T.NOT_EVALUATED);
  same(L.PARTIAL_LABEL, [...T.PARTIAL, "own_domains"]);
  same(L.OVERSTATE_LABEL, [...T.CAN_OVERSTATE, "unknown_history"]);
  same(L.WITHOUT_BASELINE_LABEL, T.WITHOUT_BASELINE);
  same(L.TARGET_ERROR, Object.keys(T.MESSAGES));
});

test("the field: what is accepted, one message for each bad item, and when the search is slow", () => {
  assert.deepEqual(checkTarget(" 203.0.113.7:25,[2001:DB8::1] ::ffff:198.51.100.9"), { ok: true, cidrs: ["198.51.100.9/32", "203.0.113.7/32", "2001:db8::1/128"], messages: [], slow: false });
  const bad = checkTarget("evil.example, 10.0.0.0/8, 203.0.113.7");
  assert.deepEqual([bad.ok, bad.messages.length, bad.messages[1]], [false, 2, "10.0.0.0/8: too broad: /16 or narrower for IPv4, /48 or narrower for IPv6"]);
  assert.deepEqual(checkTarget("").messages, ["Enter an IP address or a range."]);
  assert.equal(checkTarget("::/48").slow, true);
});

test("which searches lead to the card, and with which window", () => {
  const of = (q) => targetOfSearch(checkSearch(q));
  assert.deepEqual([of("203.0.113.7"), of("ip:203.0.113.7"), of("net:203.0.113.0/24"), of("[203.0.113.7]:25")].map((x) => x.text), ["203.0.113.7", "203.0.113.7", "203.0.113.0/24", "203.0.113.7"]);
  assert.match(of("10.0.0.0/8").why, /too broad/);
  for (const q of ["jane@contoso.com", "contoso.com", "invoice", "K0001", ""]) assert.equal(of(q), null, q);
  assert.deepEqual(["203.0.113.7", "203.0.113.0/24", "203.0.113.7, 203.0.113.8"].map((x) => /Analyse (.*) over/.exec(analyseLabel(x))[1]), ["this IP", "this range", "these addresses"]);
  const DAY = 86400, day = (n) => new Date((at(15) + n * DAY) * 1000).toISOString();
  const all = (from) => ({ r: { window: { start: from, end: "2025-12-14T23:05:00Z" } } }), one = (from) => ({ r: {}, target: { asked: true, window: { start: from, end: day(0) } } });
  assert.deepEqual(longerWindow(all()), [at(15) - 30 * DAY, at(15)], "a run that does not say when it begins");
  for (const run of [all, one]) {
    for (const [had, wanted] of [[1, 30], [29, 30], [30, 90], [89, 90], [90, 90], [120, 120]]) {
      const model = run(day(-had));
      assert.deepEqual(longerWindow(model), [at(15) - wanted * DAY, at(15)], `${had} days`);
      assert.equal(analyseLabel("203.0.113.7", model), had >= 90 ? "Analyse this IP on its own" : "Analyse this IP over a longer window");
    }
  }
  assert.equal(analyseLabel("203.0.113.7, 203.0.113.8", all(day(-90))), "Analyse these addresses on their own");
  assert.equal(longerWindow({ r: {} }), null);
});

test("a report file can hold any target block; one without is a full run", () => {
  assert.equal(readTarget({}), null);
  assert.equal(readTarget({ target: "x" }), null);
  const t = readTarget({ target: { cidrs: [1, "203.0.113.7/32"], not_evaluated: "all", window: 5, input: null, against_baseline: { before: "x" } } });
  assert.deepEqual([t.name, t.notEvaluated, t.window, t.asked, t.input.noIp, t.against, t.cold], ["203.0.113.7", [], null, false, null, null, false]);
  assert.equal(new ReportModel(JSON.parse(FIXTURE)).target, null);
});

test("the window of a one-IP run is what was read, and the page says when only the mail's own times are known", () => {
  const w = (start, end) => ({ start, end }), asked = w("a", "b"), input = w("c", "d"), mail = w("e", "f");
  const of = (target) => { const t = readTarget({ window: mail, target, parse_stats: { no_time: 2, no_recipient: 1, bad_time: 1, rows: 9 } }); return [t.window, spanNote(t), t.unusable]; };
  assert.deepEqual(of({ window: asked, input: { window: input } }), [asked, "", 4]);
  assert.deepEqual(of({ window: null, input: { window: input } }), [input, " (all of the input)", 4]);
  assert.deepEqual(of({ window: null }), [mail, " (first to last message of the address)", 4]);
});

test("only a search that the run covers wholly is called complete", () => {
  const report = JSON.parse(FIXTURE);
  report.target = { cidrs: ["198.51.100.23/32"], not_evaluated: T.NOT_EVALUATED };
  const said = (q) => { const f = lookup(new ReportModel(report), q); return [f.whole, f.exactly, f.sessions.length === report.results.length]; };
  assert.deepEqual(said("198.51.100.23"), [true, true, true]);
  for (const wider of ["198.51.100.0/24", "198.51.100.23, 192.0.2.9"]) assert.deepEqual(said(wider), [true, false, true], wider);
  assert.deepEqual(said("192.0.2.9").slice(0, 2), [false, false]);
  report.target.cidrs = ["198.51.100.0/24"];
  assert.deepEqual(said("198.51.100.23").slice(0, 2), [false, false]);
});

test("a pattern that a one-IP run cannot find has no count, and neither have full chains", () => {
  const report = JSON.parse(readFileSync(new URL("../src/engine/generated/library.json", import.meta.url), "utf8")), fixture = JSON.parse(FIXTURE);
  fixture.patterns = { library: report.patterns, counts: { newsletter: { sessions: 2, entities: 1, anomalies: 0 } } };
  const dashes = (target) => { const m = new ReportModel({ ...fixture, ...(target ? { target } : {}) }); return [m.patterns().library.filter((p) => p.sessions === null).map((p) => p.id), m.summary().campaigns.full === null]; };
  const warm = ["mail_bomb", "thread_hijack_lure", "auto_forward_exfil", "engaged_with_lure"], none = { cidrs: ["203.0.113.7/32"], not_evaluated: T.NOT_EVALUATED };
  assert.deepEqual(dashes(null), [[], false]);
  const [ids, full] = dashes(none);
  assert.deepEqual([ids.sort(), full], [warm.sort(), true]);
  const cold = dashes({ ...none, baseline: "none" })[0];
  for (const id of [...warm, "own_domain_spoof", "internal_phish_spread", "vendor_account_compromise", "person_to_person"]) assert.ok(cold.includes(id), id);
  for (const id of ["phishing_blast", "snowshoe_campaign", "bulk_external_exfil", "newsletter"]) assert.ok(!cold.includes(id), id);
});

test("several addresses in one search", () => {
  const model = new ReportModel(JSON.parse(FIXTURE)), [a, b] = model.r.ips.map((x) => x.key);
  assert.deepEqual(lookup(model, `${a}, ${b}`).ips.map((x) => x.key), [a, b]);
  assert.equal(lookup(model, `${a} ${b}`).whole, false);
  assert.equal(checkSearch("203.0.113.7, invoice").kind, "text");
});

const host = async () => { const h = new EngineHost(); await h.call("init", { user: "u", storage: "memory" }); await h.call("setConfig", { config: { own_domains: ["contoso.com"] } }); return h; };

test("the worker: with and without a baseline, a window for files, and nothing kept changes", async () => {
  const h = await host(), mail = [days(1, 9, "192.0.2.10"), days(1, 9, "198.51.100.7")];
  await assert.rejects(h.call("detect", { ...files(mail), target }), /no baseline yet/);
  const cold = (await h.call("detect", { ...files(mail), target, baseline: false })).report;
  assert.deepEqual([cold.rows, cold.target.baseline, cold.target.window, cold.target.input.records], [18, "none", null, 18]);
  await h.call("buildBaseline", files(days(1, 6, "192.0.2.10")));
  const before = JSON.stringify([h.engine.stateToText(h.state), h.config]);
  const warm = (await h.call("detect", { ...files(mail), target, earliest: at(6), latest: at(8) })).report;
  assert.deepEqual([warm.rows, warm.target.baseline, warm.target.window, warm.target.against_baseline], [4, "used", { start: "2025-12-06T00:00:00Z", end: "2025-12-08T00:00:00Z" }, { before: 0, within: 2, after: 2 }]);
  await assert.rejects(h.call("detect", { ...files(mail), target, learn: true }), /never learns/);
  await assert.rejects(h.call("detect", { ...files(mail), target, earliest: at(6) }), /both ends/);
  await assert.rejects(h.call("detect", { source: "ftp", target: { ips: "evil.example" } }), (e) => e.name === "TargetError" && e.detail.errors[0].code === "chars", "before anything is read");
  await assert.rejects(h.call("detect", { ...files(mail), target: { ips: "203.0.113.1" } }), (e) => e.name === "NoTargetMail" && e.detail.rows === 0 && e.detail.unusable === 0);
  await assert.rejects(h.call("detect", { ...files(mail, line(9, 1, "203.0.113.1").replace("2025-12-09T11:00:00", "never")), target: { ips: "203.0.113.1" } }),
    (e) => e.detail.unusable === 1 && /^1 message trace row with this source address .* but none could be used/.test(e.message));
  assert.equal(JSON.stringify([h.engine.stateToText(h.state), h.config]), before);
});

test("the full run stays open for as long as one of its addresses is, and leads back", async () => {
  const h = await host(), { report } = await h.call("detect", { ...files(days(1, 3, "192.0.2.10")), target, baseline: false });
  const api = new Api(null), copy = () => structuredClone(report);
  const open = (r) => { const run = api.open(r, { label: "x" }); api.current = run; return run; };
  const old = open(JSON.parse(FIXTURE)), full = open(JSON.parse(FIXTURE));
  let last;
  for (let i = 0; i < 20; i++) last = open(copy());
  assert.equal(last.back, full.id);
  assert.deepEqual([api.runs.length, api.runs.at(-1).id, api.runs.some((r) => r.id === old.id)], [9, full.id, false]);
  assert.equal(api.reapply([]).find((r) => r.id === last.id).back, full.id);
  assert.equal(last.model.exportRun("csv").name, "exchangeprint-ip-192.0.2.10_32-2025-12-03-anomalies.csv");
  assert.deepEqual([last.model.summary().clusters, last.model.senders().tiles.new, last.model.mailboxes().tiles.engaged, last.model.ips().tiles.new], [null, null, null, null]);
});
