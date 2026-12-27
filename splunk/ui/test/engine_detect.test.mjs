// Detection in the browser engine: the patterns, archetypes, chains and periods of the Python run
// (generated/vectors.json), and the rules of tests/test_engine.py over the same small organisation.
// Whole reports are compared with Python in tests/test_js_parity.py.
import test from "node:test";
import assert from "node:assert/strict";

import V from "../src/engine/generated/vectors.json" with { type: "json" };
import { isChurn } from "../src/engine/analyst.js";
import { Archetypes, emerging, populationReport } from "../src/engine/archetypes.js";
import { killChain, misuseOf } from "../src/engine/campaigns.js";
import { signalIds } from "../src/engine/catalogue.js";
import { HashingEmbedder } from "../src/engine/embed.js";
import { State as EngineState } from "../src/engine/engine.js";
import { State, buildBaseline, configFromDict, configToDict, detect, tune } from "../src/engine/index.js";
import { canonical } from "../src/engine/jsonio.js";
import { LIBRARY } from "../src/engine/library.js";
import { match } from "../src/engine/patterns.js";

const embedder = new HashingEmbedder();
const bag = (tokens) => new Map(Object.entries(tokens));

// ------------------------------------------------------------------------------- vectors

test("patterns: the same matches as Python for every definition", () => {
  const seen = new Set();
  for (const c of V.patterns) {
    const v = { ...c, tags: new Set(c.tags), obs: new Set(c.obs) }, found = match(LIBRARY, v);
    assert.equal(canonical(found), canonical(c.matches));
    assert.deepEqual(match(LIBRARY, v, true).map((m) => m.id), c.all);
    for (const m of found) seen.add(m.id);
  }
  assert.deepEqual(LIBRARY.map((d) => d.id).filter((id) => !seen.has(id)), []);
});

test("archetypes: the same leaders, names, report and emerging groups as Python", () => {
  const c = V.archetypes, arch = new Archetypes(), rows = c.tokens.map((t) => embedder.embedOne(bag(t)));
  c.tokens.forEach((t, i) => {
    arch.learn(`s${i}`, `snd:a${i % 5}@fabrikam.com`, `2026-12-${String(4 + Math.floor(i / 4)).padStart(2, "0")}`, rows[i], bag(t));
  });
  assert.equal(canonical(arch.toDict()), canonical(c.state));
  assert.equal(canonical(arch.names()), canonical(c.names));
  assert.equal(canonical(Archetypes.fromDict(c.state).toDict()), canonical(c.state));
  const { archetypes, vanished, drift } = populationReport(arch, c.live, 24);
  assert.equal(canonical([archetypes, vanished, drift]), canonical([c.archetypes, c.vanished, c.drift]));
  const items = c.emerging_items.map((x) => ({ ...x, tokens: bag(x.tokens), row: embedder.embedOne(bag(x.tokens)) }));
  assert.equal(canonical(emerging(items)), canonical(c.emerging));
});

test("kill chains and learned periods as in Python", () => {
  for (const c of V.kill_chain) assert.equal(canonical(killChain(c.events, configFromDict({}))), canonical(c.chain));
  const s = new EngineState(configFromDict({}));
  for (const [times, learned, has] of V.periods) {
    s.cover(times);
    assert.deepEqual(s.learned, learned);
    assert.deepEqual([-1, 0, 4999, 5001, 9000, 25000].map((t) => s.hasLearned(t)), has);
  }
});

test("a rush of mail alone is no misuse", () => {
  const cases = [[{ recipient_fanout: 2, message_burst: 2, payment_lure: 1 }, []], [{ recipient_fanout: 2, novel_recipients: 1 }, []],
    [{ recipient_fanout: 2, novel_recipients: 2 }, ["recipient_fanout"]], [{ message_burst: 2, credential_lure: 1 }, ["message_burst"]],
    [{ novel_source_net: 2 }, ["novel_source_net"]], [{ novel_recipients: 2 }, []]];
  for (const [signals, want] of cases) assert.deepEqual(misuseOf(signals), want);
});

// ------------------------------------------------------------------- a small organisation

const MIN = 60, HOUR = 3600, DAY = 86400, T0 = Date.UTC(2026, 11, 1) / 1000;
const STAFF = Array.from({ length: 30 }, (_, i) => `user${String(i).padStart(2, "0")}@contoso.com`);
const WORDS = ["budget", "roof", "travel", "audit", "summer", "parking", "training", "supplier", "website", "canteen"];
const CFG = { own_domains: ["contoso.com"], known_senders: ["drill@phishtest.example"] };
const range = (n, f) => Array.from({ length: n }, (_, i) => f(i));

const mail = (t, from, to, subject, ip, status = "Delivered") => {
  const id = `${t}-${from}-${to}`;
  return { Organization: "contoso.onmicrosoft.com", MessageTraceId: id, MessageId: `<${id}@mail.example>`, SenderAddress: from, RecipientAddress: to,
    Received: new Date((T0 + t) * 1000).toISOString().slice(0, 19), Subject: subject, Status: status, FromIP: ip, ToIP: null, Size: 20000 };
};

/** Colleagues and partners who write, a newsletter and a notifier every three hours */
const ordinary = (day) => {
  const t = day * DAY;
  return [
    ...range(12, (i) => mail(t + 8 * HOUR + i * 9 * MIN, STAFF[i], STAFF[(i * 7 + day) % 30], `${WORDS[(i + day) % 10]} ${WORDS[(i * 3 + day) % 10]}`, "192.0.2.10")),
    ...range(12, (i) => mail(t + 10 * HOUR + i * 9 * MIN, `pat${"abcdefghijkl"[i]}@fabrikam.com`, STAFF[i], `RE: ${WORDS[(i + 2 * day) % 10]} plan`, "198.51.100.20")),
    ...STAFF.map((r, i) => mail(t + 7 * HOUR + i, "news@litware.example", r, "Litware weekly offers", "198.51.100.99")),
    ...range(8, (h) => mail(t + 3 * h * HOUR + 60, "status@proseware.example", STAFF[3], "Regular status report", "198.51.100.77"))];
};
/** One lure from six new domains, partly blocked */
const attack = (day) => ["alpha", "bravo", "delta", "echo", "golf", "hotel"].flatMap((name, d) => range(4, (i) =>
  mail(day * DAY + 11 * HOUR + d * 5 * MIN + i, `desk@${name}.example`, STAFF[d * 4 + i], "Action required: your password expires", `203.0.113.${d + 1}`,
    i === 0 ? "Quarantined" : "Delivered")));

const text = (records) => records.map((r) => JSON.stringify(r)).join("\n");
const csv = (records) => [Object.keys(records[0]), ...records.map((r) => Object.values(r))]
  .map((r) => r.map((v) => `"${v ?? ""}"`).join(",")).join("\r\n");
const BASE = range(8, ordinary).flat();
const LIVE = [...ordinary(8).filter((r) => r.SenderAddress !== "status@proseware.example"), ...attack(8),
  mail(8 * DAY, STAFF[1], STAFF[21], "Early note", "192.0.2.10"), mail(8 * DAY + 23 * HOUR, STAFF[2], STAFF[21], "Late note", "192.0.2.10"),
  ...STAFF.map((r, i) => mail(8 * DAY + 13 * HOUR + i, "drill@phishtest.example", r, "Verify your password", "203.0.113.200"))];

const state = buildBaseline([text(BASE)], configFromDict(CFG));
const SAVED = state.toJSON();
const report = detect([text(LIVE)], state);
const fresh = () => State.fromJSON(SAVED);
const of = (r, entity) => r.anomalies.find((a) => a.entity === entity);

test("chunks: files together are one input, whatever their format, order or overlap", () => {
  const half = BASE.length / 2, parts = [text(BASE.slice(half)), csv(BASE.slice(0, half + 20)), JSON.stringify({ value: BASE.slice(5, 9) })];
  assert.equal(buildBaseline(parts, configFromDict(CFG)).toJSON(), SAVED);
  assert.throws(() => detect([JSON.stringify(LIVE).slice(0, -30)], state), /export is incomplete/);
  assert.throws(() => detect(["", "[]"], state), /no message trace rows/);
});

test("state: a round trip, and refusals that name the place", () => {
  assert.equal(fresh().toJSON(), SAVED);
  assert.deepEqual(Object.keys(JSON.parse(SAVED)), ["archetypes", "campaigns", "config", "days", "exchangeprint_state", "learned", "own_domains",
    "popularity", "profiles", "results_until", "stop_tokens", "vectors", "version", "window"]);
  for (const bad of ["", "[]", "{}", "null", '{"exchangeprint_state":2}']) assert.throws(() => State.fromJSON(bad), /not an exchangeprint state \(format 1\)/);
  const broken = (change) => { const d = JSON.parse(SAVED); change(d); return () => State.fromJSON(JSON.stringify(d)); };
  assert.throws(broken((d) => { delete d.window; }), /damaged exchangeprint state \(state\.window: missing\)/);
  assert.throws(broken((d) => { d.stop_tokens = [3]; }), /state\.stop_tokens\[0\]: expected str/);
  assert.throws(broken((d) => { d.days["2026-12-01"] = "4"; }), /state\.days\.2026-12-01: expected int/);
  assert.throws(broken((d) => { d.config.idle_gap = -1; }), /damaged exchangeprint state \(config: idle_gap/);
  assert.throws(broken((d) => { d.profiles.window.pop(); }), /expected two ends/);
  assert.throws(broken((d) => { d.vectors[0][3].pop(); }), /differ in length/);
});

test("state: a new configuration reaches the profiles as well", () => {
  const s = fresh();
  s.config = configFromDict({ ...CFG, min_history: 99 });
  assert.equal(s.profiles.cfg.min_history, 99);
  assert.equal(configToDict(s.config).min_history, 99);
});

test("append: only new periods, and old days are forgotten", () => {
  const s = fresh(), n = s.store.length;
  assert.throws(() => buildBaseline([text(BASE)], s.config, s), /no new sessions to add: \d+ of \d+ rows/);
  assert.equal(buildBaseline([text([...BASE, ...ordinary(9)])], s.config, s), s);
  assert.ok(s.store.length > n && s.window[1] > state.window[1]);
  assert.equal(s.archetypes.days.size, 9);
  buildBaseline([text(ordinary(35))], s.config, s);
  assert.ok(Math.min(...s.store.starts) >= T0 + 4 * DAY);
  assert.equal(s.archetypes.leaders.reduce((k, a) => k + a.n, 0), s.store.length);
});

test("tune: a suggestion, applied only on request", () => {
  const s = fresh(), t = tune(s);
  assert.ok(t.suggested >= 0.6 && t.suggested <= 0.8);
  assert.deepEqual([t.current, s.config.outlier_threshold, t.applied], [0.7, 0.7, false]);
  assert.equal(tune(s, true).suggested, s.config.outlier_threshold);
  assert.throws(() => tune(buildBaseline([text(BASE.slice(0, 2))], configFromDict(CFG))), /at least 10 baseline sessions/);
});

test("report: plain data that adds up", () => {
  assert.equal(canonical(report), canonical(JSON.parse(JSON.stringify(report))));
  const total = (series) => Object.values(series).flat().reduce((a, b) => a + b, 0);
  assert.equal(report.rows, LIVE.length);
  assert.equal(total(report.series.by_status), report.rows);
  assert.equal(total(report.series.by_direction), report.messages);
  assert.equal(report.results.length, report.sessions);
  assert.deepEqual([report.completeness.ip, report.completeness.to_ip], [1, 0]);
  const order = report.anomalies.map((a) => [-a.analysis.risk_score, a.start]);
  assert.ok(order.every((k, i) => !i || order[i - 1][0] < k[0] || (order[i - 1][0] === k[0] && order[i - 1][1] <= k[1])));
});

test("the distributed lure is one cluster and one campaign", () => {
  const hits = report.anomalies.filter((a) => a.entity.startsWith("snd:desk@"));
  assert.equal(hits.length, 6);
  for (const a of hits) {
    assert.ok(a.types.includes("CLUSTER") && a.types.includes("CAMPAIGN"));
    assert.deepEqual([a.campaign, a.cluster, a.analysis.verdict], [hits[0].campaign, report.clusters[0].id, "likely_malicious"]);
    assert.ok(a.signals.every((s) => s.catalogue.length && s.catalogue.join() === signalIds(s.kind).join()));
  }
  const c = report.campaigns.find((x) => x.id === hits[0].campaign);
  assert.deepEqual([c.sender_domains.length, c.blocked, c.delivered], [6, 6, 18]);
});

test("ordinary mail is quiet, a known sender is suppressed, a silent notifier vanished", () => {
  assert.deepEqual(report.anomalies.filter((a) => a.kind === "snd" && !/^(desk|drill)@/.test(a.display)).map((a) => a.entity), []);
  for (const a of report.anomalies) assert.ok(a.types.join() !== "OUTLIER" || a.signals.some((s) => !isChurn(s.kind, s.severity)));
  const drill = of(report, "snd:drill@phishtest.example");
  assert.deepEqual([drill.suppressed, drill.analysis.verdict, drill.campaign, drill.cluster], ["known sender", "benign", null, null]);
  assert.deepEqual(report.vanished.map((v) => v.sample_entities[0]), ["snd:status@proseware.example"]);
});

test("detect repeats exactly and leaves the state alone; an allow-list only marks and ranks", () => {
  assert.equal(state.toJSON(), SAVED);
  const s = fresh();
  assert.equal(canonical(detect([text([...LIVE, ...LIVE].reverse())], s)).replace(/"parse_stats":\{[^}]*\}/, ""),
    canonical(report).replace(/"parse_stats":\{[^}]*\}/, ""));
  assert.equal(s.toJSON(), SAVED);
  const r = detect([text(LIVE)], s, false, [{ item: "alpha.example", reason: "checked" }]);
  assert.equal(r.anomalies.length, report.anomalies.length);
  assert.equal(of(r, "snd:desk@alpha.example").allowlisted.item, "alpha.example");
  assert.ok(of(r, "snd:desk@alpha.example").allowlisted.conflicts.length);      // a strong signal: it keeps its rank
  assert.deepEqual(r.anomalies.map((a) => a.entity), report.anomalies.map((a) => a.entity));
  const list = [{ item: "litware.example" }, { item: "198.51.100.0/24" }, { item: "203.0.113.0/24" }];
  const last = detect([text(LIVE)], s, false, list);
  const order = last.anomalies.map((a) => (a.allowlisted && !a.allowlisted.conflicts.length ? 1 : 0));
  assert.deepEqual(order, [...order].sort());
  assert.equal(order.filter(Boolean).length, last.allowlist.suppressed.anomalies);
  assert.ok(last.allowlist.suppressed.anomalies > 0);
});

test("learn: quiet sessions and campaigns only, once, and known the next day", () => {
  const s = fresh(), first = detect([text(LIVE)], s, true);
  const flagged = new Set(report.anomalies.map((a) => a.session_id));
  assert.equal(first.learned.sessions, s.store.length - state.store.length);
  assert.equal(first.learned.sessions, report.sessions - flagged.size);
  assert.ok(!s.store.sids.some((sid) => flagged.has(sid)));
  assert.equal(State.fromJSON(s.toJSON()).toJSON(), s.toJSON());
  const again = detect([text(LIVE)], State.fromJSON(s.toJSON()), true);
  assert.equal(again.learned.sessions, 0);
  assert.ok(again.campaigns.every((c) => !c.new));
  const next = detect([text([...ordinary(9), ...attack(9)])], s);
  const c = next.campaigns.find((x) => x.id === of(first, "snd:desk@alpha.example").campaign);
  assert.deepEqual([c.new, c.days.length, c.delivered], [false, 2, 36]);
});

test("progress: the stages of progress.py in order; errors without a baseline", () => {
  const stages = [];
  detect([text(LIVE)], state, false, null, (e) => { if (stages.at(-1) !== e.stage) stages.push(e.stage); });
  assert.deepEqual(stages, ["sessions", "fingerprint", "neighbours", "patterns", "clusters", "archetypes", "campaigns", "analyst", "tables"]);
  assert.throws(() => detect([text(LIVE)], new State(configFromDict({}))), /no baseline/);
});

test("a listed sender is a finding however well known: a newsletter, a notifier, a partner", () => {
  for (const listed of ["news@litware.example", "litware.example", "198.51.100.99", "status@proseware.example", "fabrikam.com"]) {
    const cfg = configFromDict({ ...CFG, threat_senders: [listed] });
    const r = detect([text(ordinary(8))], buildBaseline([text(BASE)], cfg));
    const hit = r.results.filter((x) => x.signals.includes("threat_list"));
    assert.ok(hit.length > 0 && hit.every((x) => x.types.includes("PATTERN")), listed);
    assert.deepEqual(hit.map((x) => x.session_id).sort(), r.anomalies.map((a) => a.session_id).sort(), listed);
  }
});

test("source addresses: exact messages, shared services, listed addresses, and nothing dropped", () => {
  const at = (h, i) => 8 * DAY + h * HOUR + i * MIN;
  const extra = ["alder", "birch", "cedar", "dogwood", "elm", "fir"].flatMap((n, i) => mail(at(9, i), `news@${n}.example`, STAFF[i], `${n} offers`, "203.0.113.50"))
    .concat([0, 1, 2, 3].flatMap((i) => mail(at(11, i), "desk@c0ntoso.com", STAFF[i], "Action required: your password expires", i < 2 ? "203.0.113.50" : "203.0.114.9", i ? "Delivered" : "Quarantined")))
    .concat(mail(at(12, 0), STAFF[2], STAFF[3], "roof plan", "192.0.2.99"), mail(at(12, 1), "jo@x.example", STAFF[3], "roof plan", ""));
  const s = fresh();
  s.config.threat_senders = ["192.0.2.99"];
  const r = detect([text([...ordinary(8), ...extra])], s), by = new Map(r.ips.map((x) => [x.key, x])), t = r.ip_totals;
  const x = by.get("203.0.113.50");
  assert.deepEqual([x.shared, x.messages, x.finding_messages, x.other_domains, x.delivered_after_block], ["domains", 8, 2, 6, 1]);
  assert.deepEqual([by.get("203.0.114.9").shared, by.get("203.0.114.9").finding_messages, by.get("203.0.114.9").sessions], [null, 2, x.sessions]);
  assert.deepEqual([by.get("192.0.2.99").threat_list, by.get("192.0.2.99").own_messages, by.get("192.0.2.99").anomalies], ["address", 1, 1]);
  s.config.threat_senders = ["203.0.113.50"];                            // listing the service does not unshare it
  const y = detect([text([...ordinary(8), ...extra])], s).ips.find((r) => r.key === "203.0.113.50");
  assert.deepEqual([y.shared, y.threat_list, y.other_domains, y.finding_messages, y.finding_delivered], ["domains", "address", 6, 8, 7]);
  assert.ok(!by.has("192.0.2.10"));                                     // the office: counted beside the table
  const { own_messages, private_messages, no_ip_messages } = t.excluded;
  assert.equal(r.messages, t.all.messages + own_messages + private_messages + no_ip_messages);
  assert.equal(t.excluded.inbound_no_ip, 1);
  assert.equal(r.tables_total.ips, r.ips.length + t.rest.ips);
});
