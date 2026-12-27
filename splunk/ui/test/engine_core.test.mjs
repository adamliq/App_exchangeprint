// The core of the browser engine against results of the Python engine (generated/vectors.json), and
// rules that the vectors do not cover: every module up to fingerprints and the vector store.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { SessionAgg, build as buildSessions, maxDistinctInWindow, maxInWindow } from "../src/engine/aggregate.js";
import { Profiles } from "../src/engine/baseline.js";
import { Config, Context, SenderMatcher, configFromDict, configToDict, domainOf, ipClass, normAddr, normIp, normNet, registrable, senderKey,
  subnetOf } from "../src/engine/config.js";
import { HashingEmbedder, dot, percentile } from "../src/engine/embed.js";
import { SIGNAL_KINDS, fingerprint, fingerprintInOrder } from "../src/engine/fingerprint.js";
import { sha1Str, sha256Str, tokenHash } from "../src/engine/hash.js";
import { canonical, fixed2, loads, plain, whole } from "../src/engine/jsonio.js";
import { build as buildMessages, cover, ownDomains } from "../src/engine/messages.js";
import { parseNetwork } from "../src/engine/net.js";
import { csvRows, parseTime, readSender, readSubject, rowsFromText } from "../src/engine/parser.js";
import { fmtG, round6, round9g } from "../src/engine/pyfmt.js";
import { sorted } from "../src/engine/pystr.js";
import { sessionId, sessionize } from "../src/engine/sessionize.js";
import { VectorStore } from "../src/engine/store.js";

const V = JSON.parse(readFileSync(new URL("../src/engine/generated/vectors.json", import.meta.url), "utf8"));
const CATALOGUE = JSON.parse(readFileSync(new URL("../src/engine/generated/catalogue.json", import.meta.url), "utf8"));
const same = (got, want, what) => assert.equal(canonical(got), canonical(want), what);
/** every [input, ...expected] line of a vector */
const each = (name, f) => { for (const [x, ...want] of V[name]) same(f(x), want, `${name}: ${JSON.stringify(x)}`); };

test("numbers and text as Python writes them", () => {
  each("halves", (x) => [whole(x), fixed2(x)]);
  each("round6", (x) => [round6(x)]);
  each("canonical", (x) => [canonical(x)]);
  same(sorted(V.string_order.toReversed()), V.string_order);
  each("percentile", (p) => [percentile(V.numbers, p)]);
  // ties of the ninth digit go to the even one: 2^-13 = 1.220703125e-4, 2^-15 = 3.0517578125e-5
  assert.equal(round9g(2 ** -13), 1.22070312e-4);
  assert.equal(fmtG(2 ** -13 * 3, 9), "0.000366210938");
  assert.equal(fmtG(1e-5), "1e-05");
});

test("canonical JSON: Maps, Sets and typed arrays, keys by code point", () => {
  const x = new Map([["\uffee", 1], ["\u{1F600}", 2], ["a", new Set([1.5, 2])], ["__proto__", Float32Array.of(0.5)]]);
  assert.equal(canonical(x), '{"__proto__":[0.5],"a":[1.5,2],"\uffee":1,"\u{1F600}":2}');
  assert.equal(canonical(plain(x)), canonical(x));
  assert.equal(canonical([1e16, -0, 2 ** 53, 1e-7, null, true]), "[1e+16,0,9007199254740992.0,1e-07,null,true]");
  assert.equal(canonical("text"), '"text"');
  assert.throws(() => loads("{"));
  assert.deepEqual(loads('{"a": NaN, "b": [-Infinity, "NaN"]}'), { a: NaN, b: [-Infinity, "NaN"] });
});

test("hashes and embeddings", () => {
  each("token_hash", (t) => [tokenHash(t)]);
  assert.equal(sha1Str("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
  assert.equal(sha256Str("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const e = new HashingEmbedder(undefined, ["kind:rcp"]);
  const rows = V.embed.map((b) => e.embedOne(new Map(Object.entries(b.tokens))));
  V.embed.forEach((b, i) => {
    same([rows[i].cols, rows[i].vals], [b.cols, b.vals]);
    same(rows.map((r) => dot(rows[i], r)), b.dots);
  });
});

test("the store: exact scores, the older row on a tie, exclusion, state round trip", () => {
  const e = new HashingEmbedder(), st = new VectorStore();
  const row = (o) => e.embedOne(new Map(Object.entries(o)));
  const a = row({ x: 1, y: 2 }), b = row({ x: 1, z: 1 });
  st.add("s1", "snd:a", 1, a); st.add("s2", "snd:b", 2, a, false); st.add("s3", "snd:a", 3, b);
  assert.deepEqual(st.search(a, 2), [[["s1", dot(a, a)], ["s2", dot(a, a)]], null]);
  assert.deepEqual(st.search(a, 5, { entity: "snd:a", exclude: ["s1", "gone"] }),
    [[["s2", dot(a, a)], ["s3", dot(a, b)]], ["s3", dot(a, b)]]);
  assert.deepEqual(st.search(a, 1, { exclude: ["s1", "s2", "s3"] }), [[], null]);
  assert.deepEqual(new VectorStore().search(a), [[], null]);
  const copy = VectorStore.fromList(loads(canonical(st.toList())));
  same(copy.toList(), st.toList());
  assert.deepEqual([...copy.rows()[2][3].vals], [...b.vals]);
  st.add("s1", "snd:c", 9, b);
  assert.equal(st.length, 3);
  assert.throws(() => VectorStore.fromList([["s", "e", 1, [1, 2], [0.5], true]]));
});

test("configuration", () => {
  assert.equal(configToDict(configFromDict({ idle_gap: 60, unknown: 1 })).idle_gap, 60);
  assert.deepEqual(configFromDict({ own_domains: [" *.Contoso.com", "@x.example", " "] }).own_domains, ["contoso.com", "x.example"]);
  for (const [bad, message] of [[{ idle_gap: -1 }, /idle_gap must be a number, 0 or more/], [{ idle_gap: 1.5 }, /idle_gap must be a whole number/],
    [{ vips: "x" }, /vips must be a list of strings/], [{ subject_mode: "raw" }, /subject_mode must be one of redacted, none/],
    [{ threat_senders: ["1.2.3"] }, /threat_senders: not an address or CIDR: '1.2.3'/], [[], /expected a JSON object/]]) {
    assert.throws(() => configFromDict(bad), message);
  }
  const cfg = new Config();
  cfg.own_domains.push("x");
  assert.deepEqual(new Config().own_domains, []);
});

test("addresses, domains and networks", () => {
  each("address", (a) => { const n = normAddr(a); return [n, domainOf(n), senderKey(n)]; });
  each("sender", (a) => [readSender(a)]);
  each("entry", (e) => {
    let read;
    try { const { cidrs } = new SenderMatcher([e]); read = ["203.0.113.9", "2001:db8:7::1"].map((ip) => cidrs.has(ip)); } catch (x) { read = x.message; }
    return [normNet(e), read];
  });
  each("ip", (i) => { const n = normIp(i); return [n, subnetOf(n), ipClass(n)]; });
  const ctx = new Context(Config.fromDict({ partner_domains: ["northwindtraders.com"], vips: ["jane.doe"],
    threat_senders: ["203.0.113.0/24", "bad.example"], known_senders: ["news@fabrikam.com"] }),
  ["contoso.com", "contoso.onmicrosoft.com"], ["tailspintoys.com", "wingtiptoys.com"]);
  each("domain", (d) => [registrable(d), ctx.lookalike(d) ?? [], ctx.brand(d), ctx.partnerLookalike(d) ?? []]);
  assert.equal(ctx.vip("Jane_Doe7@gmail.com"), "jane.doe");
  assert.equal(ctx.threat.match("x@mail.bad.example", "mail.bad.example"), "domain");
  assert.equal(ctx.threat.match("", "", ["198.51.100.1", "203.0.113.9"]), "network");
  assert.ok(parseNetwork("10.0.0.0/255.0.0.0") && parseNetwork("10.0.0.0/0.255.255.255") && !parseNetwork("10.0.0.0/255.0.255.0"));
});

test("subjects and times", () => {
  each("subject", (s) => [readSubject(s)]);
  each("time", (t) => [parseTime(t)]);
  const hidden = readSubject("RE: Invoice 4711", "none");
  assert.match(hidden.tpl, /^~h[0-9a-f]{16}w2$/);
  assert.equal(hidden.redacted, "");
});

test("records of every shape", () => {
  let stats = {};
  same(rowsFromText(V.records.text, new Config(), stats), V.records.rows);
  same(stats, V.records.stats);
  rowsFromText(V.cut_array.text, new Config(), stats = {});
  same(stats, V.cut_array.stats);
  assert.deepEqual([...csvRows('a,"b ""x""\ny",\r\n\r\n"q"z,e"f\rlast')], [["a", 'b "x"\ny', ""], [], ["qz", 'e"f'], ["last"]]);
  const csv = "received,time,sender,recipient,subject,status\n2026-12-14T08:15:30,,a@x.example,b@contoso.com,\"one, two\",null\n~end,,,,,\n";
  const [row] = rowsFromText(["\ufeff" + csv, csv], new Config(), stats = {});
  assert.deepEqual([row.subject, row.status, stats.records, stats.duplicates], ["one, two", "none", 2, 1]);
});

test("own domains", () => {
  for (const [kinds, orgs, want] of V.own_domains) assert.deepEqual(cover(kinds, new Set(orgs)), want);
});

// ------------------------------------------------------------------------------- sessions

let serial = 0;
/** a message trace record; `at` in seconds after 2026-12-14T08:00:00Z */
const rec = (at, from, to, subject, extra = {}) => JSON.stringify({ MessageTraceId: `t${++serial}`, MessageId: `<${serial}@x>`,
  Received: new Date(Date.UTC(2026, 11, 14, 8) + at * 1000).toISOString(), SenderAddress: from, RecipientAddress: to,
  Subject: subject, Status: "Delivered", FromIP: "203.0.113.7", Size: 1000, Organization: "contoso.onmicrosoft.com", ...extra });
function analyse(records, dict = {}, profiles = null) {
  const cfg = Config.fromDict({ own_domains: ["contoso.com"], ...dict });
  const rows = rowsFromText(records.join("\n"), cfg);
  const own = ownDomains(rows, cfg).domains, ctx = new Context(cfg, own);
  const messages = buildMessages(rows, cfg, own);
  profiles ??= new Profiles(cfg);
  const aggs = buildSessions(messages, ctx, profiles);
  return { messages, aggs, profiles, ctx, of: (entity) => aggs.find((a) => a.entity === entity) };
}

test("a message to own and external recipients has two halves and counts once", () => {
  const both = { MessageTraceId: "same" };
  const { messages, of } = analyse([rec(0, "a@contoso.com", "b@contoso.com", "hello there", both),
    rec(0, "a@contoso.com", "c@fabrikam.com", "hello there", both)]);
  assert.deepEqual(messages.map((m) => [m.key, m.direction, m.again]), [["same/i", "internal", false], ["same/x", "outbound", true]]);
  const a = of("snd:a@contoso.com");
  assert.deepEqual([a.messages, a.recipients, [...a.directions]], [1, 2, [["internal", 1], ["outbound", 1]]]);
  assert.equal(sessionId("snd:x", 1765699200.9), "snd:x@20251214T080000Z");
});

test("sessions are cut at the idle gap; copies need several senders", () => {
  const { messages, ctx } = analyse([rec(0, "a@x.example", "b@contoso.com", "one two"), rec(7201, "a@x.example", "b@contoso.com", "one two"),
    rec(7202, "z@x.example", "b@contoso.com", "one two")]);
  assert.deepEqual(sessionize(messages, ctx.cfg).map((s) => [s.entity, s.views.length]),
    [["snd:a@x.example", 1], ["dom:x.example", 2], ["snd:a@x.example", 1], ["snd:z@x.example", 1]]);
});

test("caps cut evidence, never counts", () => {
  const { of } = analyse(Array.from({ length: 300 }, (_, i) => rec(i, "news@mailer.example", `u${i}@contoso.com`, "offer")),
    { min_events_rcp: 1000 });
  const a = of("snd:news@mailer.example");
  assert.deepEqual([a.rcpts.size, a.rcpts.get("(other)"), a.n_rcpts, a.edges.length], [257, 44, 300, 25]);
  assert.ok(a instanceof SessionAgg && !("msgs" in a.toDict()));
  assert.equal(maxInWindow([0, 1, 2, 10], 2), 3);
  assert.equal(maxDistinctInWindow([[0, "a"], [1, "a"], [2, "b"], [10, "c"]], 5), 2);
});

test("a threat list with networks copes with more addresses than a counter keeps", () => {
  // 300 addresses, two messages each, and one listed address that sent once: it is beyond the cap
  const recs = Array.from({ length: 600 }, (_, i) =>
    rec(i, "news@mailer.example", "u@contoso.com", "offer", { FromIP: `198.18.${i % 300 >> 7}.${1 + i % 300 % 128}` }));
  const listed = (more) => {
    const { of, profiles, ctx } = analyse([...recs, ...more], { threat_senders: ["203.0.113.0/24"] });
    const a = of("snd:news@mailer.example");
    assert.deepEqual([a.ips.size, a.n_ips], [257, 300 + more.length]);
    return fingerprint(a, profiles, ctx).signals.filter((s) => s.kind === "threat_list").map((s) => s.tags);
  };
  assert.deepEqual(listed([]), []);
  assert.deepEqual(listed([rec(600, "news@mailer.example", "u@contoso.com", "offer", { FromIP: "203.0.113.9" })]), [["network"]]);
});

test("lure, reply and marks: signals and their order", () => {
  const { of, profiles, ctx } = analyse([
    rec(0, "it@cont0so.example", "jane@contoso.com", "Your password expires", { Status: "FilteredAsSpam" }),
    rec(60, "it@cont0so.example", "jane@contoso.com", "Your password expires"),
    rec(600, "jane@contoso.com", "it@cont0so.example", "RE: Your password expires", { FromIP: "" })]);
  const lure = of("snd:it@cont0so.example"), reply = of("snd:jane@contoso.com");
  assert.deepEqual(lure.marks.after_block, { first_block: lure.start, first_ok: lure.start + 60, delivered: 1, basis: "sender" });
  assert.deepEqual(reply.marks.reply_to_suspect, { to: "it@cont0so.example", suspect_session: lure.session_id, delay_s: 540 });
  const f = fingerprint(lure, profiles, ctx);
  assert.deepEqual(f.signals.map((s) => [s.kind, s.severity]), [["lookalike_domain", 3], ["delivered_after_block", 3],
    ["credential_lure", 2], ["blocked_mail", 1], ["new_sender", 1]]);
  assert.equal(f.max_severity, 3);
  assert.equal(f.tokens.get("sig:lookalike_domain"), 6);
  assert.ok(![...f.tokens.keys()].some((t) => t.includes("cont0so")), "the entity's own name is no token");
});

test("signal kinds are those of the catalogue", () => {
  assert.deepEqual(sorted(SIGNAL_KINDS), sorted(Object.keys(CATALOGUE.signals)));
});

test("profiles learn delivered mail only, forget, and survive a round trip", () => {
  const { aggs, profiles, ctx } = analyse([rec(0, "a@x.example", "b@contoso.com", "one two"),
    rec(0, "s@y.example", "b@contoso.com", "one two", { Status: "Quarantined" }),
    rec(5, "b@contoso.com", "c@fabrikam.com", "report")]);
  fingerprintInOrder(aggs, profiles, ctx);
  assert.deepEqual([profiles.history("snd:a@x.example"), profiles.history("snd:s@y.example")], [1, 0]);
  assert.deepEqual([...profiles.contacted.keys()], ["c@fabrikam.com", "fabrikam.com"]);
  assert.equal(profiles.popularity("tpls", "one two"), 1);
  assert.equal(profiles.popularity("tpls", "one two", "snd:a@x.example"), 0);
  const copy = Profiles.fromDict(loads(canonical(profiles.toDict())), ctx.cfg);
  same(copy.toDict(), profiles.toDict());
  copy.evict(copy.window_end + 31 * 86400);
  assert.deepEqual([copy.entities.size, copy.contacted.size, copy.used.tpls.size], [0, 0, 0]);
});
