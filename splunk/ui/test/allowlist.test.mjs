// src/engine/allowlist.js against the Python results (generated/vectors.json) and its own rules.
import test from "node:test";
import assert from "node:assert/strict";

import V from "../src/engine/generated/vectors.json" with { type: "json" };
import { FORMATS, MAX_BYTES, MESSAGES, Matcher, apply, canonical, csvCell, digest, exportText, merge, parseItem, parseText, suppressed }
  from "../src/engine/allowlist.js";
import { canonical as canon } from "../src/engine/jsonio.js";

const entry = (item, more = {}) => canonical([{ item, ...more }])[0];
const codes = (list) => list.map((e) => e.code);

test("files: the same entries, errors, digest and exports as Python", () => {
  assert.ok(V.allowlist.length > 5);
  for (const c of V.allowlist) {
    const r = parseText(c.text, c.format);
    assert.equal(canon(r), canon(c.result), c.text);
    assert.equal(digest(r.entries), c.digest);
    for (const f of FORMATS) assert.equal(exportText(r.entries, f), c.export[f]);
  }
});

test("items: kinds, canonical text and refusals", () => {
  const ok = [["A@Contoso.com", "a@contoso.com", "address"], ["@fabrikam.com", "fabrikam.com", "domain"], ["203.0.113.7", "203.0.113.7/32", "ip"],
    ["2001:DB8:0:0::/64", "2001:db8::/64", "ip"], ["1:0:0:2:0:0:0:3", "1:0:0:2::3/128", "ip"]];
  for (const [text, item, kind] of ok) assert.deepEqual(parseItem(text), { item, kind, code: null, broad: false });
  const bad = { "": "empty", "a@b": "address", "01.2.3.4": "ip", "1::2::3": "ip", "::ffff:1.2.3.4": "ip", "10.0.0.0/8": "too_broad", "co.uk": "too_broad",
    "203.0.113.7/24": "host_bits", "*.a.com": "domain" };
  for (const [text, code] of Object.entries(bad)) assert.equal(parseItem(text).code, code, text);
  assert.equal(parseItem("gmail.com").broad, true);
});

test("bytes: encoding, size and byte-order mark", () => {
  const bytes = (s) => new TextEncoder().encode(s);
  assert.deepEqual(parseText(bytes("\ufefffabrikam.com # x")).entries, [entry("fabrikam.com", { reason: "x" })]);
  assert.deepEqual(parseText(bytes("fabrikam.com # x").buffer).errors, []);
  assert.deepEqual(codes(parseText(new Uint8Array([0x61, 0xff])).errors), ["encoding"]);
  assert.deepEqual(codes(parseText("a\ud800").errors), ["encoding"]);
  assert.deepEqual(codes(parseText(new Uint8Array(MAX_BYTES + 1)).errors), ["too_large"]);
  assert.throws(() => parseText(5), TypeError);
  assert.throws(() => parseText("x", "xls"), /format must be one of/);
});

test("hostile input: forbidden keys, depth, formulas and invisible characters", () => {
  assert.deepEqual(codes(parseText('{"version":1,"__proto__":{},"entries":[]}').errors), ["forbidden_key"]);
  assert.deepEqual(codes(parseText('{"version":1,"entries":[{"item":"a.com","constructor":"x"}]}').errors), ["forbidden_key"]);
  assert.equal(parseText('{"version":1,"entries":[[[[]]]]}').errors[0].message, MESSAGES.json_depth);
  assert.equal(csvCell("=1+1"), "'=1+1");
  const sly = canonical([{ item: "a.com", reason: "=cmd|x" }, { item: "b.com", reason: "'=x" }]);
  assert.deepEqual(parseText(exportText(sly, "csv"), "csv").entries, sly);
  assert.equal(parseText("a.com # x\u202e\u200by").entries[0].reason, "xy");
});

test("merge: incoming reasons win, dates stay, replace removes", () => {
  const cur = canonical([{ item: "a.com", reason: "old", added: "2026-01-01" }, { item: "b.com", reason: "same" }]);
  const inc = [{ item: "a.com", reason: "new" }, { item: "b.com", reason: "same" }, { item: "c.com" }];
  const m = merge(cur, inc);
  assert.deepEqual(m.entries.map((e) => [e.item, e.reason, e.added]), [["a.com", "new", "2026-01-01"], ["b.com", "same", null], ["c.com", "", null]]);
  assert.deepEqual([m.diff.added.length, m.diff.changed.length, m.diff.unchanged.length, m.diff.removed.length], [1, 1, 1, 0]);
  assert.deepEqual(merge(cur, [{ item: "c.com" }], "replace").diff.removed.map((e) => e.item), ["a.com", "b.com"]);
  const many = Array.from({ length: 10001 }, (_, i) => ({ item: `d${i}.example` }));
  assert.deepEqual([merge(cur, many).errors[0].code, merge(cur, many).entries], ["too_many", cur]);
  assert.deepEqual(canonical([null, 5, { item: 3 }, { item: "x y" }]), []);
});

test("matching: address, domain, then every source address", () => {
  const m = new Matcher(canonical([{ item: "bounce-4711@a.com" }, { item: "a.com" }, { item: "x.a.com" }, { item: "198.51.100.0/24" }, { item: "198.51.100.7" }]));
  const item = (...a) => m.entity(...a)?.item ?? null;
  assert.equal(item("snd:bounce-#@a.com"), "bounce-4711@a.com");
  assert.equal(item("snd:u@y.x.a.com"), "x.a.com");
  assert.equal(item("dom:b.com", ["198.51.100.7"], 1, 0), "198.51.100.7/32");
  assert.equal(item("dom:b.com", ["198.51.100.7", "198.51.100.8"], 2, 0), "198.51.100.0/24");
  assert.equal(item("dom:b.com", ["198.51.100.7"], 2, 0), null);       // the list was cut
  assert.equal(item("dom:b.com", ["198.51.100.7"], 1, 1), null);       // mail without an address
  assert.equal(item("net:198.51.100.0/24"), "198.51.100.0/24");
  assert.equal(item("rcp:jane@a.com"), null);
});

function report() {
  const anomaly = (entity, risk, signals, more = {}) => ({ entity, own: false, start: 1, campaign: null, analysis: { risk_score: risk },
    signals: signals.map(([kind, severity]) => ({ kind, severity })), features: { nets: ["198.51.100.0/24"], source_ips: ["198.51.100.7"], n_ips: 1, no_ip: 0 }, ...more });
  const row = (key, anomalies, max_risk) => ({ key, anomalies, max_risk, messages: 1, source_ips: ["198.51.100.7"], n_ips: 1, no_ip: 0 });
  return { window: { end: "2026-12-14T23:00:00Z" }, campaigns: [{ id: "K0001", kill_chain: { full_chain: true } }],
    anomalies: [anomaly("snd:a@bad.example", 9, [["credential_lure", 2]], { campaign: "K0001" }), anomaly("snd:b@ok.example", 5, [["credential_lure", 2]]),
      anomaly("snd:c@own.example", 4, [["own_domain_spoof", 2]]), anomaly("snd:d@other.example", 3, [["message_burst", 2]])],
    senders: [row("a@bad.example", 1, 9), row("b@ok.example", 1, 5)], domains: [row("bad.example", 1, 9), row("ok.example", 1, 5)], networks: [row("198.51.100.0/24", 4, 9)] };
}

test("apply: marks, ranks last, never hides a conflict, and undoes itself", () => {
  const r = apply(report(), [{ item: "ok.example" }, { item: "bad.example" }, { item: "own.example" }, { item: "other.example", expires: "2026-12-13" }]);
  assert.deepEqual(r.anomalies.map((a) => a.entity), ["snd:a@bad.example", "snd:c@own.example", "snd:d@other.example", "snd:b@ok.example"]);
  assert.deepEqual(r.anomalies.map((a) => a.allowlisted?.conflicts ?? null), [["full_chain"], ["own_domain_spoof"], null, []]);
  assert.deepEqual(r.anomalies.map(suppressed), [false, false, false, true]);
  assert.deepEqual([r.allowlist.active, r.allowlist.expired, r.allowlist.suppressed], [3, 1, { anomalies: 1, rows: 2 }]);
  assert.deepEqual(r.allowlist.conflicts.map((c) => c.reason), ["full_chain", "own_domain_spoof"]);
  assert.deepEqual(r.domains.map((d) => d.key), ["bad.example", "ok.example"]);
  assert.equal(r.networks[0].allowlisted, undefined);
  const again = canon(apply(structuredClone(r), [{ item: "ok.example" }, { item: "bad.example" }, { item: "own.example" }, { item: "other.example", expires: "2026-12-13" }]));
  assert.equal(again, canon(r));
  assert.equal(canon(apply(r, [])), canon(report()));
  // an IP entry is no claim: only the threat list, a look-alike or a full chain hold against it
  assert.deepEqual(apply(report(), [{ item: "198.51.100.0/24" }]).anomalies.filter((a) => !suppressed(a)).map((a) => a.entity), ["snd:a@bad.example"]);
});

test("address rows: only an IP entry vouches for them, by the findings they carry; a report without them still works", () => {
  const ip = (key, sessions, more = {}) => ({ key, sessions, anomalies: sessions.length, max_risk: sessions.length ? 5 : null, messages: 1, threat_list: null, ...more });
  const make = () => {
    const r = report();
    r.anomalies.forEach((a, i) => { a.session_id = `s${i}`; });          // s0 is in a full chain, s1 is not
    r.ips = [ip("198.51.100.7", ["s0", "s1"]), ip("198.51.100.8", ["s1"]), ip("198.51.100.9", [], { threat_list: "address" }), ip("203.0.113.5", ["s1"])];
    return apply(r, []);
  };
  const r = apply(make(), [{ item: "198.51.100.0/24" }]);
  assert.deepEqual(Object.fromEntries(r.ips.map((x) => [x.key, x.allowlisted?.conflicts ?? null])),
    { "198.51.100.7": ["full_chain"], "198.51.100.8": [], "198.51.100.9": ["threat_list"], "203.0.113.5": null });
  assert.equal(r.ips.at(-1).key, "198.51.100.8");                       // hidden rows rank last
  assert.equal(canon(apply(r, [])), canon(make()));
  assert.ok(apply(make(), [{ item: "bad.example" }, { item: "ok.example" }]).ips.every((x) => !x.allowlisted));
  assert.ok(!("ips" in apply(report(), [{ item: "198.51.100.0/24" }])));
});
