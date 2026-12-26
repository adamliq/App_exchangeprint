// What a typed search means, and what it finds in a report.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { checkSearch, lookup, senderKey } from "../src/ui/model/lookup.js";
import { overlaps, parseNet } from "../src/ui/model/ip.js";
import { ReportModel } from "../src/ui/model/report.js";

const model = new ReportModel(JSON.parse(readFileSync(new URL("fixtures/report.json", import.meta.url), "utf8")));
const kind = (q) => { const r = checkSearch(q); return r.ok ? `${r.kind} ${r.value}` : "bad"; };

test("the kind of a search", () => {
  assert.equal(kind(" Jane.Doe@Contoso.com "), "address jane.doe@contoso.com");
  assert.equal(kind("<jane.doe@contoso.com>"), "address jane.doe@contoso.com");
  assert.equal(kind("@fabrikam.com"), "domain fabrikam.com");
  assert.equal(kind("mail.fabrikam.co.uk"), "domain mail.fabrikam.co.uk");
  assert.equal(kind("203.0.113.0/24"), "ip 203.0.113.0/24");
  assert.equal(kind("2001:db8::/48"), "ip 2001:db8::/48");
  assert.equal(kind("snd:a@b.com"), "entity snd:a@b.com");
  assert.equal(kind("k0001"), "campaign K0001");
  assert.equal(kind("verify your account"), "text verify your account");
  assert.equal(kind("invoice"), "text invoice");
});
test("bad input gets a message, not a wrong search", () => {
  for (const q of ["", "  ", "ab", "300.1.1.1", "10.0.0.0/99", "1:2:3", "snd:", "x".repeat(321)]) {
    const r = checkSearch(q);
    assert.equal(r.ok, false, q);
    assert.ok(r.message.length > 10);
  }
});
test("ranges overlap only within one address family", () => {
  const o = (a, b) => overlaps(parseNet(a), parseNet(b));
  assert.equal(o("198.51.100.7", "198.51.100.0/24"), true);
  assert.equal(o("198.51.0.0/16", "198.51.100.0/24"), true);
  assert.equal(o("198.51.101.1", "198.51.100.0/24"), false);
  assert.equal(o("::/0", "198.51.100.0/24"), false);
  assert.equal(o("2001:db8::1", "2001:db8::/64"), true);
});
test("sender keys fold the changing parts of an address, as the engine does", () => {
  assert.equal(senderKey("bounce-1a2b3c4d@mail.example"), "bounce-#@mail.example");
  assert.equal(senderKey("ticket12345@x.example"), "ticket#@x.example");
  assert.equal(senderKey("deadbeef@x.example"), "deadbeef@x.example");
  assert.equal(senderKey("ab12@123456.example"), "ab12@123456.example");
});
test("a domain finds its sender, sessions, recipients and campaign", () => {
  const f = lookup(model, "c0ntoso-login.com");
  assert.deepEqual(f.senders.map((s) => s.key), ["ms-security@c0ntoso-login.com"]);
  assert.deepEqual(f.domains.map((s) => s.key), ["c0ntoso-login.com"]);
  assert.deepEqual(f.networks.map((s) => s.key), ["198.51.100.0/24"]);
  assert.deepEqual(f.campaigns, ["K0001"]);
  assert.equal(f.mailboxes.length, 12);
  assert.equal(f.maxRisk, 10);
  assert.ok(f.sessions.some((s) => s.entity === "snd:alex.wilber@contoso.com"), "the reply is found through its edges");
});
test("a domain never matches a name that only ends the same way", () => {
  assert.equal(lookup(model, "ntoso.com").senders.length, 0);
  assert.equal(lookup(model, "login.com").domains.length, 0);
});
test("subject words, networks, campaigns and entities", () => {
  assert.ok(lookup(model, "parcel is waiting").senders.length === 4);
  assert.deepEqual(lookup(model, "198.51.100.7").networks.map((s) => s.key), ["198.51.100.0/24"]);
  assert.ok(lookup(model, "K0002").sessions.every((s) => s.campaign === "K0002"));
  const e = lookup(model, "rcp:megan.bowen@contoso.com");
  assert.equal(e.mailboxes[0].address, "megan.bowen@contoso.com");
  assert.equal(lookup(model, "nobody@nowhere.example").sessions.length, 0);
});
