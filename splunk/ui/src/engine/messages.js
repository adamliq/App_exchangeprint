// messages.py in the browser: recipient rows of one trace id -> Message, with its direction; own
// (accepted) domains.
//
// Message: {key, again, mid, org, ts, sender, sender_key, sdom, sreg, own, bounce, srs, subject, tpl,
// lures [], reply, forward, size, ip, net, ipc, direction, rcpts [[address, status, ts]], groups [],
// n_ok, n_blocked, n_failed, n_other}; the fields are explained in messages.py.
import { domainOf, inDomains, ipClass, isFreemail, push, registrable, subnetOf } from "./config.js";
import { BLOCKED, FAILED, OK, STRUCTURAL, compareRows } from "./parser.js";
import { cmpStr, pyCmp, sorted } from "./pystr.js";

// Inference of the own domains, see messages.py
const OWN_FIRST_SHARE = 0.05, OWN_MESSAGES = 5, OWN_SHARE = 0.0002, OWN_OPPOSITE = 3, OWN_MAX = 50;
const LONE_OWN = 5;                       // one address: at most this many recipient domains are taken as own
const TENANT_SUFFIXES = [".onmicrosoft.com", ".onmicrosoft.us"];

// --------------------------------------------------------------------------- own domains

/** {domains: sorted list, source: "configured" | "inferred"}. The tenant's own `*.onmicrosoft.com`
 * name (the Organization of the rows) always belongs to it. `lone`: the rows are the mail of one source
 * address, a poor base for this. */
export function ownDomains(rows, cfg, lone = false) {
  const orgs = new Set(rows.map((r) => r.org).filter(Boolean));
  const tenant = [...orgs].filter((o) => TENANT_SUFFIXES.some((s) => o.endsWith(s)));
  if (cfg.own_domains.length) {
    return { domains: sorted(new Set([...tenant, ...cfg.own_domains])), source: "configured" };
  }
  const few = lone ? loneOwn(rows, tenant) : null;
  if (few) return { domains: sorted(new Set([...tenant, ...few])), source: "inferred" };
  const parties = new Map();                // message -> the domains it names
  for (const r of rows) {
    let p = parties.get(r.key);
    if (!p) parties.set(r.key, p = new Set([domainOf(r.sender)]));
    p.add(domainOf(r.recipient));
  }
  const kinds = new Map();                  // the same set of domains -> [domains, messages]
  for (const p of parties.values()) {
    p.delete("");
    const doms = [...p].sort(cmpStr), k = doms.join(" ");
    const seen = kinds.get(k);
    if (seen) seen[1]++; else kinds.set(k, [doms, 1]);
  }
  return { domains: sorted(new Set([...tenant, ...cover([...kinds.values()], orgs)])), source: "inferred" };
}

/** The own domains behind the mail of one address: those that bear the tenant's name (among the
 * recipients first: a look-alike sends), else the recipients', when they are few and none is free mail:
 * an address that is investigated mostly writes to the organisation. Else null. */
function loneOwn(rows, tenant) {
  const to = [...new Set(rows.map((r) => domainOf(r.recipient)))].filter(Boolean);
  const names = new Set(tenant.map((t) => t.split(".", 1)[0]));
  const named = [...to, ...rows.map((r) => domainOf(r.sender))].filter((d) => d && names.has(registrable(d).split(".", 1)[0]));
  if (named.length) return named.some((d) => to.includes(d)) ? named.filter((d) => to.includes(d)) : named;
  return to.some(isFreemail) || new Set(to.map(registrable)).size > LONE_OWN ? null : to;
}

/** Every message of a tenant has an own domain among its parties. So the domain that is a party to
 * most messages is own; then the one in most of the messages that are still unexplained, and so on.
 * A correspondent's domain only ever stands opposite an own one, so it is never left over. Ties:
 * more domains opposite it, then the name. `kinds`: [[domains, messages]]. */
export function cover(kinds, orgs) {
  const total = kinds.reduce((n, k) => n + k[1], 0);
  const candidates = new Set([...orgs, ...kinds.flatMap((k) => k[0])].filter((d) => d && !isFreemail(d)));
  let left = kinds.map(([k, n]) => [n, new Set(k.map(registrable)), new Set(k.flatMap((d) => parents(d, candidates)))]);
  const found = [];
  while (found.length < OWN_MAX) {
    const count = new Map(), opposite = new Map();
    for (const [n, regs, doms] of left) {
      for (const d of doms) {
        count.set(d, (count.get(d) ?? 0) + n);
        if (!opposite.has(d)) opposite.set(d, new Set());
        const own = registrable(d), across = opposite.get(d);
        for (const x of regs) if (x !== own) across.add(x);
      }
    }
    const least = found.length ? Math.max(OWN_MESSAGES, OWN_SHARE * total) : OWN_FIRST_SHARE * total;
    let best = null;
    for (const [d, n] of count) {
      const across = opposite.get(d).size;
      if (n < least || found.length && across < OWN_OPPOSITE) continue;
      const rank = [-n, -across, d];
      if (!best || pyCmp(rank, best) < 0) best = rank;
    }
    if (!best) break;
    found.push(best[2]);
    left = left.filter((x) => !x[2].has(best[2]));
  }
  return found;
}

/** The candidates that are `domain` or above it. */
function parents(domain, candidates) {
  const out = [];
  while (domain) {
    if (candidates.has(domain)) out.push(domain);
    const i = domain.indexOf(".");
    domain = i >= 0 ? domain.slice(i + 1) : "";
  }
  return out;
}

// ------------------------------------------------------------------------------ messages

/** A null sender says nothing: such mail is judged by its recipient alone. */
function directionOf(ownSender, none, ownRcpt) {
  if (none) return ownRcpt ? "inbound" : "outbound";
  if (ownSender) return ownRcpt ? "internal" : "outbound";
  return ownRcpt ? "inbound" : "relay";
}

/** `m` with these recipients and the counts that follow from them. */
function withRcpts(m, rcpts, groups) {
  m.rcpts = rcpts;
  m.groups = groups;
  const count = (set) => rcpts.reduce((n, r) => n + set.has(r[1]), 0);
  m.n_ok = count(OK);
  m.n_blocked = count(BLOCKED);
  m.n_failed = count(FAILED);
  m.n_other = rcpts.length - m.n_ok - m.n_blocked - m.n_failed;
  return m;
}

const triples = (rows) => rows.map((x) => [x.recipient, x.status, x.ts]).sort(pyCmp);

function messageOf(rows, own) {
  rows.sort((a, b) => compareRows(a, b) || cmpStr(a.recipient, b.recipient));
  const r = rows[0];
  let sender = r.sender, sdom = domainOf(sender), ownSender = inDomains(sdom, own);
  // one of our mailboxes forwards: it is the one sending; our own mail system is nobody
  if (ownSender) sender = r.bounce ? "" : r.via_addr || sender;
  if (!sender) { sdom = ""; ownSender = false; }
  let rcpts = triples(rows.filter((x) => !STRUCTURAL.has(x.status)));
  if (!rcpts.length) rcpts = triples(rows);       // nothing but structural rows: they are all there is
  const groups = rows.filter((x) => x.status === "expanded").map((x) => x.recipient).sort(cmpStr);
  const m = { key: r.key, again: false, mid: r.mid, org: r.org, ts: r.ts, sender,
    sender_key: ownSender || !sender ? sender : r.sender_key, sdom, sreg: registrable(sdom), own: ownSender,
    bounce: r.bounce, srs: r.srs, subject: r.subject, tpl: r.tpl, lures: r.lures, reply: r.reply,
    forward: r.forward, size: rows.reduce((n, x) => Math.max(n, x.size), 0), ip: r.ip, net: subnetOf(r.ip),
    ipc: ipClass(r.ip), direction: "", rcpts: [], groups: [], n_ok: 0, n_blocked: 0, n_failed: 0, n_other: 0 };
  const inside = rcpts.filter((x) => inDomains(domainOf(x[0]), own));
  if (!inside.length || inside.length === rcpts.length) {
    m.direction = directionOf(ownSender, !sender, inside.length > 0);
    return [withRcpts(m, rcpts, groups)];
  }
  const outside = rcpts.filter((x) => !inDomains(domainOf(x[0]), own));
  const half = (suffix, part, isOwn) => withRcpts({ ...m, key: m.key + suffix, again: !isOwn,
    direction: directionOf(ownSender, !sender, isOwn) }, part, isOwn ? groups : []);
  return [half("/i", inside, true), half("/x", outside, false)];
}

/** Messages sorted by (time, key). A message to own and external recipients becomes two halves, so
 * that each has one direction; `again` marks the second, which nothing counts as a message. */
export function build(rows, cfg, own) {
  own = new Set(own);
  const byKey = new Map();
  for (const r of rows) push(byKey, r.key, r);
  const out = [];
  for (const group of byKey.values()) out.push(...messageOf(group, own));
  return out.sort((a, b) => a.ts - b.ts || cmpStr(a.key, b.key));
}
