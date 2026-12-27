// aggregate.py in the browser: session -> SessionAgg (exact counts, capped counters, pace, edges);
// then the marks that need more than one session.
//
// Shapes, here and in the other engine modules: fields have their Python names; a dict whose keys
// are data is a Map (`status, directions, senders, sdoms, rcpts, rdoms, nets, ips, tpls, subjects,
// lures, ext_bytes, tpl_own_rcpts, tpl_lures` and the `status` of an edge), one with fixed keys a
// plain object (`ok, marks`, an edge). jsonio.canonical writes both the same way; jsonio.plain
// turns Maps into objects.
//
// Caps cut evidence, never counts: a counter keeps its 256 busiest keys and folds the rest into
// "(other)", while the n_* fields are exact. Pace is measured over messages, never rows.
import { claimed, domainOf, isFreemail, push, registrable } from "./config.js";
import { STRONG_LURES } from "./lexicons.js";
import { BLOCKED, FAILED, OK, tplWords } from "./parser.js";
import { round6 } from "./pyfmt.js";
import { cmpStr, pyCmp, sorted } from "./pystr.js";
import { sessionize } from "./sessionize.js";
import { markWordings } from "./wording.js";

export const OTHER = "(other)";
const MAX_KEYS = 256;
const MAX_EDGES = 25;
const MAX_RELATED = 16;
const HOUR = 3600;
const MIN_PERIOD = 60;             // seconds; a faster regular stream is a queue being emptied
const ALARMING = ["bank_details", "credential", "giftcard", "payroll"];      // lures that need no second one
const ROUTINE_DAYS = 4;            // a template on this many days of a first baseline is routine mail

/** Counter[key] += n */
export const bump = (map, key, n = 1) => { map.set(key, (map.get(key) ?? 0) + n); };
/** dict(sorted(d.items())) for text keys */
export const sortedMap = (map) => new Map([...map].sort((a, b) => cmpStr(a[0], b[0])));
/** The busiest keys first, ties by name: [[key, n]] */
export const busiest = (map) => [...map].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0]));

/** Counter values are messages unless stated; `status` counts rows. A message to own and external
 * recipients has two halves: it counts once, but in both its `directions`. */
export class SessionAgg {
  constructor(sid, entity, kind, display, own, freemail, start, end) {
    this.session_id = sid;
    this.entity = entity;
    this.kind = kind;                  // snd | dom | net | rcp
    this.display = display;
    this.own = own;                    // an own sender, or an own mailbox (rcp:)
    this.freemail = freemail;          // the sender (snd:) uses a freemail domain
    this.start = start;
    this.end = end;
    this.messages = this.recipients = 0;                      // recipients: rows
    this.status = this.directions = null;
    this.senders = this.sdoms = null;  // addresses; registrable domains
    this.rcpts = this.rdoms = null;
    this.nets = this.ips = null;       // usable networks and addresses only
    this.tpls = null;
    this.subjects = new Map();         // template -> redacted sample
    this.lures = null;
    this.hours = [];                   // UTC
    this.n_senders = this.n_sdoms = this.n_rcpts = this.n_own_rcpts = this.n_ext_rcpts = 0;      // exact
    this.n_failed_rcpts = this.n_rdoms = this.n_nets = this.n_ips = this.n_tpls = 0;
    this.bytes = this.size_max = 0;
    this.bytes_ext = 0;                // of messages an external recipient got
    this.ext_bytes = null;             // external recipient -> bytes
    this.tpl_own_rcpts = null;         // template -> own recipients
    this.tpl_lures = new Map();        // template -> lures []
    this.max_10m = this.max_1h = 0;    // most messages in `burst_window`, in `bomb_window`
    this.max_rcpt_1h = 0;              // own sender: external recipients; else own recipients
    this.gap_median = this.gap_cv = this.period_s = null;
    this.reply_n = 0;                  // messages that claim to be a reply or a forward
    this.bounce_n = this.groups_n = 0;
    this.first_block = this.first_ok = null;
    this.ok = null;                    // what delivered mail used: {rcpts, rdoms, nets, tpls, hours}, sorted lists
    this.edges = [];
    this.marks = {};
    this.related = [];
    this.known_contact = false;        // own mailboxes wrote to it earlier in this batch
    this.out_nets = [];                // of `nets`: it also wrote to outsiders from
    this.msgs = [];                    // views; never exported
  }

  /** What the entity string names: an address, a domain or a network. */
  get address() { return this.entity.slice(4); }

  /** dataclasses.asdict without `msgs` */
  toDict() {
    const { msgs, ...rest } = this;
    return rest;
  }
}

// ------------------------------------------------------------------------------ one session

/** The busiest MAX_KEYS keys (ties by name), the rest under OTHER, sorted by key. */
function cap(c) {
  if (c.size <= MAX_KEYS) return sortedMap(c);
  const top = busiest(c);
  const out = sortedMap(top.slice(0, MAX_KEYS));
  out.set(OTHER, top.slice(MAX_KEYS).reduce((n, kv) => n + kv[1], 0));
  return out;
}

/** Most events within `window` seconds; `times` ascending. */
export function maxInWindow(times, window) {
  let best = 0, first = 0;
  for (let i = 0; i < times.length; i++) {
    while (times[i] - times[first] > window) first++;
    best = Math.max(best, i - first + 1);
  }
  return best;
}

/** Most distinct keys within `window` seconds; `events` [[time, key]] in time order. */
export function maxDistinctInWindow(events, window) {
  let best = 0, first = 0;
  const live = new Map();
  for (const [t, key] of events) {
    bump(live, key);
    while (t - events[first][0] > window) {
      const old = events[first++][1], n = live.get(old) - 1;
      if (n) live.set(old, n); else live.delete(old);
    }
    best = Math.max(best, live.size);
  }
  return best;
}

function pace(a, times, ctx) {
  const cfg = ctx.cfg;
  a.max_10m = maxInWindow(times, cfg.burst_window);
  a.max_1h = maxInWindow(times, cfg.bomb_window);
  const n = times.length - 1;
  if (n < 1) return;
  const gaps = Float64Array.from({ length: n }, (_, i) => times[i + 1] - times[i]);
  const ordered = gaps.slice().sort();
  a.gap_median = round6((ordered[(n - 1) >> 1] + ordered[n >> 1]) / 2);
  const mean = (times[n] - times[0]) / n;
  if (n < 2 || mean <= 0) return;
  let sum = 0;
  for (const g of gaps) sum += (g - mean) * (g - mean);
  a.gap_cv = round6(Math.sqrt(sum / n) / mean);
  if (n >= cfg.beacon_min && mean >= MIN_PERIOD && a.gap_cv <= cfg.beacon_cv) a.period_s = round6(mean);
}

/** The one address behind a VERP-collapsed key, else the key itself. */
function displayOf(s) {
  if (s.kind === "snd") {
    const one = s.views[0].message.sender;
    if (s.views.every((v) => v.message.sender === one)) return one || "<>";
  }
  return s.entity.slice(4);
}

const setDefault = (map, key, value) => { if (!map.has(key)) map.set(key, value); };
const addTo = (map, key, value) => { const s = map.get(key); if (s) s.add(value); else map.set(key, new Set([value])); };

/** Everything one session says about itself. */
export function aggregate(s, ctx) {
  const lead = s.views[0].message;
  const a = new SessionAgg(s.session_id, s.entity, s.kind, displayOf(s),
    s.kind === "rcp" || s.kind === "snd" && lead.own, s.kind === "snd" && isFreemail(lead.sdom), s.start, s.end);
  a.msgs = s.views;
  const times = s.views.filter((v) => !v.message.again).map((v) => v.message.ts);
  a.messages = times.length;
  const [status, directions, senders, sdoms, rcpts, rdoms, nets, ips, tpls, lures, extBytes, tplOwn, edges] =
    Array.from({ length: 13 }, () => new Map());
  const ok = { rcpts: new Set(), rdoms: new Set(), nets: new Set(), tpls: new Set(), hours: new Set() };
  const hours = new Set(), ownRcpts = new Set(), failed = new Set();
  const paceRcpts = [];                         // recipients on the other side of the border
  for (const { message: m, rcpts: seen } of s.views) {
    const hour = Math.floor(m.ts / HOUR) % 24;
    hours.add(hour);
    bump(directions, m.direction);
    if (!m.again) {
      bump(senders, m.sender || "<>");
      if (m.sreg) bump(sdoms, m.sreg);
      if (m.ipc === "public") { bump(nets, m.net); bump(ips, m.ip); }
      if (m.tpl) {
        bump(tpls, m.tpl);
        setDefault(a.subjects, m.tpl, m.subject);
        setDefault(a.tpl_lures, m.tpl, m.lures);
      }
      for (const k of m.lures) bump(lures, k);
      a.bytes += m.size;
      a.size_max = Math.max(a.size_max, m.size);
      a.reply_n += m.reply || m.forward;
      a.bounce_n += m.bounce;
      a.groups_n += m.groups.length > 0;
    }
    const inside = m.direction === "inbound" || m.direction === "internal";      // its recipients are ours
    let got = false, blocked = false;
    const doms = new Set();
    for (const [addr, st] of seen) {
      a.recipients++;
      bump(status, st);
      bump(rcpts, addr);
      const dom = registrable(domainOf(addr));
      doms.add(dom);
      if (inside) {
        ownRcpts.add(addr);
        if (m.tpl) addTo(tplOwn, m.tpl, addr);
      }
      if (inside !== a.own) paceRcpts.push([m.ts, addr]);
      if (OK.has(st)) {
        got = true;
        ok.rcpts.add(addr);
        ok.rdoms.add(dom);
        if (!inside) bump(extBytes, addr, m.size);
      }
      blocked ||= BLOCKED.has(st);
      if (FAILED.has(st)) failed.add(addr);
      const key = `${m.sender}\n${addr}\n${m.tpl}`;
      let e = edges.get(key);
      if (!e) {
        edges.set(key, e = { sender: m.sender, recipient: addr, template: m.tpl, subject: m.subject,
          status: new Map(), messages: 0, bytes: 0, first: m.ts, last: m.ts });
      }
      bump(e.status, st);
      e.messages++;
      e.bytes += m.size;
      e.last = m.ts;
    }
    for (const d of doms) bump(rdoms, d);
    if (blocked && a.first_block === null) a.first_block = m.ts;
    if (got) {
      a.first_ok ??= m.ts;
      if (!inside) a.bytes_ext += m.size;
      ok.hours.add(hour);
      if (m.ipc === "public") ok.nets.add(m.net);
      if (m.tpl) ok.tpls.add(m.tpl);
    }
  }
  a.status = sortedMap(status);
  a.directions = sortedMap(directions);
  a.lures = sortedMap(lures);
  a.hours = sorted(hours);
  a.n_senders = senders.size; a.n_sdoms = sdoms.size; a.n_rcpts = rcpts.size;
  a.n_own_rcpts = ownRcpts.size; a.n_ext_rcpts = rcpts.size - ownRcpts.size;
  a.n_failed_rcpts = failed.size; a.n_rdoms = rdoms.size;
  a.n_nets = nets.size; a.n_ips = ips.size; a.n_tpls = tpls.size;
  a.senders = cap(senders); a.sdoms = cap(sdoms); a.rcpts = cap(rcpts); a.rdoms = cap(rdoms);
  a.nets = cap(nets); a.ips = cap(ips); a.tpls = cap(tpls); a.ext_bytes = cap(extBytes);
  const shown = [...a.tpls.keys()].filter((t) => t !== OTHER);
  a.subjects = new Map(shown.map((t) => [t, a.subjects.get(t)]));
  a.tpl_lures = new Map(shown.map((t) => [t, [...a.tpl_lures.get(t)]]));
  a.tpl_own_rcpts = new Map(shown.filter((t) => tplOwn.has(t)).map((t) => [t, tplOwn.get(t).size]));
  a.ok = Object.fromEntries(Object.entries(ok).map(([k, x]) => [k, sorted(x)]));
  pace(a, times, ctx);
  a.max_rcpt_1h = maxDistinctInWindow(paceRcpts, HOUR);
  a.edges = [...edges.values()].sort((x, y) => y.messages - x.messages || cmpStr(x.sender, y.sender)
    || cmpStr(x.recipient, y.recipient) || cmpStr(x.template, y.template)).slice(0, MAX_EDGES);
  for (const e of a.edges) e.status = sortedMap(e.status);
  return a;
}

// ------------------------------------------------------------------------- the whole batch

/** Messages -> marked session aggregates, ordered by (start, entity). `profiles` is the history
 * before this batch (empty for a first baseline). */
export function build(messages, ctx, profiles) {
  const aggs = sessionize(messages, ctx.cfg, ctx.target && ((e) => ctx.target.keepEntity(e))).map((s) => aggregate(s, ctx));
  relate(aggs);
  mark(aggs, messages, profiles, ctx);
  return aggs;
}

/** `related`: a primary session's copies and a copy's primary sessions, by shared messages. */
function relate(aggs) {
  const primary = new Map();
  aggs.forEach((a, i) => { if (a.kind === "snd") for (const v of a.msgs) primary.set(v.message.key, i); });
  const shared = aggs.map(() => new Map());
  aggs.forEach((a, i) => {
    if (a.kind === "snd") return;
    for (const v of a.msgs) {
      if (v.message.again) continue;
      const j = primary.get(v.message.key);
      bump(shared[i], j);
      bump(shared[j], i);
    }
  });
  aggs.forEach((a, i) => {
    a.related = [...shared[i]].map(([j, n]) => [n, aggs[j].session_id])
      .sort((x, y) => y[0] - x[0] || cmpStr(x[1], y[1])).slice(0, MAX_RELATED).map((x) => x[1]);
  });
}

/** Fill `known_contact`, `out_nets` and `marks`. Judged within the batch; `profiles` only says what
 * is usual. In a targeted run the mail of own mailboxes is not here, so nothing is said about it. */
export function mark(aggs, messages, profiles, ctx) {
  const first = markContacts(aggs, messages);
  const usual = usualTemplates(messages, profiles, ctx);
  markDistributed(aggs, messages, usual, first, profiles, ctx);
  markAfterBlock(aggs, messages, usual, profiles, ctx);
  markForged(aggs, messages, usual, profiles);
  markWordings(aggs, messages, profiles, ctx, (who, ts) => wroteTo(first, who, ts), maxDistinctInWindow);
  if (ctx.target) return;
  markForwarding(aggs, messages, ctx);
  markReplies(aggs, profiles, ctx);
}

/** -> a test for templates that say nothing about a campaign: blank or one word, popular in the
 * baseline or, while the first one is built, seen on ROUTINE_DAYS days of this batch. A run without
 * a baseline learns nothing from its batch: an attacker can repeat a subject for days. */
function usualTemplates(messages, profiles, ctx) {
  const days = new Map();
  if (!profiles.n_sessions && !ctx.cold) for (const m of messages) addTo(days, m.tpl, Math.floor(m.ts / 86400));
  return (tpl) => tplWords(tpl) < 2 || (days.get(tpl)?.size ?? 0) >= ROUTINE_DAYS || profiles.usualTemplate(tpl);
}

/** -> when an own mailbox first wrote to each external address and domain (a Map). */
function markContacts(aggs, messages) {
  const first = new Map(), outNets = new Map();              // outNets: own sender -> networks
  for (const m of messages) {
    if (m.direction !== "outbound" || !m.sender) continue;
    addTo(outNets, m.sender_key, m.net);
    for (const [addr] of m.rcpts) {
      setDefault(first, addr, m.ts);
      setDefault(first, registrable(domainOf(addr)), m.ts);
    }
  }
  for (const a of aggs) {
    if (a.own && a.kind === "snd") a.out_nets = [...a.nets.keys()].filter((n) => outNets.get(a.address)?.has(n));
    else if (!a.own && (a.kind === "snd" || a.kind === "dom")) a.known_contact = wroteTo(first, a.address, a.start);
  }
  return first;
}

/** An own mailbox wrote to the address, or to its domain unless that is freemail. */
function wroteTo(first, address, before) {
  const dom = registrable(domainOf(address));
  return (first.get(address) ?? before) < before || !isFreemail(dom) && (first.get(dom) ?? before) < before;
}

/** The smallest item by a tuple key; the first one of equals. */
function minBy(list, key) {
  let best = null, at = null;
  for (const x of list) {
    const k = key(x);
    if (at === null || pyCmp(k, at) < 0) { best = x; at = k; }
  }
  return best;
}

/** One subject template sent in from many registrable domains within the window. Only strangers
 * count: many people answer one mail of ours with one subject. That mail is not here in a targeted run,
 * so no reply counts there. */
function markDistributed(aggs, messages, usual, first, profiles, ctx) {
  const cfg = ctx.cfg;
  const byTpl = new Map(), sent = new Map();                 // sent: template -> first own mail with it to the outside
  for (const m of messages) {
    if (m.direction === "outbound") setDefault(sent, m.tpl, m.ts);
    else if (m.direction === "inbound" && m.sender && !m.bounce && m.tpl
      && !(m.reply && (ctx.target || (sent.get(m.tpl) ?? m.ts) < m.ts))
      && profiles.history("snd:" + m.sender_key) < cfg.min_history
      && !wroteTo(first, m.sender, m.ts) && !profiles.wasContacted(m.sender)) push(byTpl, m.tpl, m);
  }
  const hit = new Map();                                     // message key -> mark
  for (const [tpl, ms] of byTpl) {
    if (new Set(ms.map((m) => m.sreg)).size < cfg.distributed_domains || usual(tpl)) continue;
    const domains = maxDistinctInWindow(ms.map((m) => [m.ts, m.sreg]), cfg.distributed_window);
    if (domains < cfg.distributed_domains) continue;
    const nets = new Set(ms.filter((m) => m.ipc === "public").map((m) => m.net)).size;
    for (const m of ms) hit.set(m.key, { template: tpl, domains, nets });
  }
  if (!hit.size) return;
  for (const a of aggs) {
    if (a.kind === "rcp") continue;
    const found = a.msgs.map((v) => hit.get(v.message.key)).filter(Boolean);
    if (found.length) a.marks.distributed = { ...minBy(found, (d) => [-d.domains, d.template]) };
  }
}

/** Mail delivered after other mail of the same sender or template was blocked. An established
 * sender whose template is known does not count: its mail is blocked now and then. */
function markAfterBlock(aggs, messages, usual, profiles, ctx) {
  const window = ctx.cfg.after_block_window;
  const bySender = new Map(), byTpl = new Map();             // -> last block so far
  const hit = new Map();                                     // message key -> [time of the block, basis]
  for (const m of messages) {
    if (m.direction !== "inbound" || !m.sender) continue;
    if (m.n_ok) {
      for (const [table, key, basis] of [[bySender, m.sender_key, "sender"], [byTpl, m.tpl, "template"]]) {
        const t = table.get(key);
        if (t !== undefined && m.ts - t <= window) {
          if (!profiles.routine("snd:" + m.sender_key, m.tpl)) hit.set(m.key, [t, basis]);
          break;
        }
      }
    }
    if (m.n_blocked) {
      bySender.set(m.sender_key, m.ts);
      if (m.tpl && !usual(m.tpl)) byTpl.set(m.tpl, m.ts);
    }
  }
  if (!hit.size) return;
  for (const a of aggs) {
    if (a.kind === "rcp") continue;
    const found = a.msgs.filter((v) => hit.has(v.message.key));
    if (!found.length) continue;
    const blocks = found.map((v) => hit.get(v.message.key));
    a.marks.after_block = { first_block: blocks.reduce((t, b) => Math.min(t, b[0]), Infinity),
      first_ok: found[0].message.ts, delivered: found.length,
      basis: blocks.some((b) => b[1] === "sender") ? "sender" : "template" };
  }
}

const FORGED_SENDERS = 3;

/** One new subject that several own addresses sent to colleagues from one public network that no
 * own sender uses, neither before nor for mail to the outside now. */
function markForged(aggs, messages, usual, profiles) {
  const outside = new Set(), byNet = new Map();              // "net\ntemplate" -> senders
  for (const m of messages) {
    if (!m.own || m.ipc !== "public" || profiles.own_nets.has(m.net)) continue;
    if (m.direction === "outbound") outside.add(m.net);
    else if (!m.reply && !usual(m.tpl)) addTo(byNet, `${m.net}\n${m.tpl}`, m.sender);
  }
  const hit = new Map();                                     // "net\ntemplate" -> [-senders, net, template]
  for (const [k, who] of byNet) {
    const [net, tpl] = k.split("\n");
    if (who.size >= FORGED_SENDERS && !outside.has(net)) hit.set(k, [-who.size, net, tpl]);
  }
  if (!hit.size) return;
  for (const a of aggs) {
    if (a.kind !== "snd" || !a.own) continue;
    const found = a.msgs.map((v) => hit.get(`${v.message.net}\n${v.message.tpl}`)).filter(Boolean);
    if (found.length && profiles.warmed(a.start)) {
      const [n, net, template] = minBy(found, (x) => x);
      a.marks.forged = { net, template, senders: -n };
    }
  }
}

/** The number of `times` (ascending) below `ts`; with `upTo` those equal to it as well. */
function countBefore(times, ts, upTo, at = (x) => x) {
  let lo = 0, hi = times.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1, t = at(times[mid]);
    if (t < ts || upTo && t === ts) lo = mid + 1; else hi = mid;
  }
  return lo;
}

/** The delivered mail of one own mailbox, except its own copies, in time order. */
class Received {
  constructor() {
    this.times = [];
    this.bySender = new Map();
    this.byKey = new Map();              // "m:<MessageId>" | "t:<template>" -> [[time, sender]]
  }
  add(m) {
    this.times.push(m.ts);
    push(this.bySender, m.sender, m.ts);
    if (m.mid) push(this.byKey, "m:" + m.mid, [m.ts, m.sender]);
    if (m.tpl) push(this.byKey, "t:" + m.tpl, [m.ts, m.sender]);
  }
  /** Mail with this key arrived within `window` before `ts`, from somebody not in the Set `notFrom`.
   * Looks at the latest 50 only. */
  before(key, ts, window, notFrom) {
    const got = this.byKey.get(key) ?? [];
    const end = countBefore(got, ts, true, (x) => x[0]);
    for (let i = end - 1; i >= Math.max(0, end - 50); i--) {
      if (ts - got[i][0] > window) return false;
      if (!notFrom.has(got[i][1])) return true;
    }
    return false;
  }
  /** Messages from `start` to `end`, those of the sender `but` left out. */
  count(start, end, but) {
    const within = (x) => countBefore(x, end, true) - countBefore(x, start, false);
    return within(this.times) - within(this.bySender.get(but) ?? []);
  }
}

/** An own mailbox that passes what it receives on to one external address within minutes, counted
 * over the whole batch: a quiet mailbox gets few messages a day. `exact`: the same MessageId, or a
 * sender rewritten by Exchange for forwarding; the others share the subject and are not answers.
 * `share`: of the mail the mailbox received meanwhile. The mark goes to the session that passed on
 * most. */
function markForwarding(aggs, messages, ctx) {
  const cfg = ctx.cfg;
  const received = new Map(), everyone = new Map();          // everyone: MessageId of own mail -> all its recipients
  for (const m of messages) {
    if (m.own && m.mid) for (const r of m.rcpts) addTo(everyone, m.mid, r[0]);
    if (m.direction === "inbound" || m.direction === "internal") {
      for (const [addr, st] of m.rcpts) {
        if (!OK.has(st) || addr === m.sender) continue;
        if (!received.has(addr)) received.set(addr, new Received());
        received.get(addr).add(m);
      }
    }
  }
  const passed = new Map();                                  // mailbox -> target -> [[time, session number, exact]]
  aggs.forEach((a, i) => {
    const got = received.get(a.address);
    if (a.kind !== "snd" || !a.own || !a.n_ext_rcpts || !got) return;
    for (const v of a.msgs) {
      const m = v.message;
      if (m.direction !== "outbound") continue;
      const toAll = everyone.get(m.mid) ?? new Set(v.rcpts.map((r) => r[0]));
      const answer = m.reply && !m.forward;
      for (const [addr] of v.rcpts) {
        const exact = m.srs || !!m.mid && got.before("m:" + m.mid, m.ts, cfg.forward_window, new Set([addr]));
        if (exact || !answer && m.tpl && got.before("t:" + m.tpl, m.ts, cfg.forward_window, toAll)) {
          if (!passed.has(a.address)) passed.set(a.address, new Map());
          push(passed.get(a.address), addr, [m.ts, i, exact]);
        }
      }
    }
  });
  for (const [box, targets] of passed) {
    const [to, sent] = minBy(targets, ([addr, list]) => [-list.length, addr]);
    if (sent.length < cfg.forward_min) continue;
    const base = received.get(box).count(sent[0][0] - cfg.forward_window, sent[sent.length - 1][0], to);
    const bySession = new Map();
    for (const [, i] of sent) bump(bySession, i);
    aggs[minBy(bySession, ([i, n]) => [-n, i])[0]].marks.forwarding = { to, count: sent.length,
      exact: sent.reduce((n, x) => n + x[2], 0), share: round6(Math.min(1, sent.length / Math.max(1, base))) };
  }
}

// --------------------------------------------------------------------- who can be trusted

/** An external sender without history, that no own mailbox wrote to before. */
export function firstContact(a, profiles) {
  if (a.own || a.known_contact || a.address === "<>" || profiles.history(a.entity)) return false;
  return a.kind === "net" || !profiles.wasContacted(a.address);
}

/** What of the session is on the threat list ("address", "domain", "network"), or "". Every address
 * counts, also behind a collapsed key or beyond the cap of `ips`; a forwarded sender counts under both
 * its names. An own sender only by its public source addresses: its other mail comes through Microsoft's. */
export function threatBasis(a, ctx) {
  if (!ctx.threat.any) return "";
  for (const sender of a.own ? [] : sorted(new Set(a.msgs.map((v) => v.message.sender)))) {
    for (const x of [sender, claimed(sender)]) {
      const basis = ctx.threat.match(x, domainOf(x));
      if (basis) return basis;
    }
  }
  const ips = new Set();
  for (const { message: m } of a.msgs) if (m.ipc === "public" || (m.ipc === "microsoft" && !a.own)) ips.add(m.ip);
  return ctx.threat.match("", "", ips);
}

/** [imitated domain, how, severity 1-3] of an external sender domain, or null. A domain the
 * organisation has long exchanged mail with is severity 1 whatever its name: often a sister company.
 * Names of correspondents are only compared with domains the baseline does not know, and count for
 * more beside a lure or a claimed reply: many companies have similar names. */
export function imitation(a, dom, profiles, ctx) {
  const reg = registrable(dom);
  const known = profiles.popularity("sdoms", reg);
  let found = ctx.lookalike(dom);
  if (found) {
    const old = known >= 3 || profiles.history(a.entity) >= ctx.cfg.min_history;
    return [...found, old && profiles.contacted.has(reg) ? 1 : found[1] === "embedded" ? 2 : 3];
  }
  found = known || profiles.contacted.has(reg) ? null : ctx.partnerLookalike(dom);
  if (!found) return null;
  const lured = STRONG_LURES.some((k) => a.lures.has(k));
  const beside = a.reply_n > 0 || lured && found[1] !== "same-name";
  return [...found, (found[1] === "confusable" ? 2 : 1) + beside];
}

/** An external sender session whose mail nobody should answer unawares. A lone word about payment is
 * no reason: that is what a first invoice looks like. */
export function suspect(a, profiles, ctx) {
  if (a.kind !== "snd" || a.own || a.address === "<>") return false;
  const dom = domainOf(a.address);
  const like = imitation(a, dom, profiles, ctx);
  if (like && like[2] >= 2 || threatBasis(a, ctx)) return true;
  if (profiles.history(a.entity) >= ctx.cfg.min_history) return false;
  if (a.marks.adapted || a.marks.varied?.theme) return true;
  return [...BLOCKED].some((s) => a.status.has(s)) || !!ctx.brand(dom)
    || firstContact(a, profiles) && (!!ctx.vip(a.address)
      || [...a.tpl_lures.values()].some((ks) => ks.length > 1 || ks.length > 0 && ALARMING.includes(ks[0])));
}

/** An own mailbox writes to a suspect (or its domain) that wrote to it before. */
function markReplies(aggs, profiles, ctx) {
  const window = ctx.cfg.reply_window;
  const lured = new Map();                    // "mailbox\naddress" | "mailbox\ndomain" -> [[time, session id]]
  for (const a of aggs) {
    if (!suspect(a, profiles, ctx)) continue;
    for (const { message: m, rcpts } of a.msgs) {
      if (m.direction !== "inbound") continue;
      for (const [addr, st] of rcpts) {
        if (!OK.has(st)) continue;
        push(lured, `${addr}\n${m.sender}`, [m.ts, a.session_id]);
        if (!isFreemail(m.sreg)) push(lured, `${addr}\n${m.sreg}`, [m.ts, a.session_id]);
      }
    }
  }
  if (!lured.size) return;
  for (const hits of lured.values()) hits.sort(pyCmp);
  for (const a of aggs) {
    if (a.kind !== "snd" || !a.own || !a.n_ext_rcpts) continue;
    const found = firstReply(a, lured, window);
    if (found) a.marks.reply_to_suspect = found;
  }
}

function firstReply(a, lured, window) {
  for (const { message: m, rcpts } of a.msgs) {
    if (m.direction !== "outbound") continue;
    for (const [addr] of rcpts) {
      for (const key of [addr, registrable(domainOf(addr))]) {
        const before = lured.get(`${a.address}\n${key}`)?.findLast((h) => m.ts > h[0] && m.ts - h[0] <= window);
        if (before) return { to: addr, suspect_session: before[1], delay_s: round6(m.ts - before[0]) };
      }
    }
  }
  return null;
}
