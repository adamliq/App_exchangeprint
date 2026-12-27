// entities.py in the browser (DESIGN.md sections 9 and 9.1): the Threat senders tables (addresses,
// domains, source networks), the Threat IPs table (source addresses) and the Mailboxes table of a report.
//
// Built from the messages, so every sender counts, and joined with the finished anomalies.
// `messages` counts messages; `delivered`, `blocked`, `failed` and `other` are recipient rows.
// Delivered mail may be in Junk.
import { rollupKeys } from "./allowlist.js";
import { VERDICTS } from "./analyst.js";
import { MISUSE, STAGES, misuseOf } from "./campaigns.js";
import { claimed, domainOf, isFreemail, push } from "./config.js";
import { foreignNets, novelNets } from "./fingerprint.js";
import { BLOCKED, OK, STRUCTURAL } from "./parser.js";
import { sorted, sortedBy } from "./pystr.js";

const ROWS_MAX = 500;                    // quiet rows listed beside every flagged one
const SAMPLES = 10;
const SUBJECTS = 5;
export const IPS_MAX = 16;
const SHARED_DOMAINS = 5;                // sender domains outside findings that make an address a shared one
const HOSTS = new Set(["public", "microsoft"]);        // classes of addresses that name a host on the internet
const MISUSE_KINDS = [...MISUSE, "internal_spread", "external_forwarding", "large_external_send", "reply_to_suspect", "novel_recipients"];

const bump = (map, key, n = 1) => map.set(key, (map.get(key) ?? 0) + n);
const maxRisk = (found) => (found.length ? found.reduce((m, a) => Math.max(m, a.analysis.risk_score), 0) : null);
const distinct = (xs) => sorted(new Set(xs));

/** The time buckets of a report: hours when the window touches at most two UTC days, else days */
export class Buckets {
  constructor(start, end) {
    this.unit = Math.floor(end / 86400) - Math.floor(start / 86400) <= 1 ? "hour" : "day";
    this.size = this.unit === "hour" ? 3600 : 86400;
    this.t0 = Math.floor(start / this.size) * this.size;
    this.n = Math.floor((end - this.t0) / this.size) + 1;
  }
  of(ts) { return Math.min(this.n - 1, Math.max(0, Math.floor((ts - this.t0) / this.size))); }
  zeros() { return new Array(this.n).fill(0); }
}

/** The n most frequent keys, ties by name */
const topKeys = (counts, n) => sortedBy([...counts], ([k, c]) => [-c, k]).slice(0, n).map(([k]) => k);

class Sender {
  constructor(key, own, ts, b) {
    Object.assign(this, { key, own, first: ts, last: ts, messages: 0, delivered: 0, blocked: 0, failed: 0, other: 0, bytes: 0,
      rcpts: new Set(), lures: new Map(), subjects: new Map(), doms: new Map(), nets: new Map(), ips: new Map(), with_ip: 0, series: b.zeros() });
  }

  add(m, b) {
    this.first = Math.min(this.first, m.ts);
    this.last = Math.max(this.last, m.ts);
    this.delivered += m.n_ok;
    this.blocked += m.n_blocked;
    this.failed += m.n_failed;
    this.other += m.n_other;
    for (const r of m.rcpts) this.rcpts.add(r[0]);
    if (m.again) return;
    this.messages++;
    this.bytes += m.size;
    for (const k of m.lures) bump(this.lures, k);
    if (m.subject) bump(this.subjects, m.subject);
    if (m.sreg) bump(this.doms, m.sreg);
    if (m.ipc === "public") {
      bump(this.nets, m.net);
      bump(this.ips, m.ip);
      this.with_ip++;
    }
    this.series[b.of(m.ts)]++;
  }
}

/** What the findings of a row add up to */
function rollup(found) {
  const verdicts = found.map((a) => VERDICTS.indexOf(a.analysis.verdict));
  return {
    anomalies: found.length, types: distinct(found.flatMap((a) => a.types)),
    patterns: distinct(found.filter((a) => a.matched_patterns.length).map((a) => a.matched_patterns[0].id)),
    campaigns: distinct(found.map((a) => a.campaign).filter(Boolean)), mitre: distinct(found.flatMap((a) => a.analysis.attack_techniques)),
    max_risk: maxRisk(found), verdict: found.length ? VERDICTS[verdicts.reduce((m, v) => Math.max(m, v), 0)] : null };
}

function senderRow(kind, s, found, isNew) {
  return {
    key: s.key, kind, own: s.own, first_seen: s.first, last_seen: s.last, messages: s.messages, recipients: s.rcpts.size,
    delivered: s.delivered, blocked: s.blocked, failed: s.failed, other: s.other, bytes: s.bytes, lures: s.lures,
    subjects: topKeys(s.subjects, SUBJECTS), sender_domains: topKeys(s.doms, SAMPLES), networks: topKeys(s.nets, SAMPLES),
    source_ips: topKeys(s.ips, IPS_MAX), n_ips: s.ips.size, no_ip: s.messages - s.with_ip, new: isNew,
    delivered_after_block: found.filter((a) => a.kind === found[0].kind).reduce((n, a) => n + (a.marks.after_block?.delivered ?? 0), 0),
    ...rollup(found), series: s.series };
}

/** Every flagged row and the ROWS_MAX busiest others */
function cut(rows, flagged, busy) {
  return [...rows.filter(flagged), ...sortedBy(rows.filter((r) => !flagged(r)), busy).slice(0, ROWS_MAX)];
}

/** {tables: {senders, domains, networks}, totals: their full sizes}, unsorted (allowlist.apply
 * sorts). Own mailboxes are listed as senders only; networks are those of inbound mail, in a targeted
 * run only those that belong to the target as a whole. `new` is null without a baseline. */
export function senderTables(messages, anomalies, profiles, b, target = null, cold = false) {
  const seen = { senders: new Map(), domains: new Map(), networks: new Map() };
  const add = (table, key, own, m) => {
    let s = seen[table].get(key);
    if (!s) seen[table].set(key, s = new Sender(key, own, m.ts, b));
    s.add(m, b);
  };
  for (const m of messages) {
    add("senders", m.sender_key || "<>", m.own, m);
    if (!m.own && m.sreg) add("domains", m.sreg, false, m);
    if (m.direction === "inbound" && m.ipc === "public" && m.sender && (!target || target.coversNet(m.net))) add("networks", m.net, false, m);
  }
  const found = { senders: new Map(), domains: new Map(), networks: new Map() };
  for (const a of anomalies) for (const [table, key] of rollupKeys(a)) push(found[table], key, a);
  const about = {
    senders: ["address", (k) => !profiles.history(`snd:${k}`)],
    domains: ["domain", (k) => !profiles.popularity("sdoms", k)],
    networks: ["network", (k) => !profiles.popularity("nets", k)] };
  const tables = {}, totals = {};
  for (const [t, [kind, isNew]] of Object.entries(about)) {
    totals[t] = seen[t].size;
    tables[t] = cut([...seen[t].values()], (s) => found[t].has(s.key), (s) => [-s.messages, s.key])
      .map((s) => senderRow(kind, s, found[t].get(s.key) ?? [], cold ? null : isNew(s.key)));
  }
  if (target && !totals.networks && !target.allNets) totals.networks = null;       // not evaluated, which is not "none"
  return { tables, totals };
}

// ----------------------------------------------------------------------------- source addresses

/** Everything that came from one address */
class Source extends Sender {
  constructor(m, b) {
    super(m.ip, false, m.ts, b);
    Object.assign(this, { net: m.net, microsoft: m.ipc === "microsoft", senders: new Map(), boxes: new Map(), bad_senders: new Map(),
      own_n: 0, bounces: 0, freemail: 0, bad: 0, bad_ok: 0, after: 0, outside: new Set(), first_block: null, bad_first: null, bad_block: null,
      bad_buckets: new Set(), listed: null });
  }

  /** Why this address certainly or evidently serves many senders, or null */
  get shared() { return this.microsoft ? "microsoft" : this.outside.size >= SHARED_DOMAINS ? "domains" : null; }

  /** One message, or half of one, in time order; `bad`: it belongs to a credited finding; `judged`:
   * to one with a reason beyond an IP entry of the threat list */
  see(m, bad, judged, b) {
    this.add(m, b);
    if (m.direction === "inbound" || m.direction === "internal") for (const r of m.rcpts) if (OK.has(r[1])) bump(this.boxes, r[0]);
    if (m.again) return;
    const sender = m.sender_key || "<>";
    bump(this.senders, sender);
    this.own_n += +m.own;
    this.bounces += +!m.sender;
    this.freemail += +isFreemail(m.sdom);
    if (m.n_ok && this.first_block !== null && m.ts > this.first_block) this.after++;
    if (m.n_blocked) this.first_block ??= m.ts;
    if (!judged && m.sreg && !m.own) this.outside.add(m.sreg);
    if (!bad) return;
    this.bad++;
    this.bad_ok += +(m.n_ok > 0);
    bump(this.bad_senders, sender);
    this.bad_buckets.add(b.of(m.ts));
    this.bad_first ??= m.ts;
    if (m.n_blocked) this.bad_block ??= m.ts;
  }
}

/** Its one signal above severity 1 is an IP entry of the threat list. That says who listed the address,
 * not what its senders did, so such a finding cannot make a mail service look unshared. */
const byIpEntry = (a) => a.signals.some((s) => s.kind === "threat_list" && s.tags[0] === "network")
  && !a.signals.some((s) => s.severity >= 2 && s.kind !== "threat_list");

/** The messages of a finding's session that speak about the address they came from (DESIGN.md 9.1).
 * `a` is the finding, `agg` its session with all its messages. */
function credited(a, agg, profiles, ctx) {
  if (a.kind !== "snd" && a.kind !== "dom") return [];
  const ms = agg.msgs.map((v) => v.message).filter((m) => !m.again && HOSTS.has(m.ipc));
  const signals = new Map(a.signals.map((s) => [s.kind, s]));
  const nets = distinct(ms.filter((m) => m.ipc === "public").map((m) => m.net));
  const about = new Set(signals.has("novel_source_net") ? novelNets(a.entity, nets, profiles) : []);     // the networks it is about
  if (a.own && signals.has("own_domain_spoof")) {
    for (const n of agg.marks.forged ? [agg.marks.forged.net] : foreignNets(agg, nets, profiles)) about.add(n);
  }
  const basis = signals.get("threat_list")?.tags[0] ?? "";
  if (basis === "address" || basis === "domain") return ms;
  if (!a.own && a.entity !== "snd:<>" && !signals.has("novel_source_net") && !byIpEntry(a)) return ms;
  return ms.filter((m) => about.has(m.net) || (basis && ctx.threat.cidrs.has(m.ip)));
}

/** The worst verdict rests on senders of free-mail domains alone: their mail normally comes from the
 * provider's servers, so it says little about the address. */
function onFreemail(found) {
  const worst = rollup(found).verdict;
  return found.length > 0 && found.every((a) => a.analysis.verdict !== worst || isFreemail(domainOf(a.entity)));
}

/** `found`: the findings credited to the address, `beside`: the others whose sessions hold its mail.
 * null: not compared with a baseline that is not there, nor with a network of which only this address is known */
function ipRow(s, found, beside, profiles, ctx) {
  const users = s.microsoft || ctx.cold ? null : profiles.popularity("nets", s.net);
  return {
    key: s.key, kind: "ip", network: s.net, shared: s.shared, freemail: s.freemail, threat_list: s.listed,
    new_net: users === null ? null : !users, net_senders: users, first_seen: s.first, last_seen: s.last, messages: s.messages,
    own_messages: s.own_n, bounces: s.bounces, recipients: s.rcpts.size, mailboxes: topKeys(s.boxes, SAMPLES), n_mailboxes: s.boxes.size,
    delivered: s.delivered, blocked: s.blocked, failed: s.failed, other: s.other, bytes: s.bytes, lures: s.lures,
    subjects: topKeys(s.subjects, SUBJECTS), senders: topKeys(s.senders, SAMPLES), n_senders: s.senders.size,
    sender_domains: topKeys(s.doms, SAMPLES), n_domains: s.doms.size, other_domains: s.outside.size, finding_messages: s.bad, finding_delivered: s.bad_ok,
    finding_senders: topKeys(s.bad_senders, SAMPLES), n_finding_senders: s.bad_senders.size, first_block: s.first_block,
    delivered_after_block: s.after, time_to_block: s.bad_block === null ? null : s.bad_block - s.bad_first,
    freemail_finding: onFreemail(found), network_findings: ctx.target && !ctx.target.coversNet(s.net) ? null : beside.filter((a) => a.kind === "net").length,
    sessions: found.map((a) => a.session_id), uncredited: beside.map((a) => a.session_id), ...rollup(found), series: s.series };
}

const SUMMED = ["messages", "finding_messages", "delivered", "blocked", "failed", "other", "bytes", "delivered_after_block"];

function sumRows(rows) {
  const count = (yes) => rows.reduce((n, r) => n + (yes(r) ? 1 : 0), 0);
  return { ips: rows.length, flagged: count((r) => r.anomalies > 0), network_only: count((r) => !r.anomalies && r.network_findings > 0),
    likely_malicious: count((r) => r.verdict === VERDICTS[2]),
    suspicious: count((r) => r.verdict === VERDICTS[1]), listed: count((r) => r.threat_list !== null), new_nets: count((r) => r.new_net === true),
    after_block_ips: count((r) => r.delivered_after_block > 0),
    ...Object.fromEntries(SUMMED.map((k) => [k, rows.reduce((n, r) => n + r[k], 0)])) };
}

/** {rows, totals, total (full size)} of the source addresses, rows unsorted. `flagged` pairs every
 * anomaly with its session. */
export function ipTable(messages, flagged, profiles, ctx, b) {
  const found = new Map(), beside = new Map();          // address -> findings credited to it, and the others whose sessions hold its mail
  const bad = new Set(), judged = new Set();            // keys of the messages of credited findings, and of those with a reason beyond an IP entry
  let lost = 0;
  for (const [a, agg] of flagged) {
    const ms = credited(a, agg, profiles, ctx);
    const entry = byIpEntry(a), mine = new Set(ms.map((m) => m.ip));
    for (const m of ms) {
      bad.add(m.key);
      if (!entry) judged.add(m.key);
    }
    for (const ip of mine) push(found, ip, a);
    for (const ip of new Set(agg.msgs.map((v) => v.message.ip))) if (!mine.has(ip)) push(beside, ip, a);
    if (!ms.length && a.kind === "snd" && !a.own && a.entity !== "snd:<>") lost++;
  }
  const sources = new Map();
  for (const m of messages) {
    if (HOSTS.has(m.ipc) && !sources.has(m.ip) && (m.direction === "inbound" || found.has(m.ip))) sources.set(m.ip, new Source(m, b));
  }
  const excluded = { own_messages: 0, own_ips: 0, private_messages: 0, no_ip_messages: 0, inbound_private: 0, inbound_no_ip: 0 };
  const ownIps = new Set(), threat = new Map();         // threat: sender -> on the threat list
  const series = { ips: b.zeros(), likely_malicious: b.zeros(), messages: b.zeros(), finding_messages: b.zeros() };
  for (const m of messages) {
    if (bad.has(m.key)) series.finding_messages[b.of(m.ts)]++;
    const s = HOSTS.has(m.ipc) ? sources.get(m.ip) : undefined;
    if (!s) {
      if (m.again) continue;
      if (HOSTS.has(m.ipc)) {
        excluded.own_messages++;
        ownIps.add(m.ip);
      } else {
        const kind = m.ipc === "private" ? "private" : "no_ip";
        excluded[`${kind}_messages`]++;
        if (m.direction === "inbound") excluded[`inbound_${kind}`]++;
      }
      continue;
    }
    s.see(m, bad.has(m.key), judged.has(m.key), b);
    if (ctx.threat.any && !s.listed && !m.own && m.sender) {
      if (!threat.has(m.sender)) threat.set(m.sender, [m.sender, claimed(m.sender)].some((x) => ctx.threat.match(x, domainOf(x))));
      if (threat.get(m.sender)) s.listed = "sender";
    }
  }
  excluded.own_ips = ownIps.size;
  const rows = [...sources.values()].map((s) => {
    if (ctx.threat.cidrs.has(s.key)) s.listed = "address";
    const r = ipRow(s, found.get(s.key) ?? [], beside.get(s.key) ?? [], profiles, ctx);
    s.series.forEach((n, i) => {
      series.ips[i] += +(n > 0);
      series.messages[i] += n;
    });
    if (r.verdict === VERDICTS[2] && !r.shared && !r.freemail_finding) for (const i of s.bad_buckets) series.likely_malicious[i]++;
    return r;
  });
  const kept = cut(rows, (r) => r.anomalies || r.network_findings || r.threat_list, (r) => [-r.messages, r.key]);
  const keys = new Set(kept.map((r) => r.key));
  const totals = { all: sumRows(rows), shared: sumRows(rows.filter((r) => r.shared)), freemail: sumRows(rows.filter((r) => r.freemail_finding && !r.shared)),
      rest: sumRows(rows.filter((r) => !keys.has(r.key))),
      excluded, findings_without_ip: lost, shared_domains: SHARED_DOMAINS, series };
  if (ctx.target) excluded.no_ip_messages = excluded.inbound_no_ip = totals.findings_without_ip = null;    // what the choice of the rows decides, or hides
  for (const part of [totals.all, totals.shared, totals.freemail, totals.rest]) {
    if (ctx.target && !ctx.target.allNets) part.network_only = null;
    if (ctx.cold) part.new_nets = null;
  }
  return { rows: kept, total: rows.length, totals };
}

// ------------------------------------------------------------------------------ mailboxes

/** The furthest kill-chain stage this mailbox reached, or null */
function stageOf(row, own) {
  const kinds = new Set(own.flatMap((a) => a.signals.map((s) => s.kind)));
  const misuse = new Set(own.flatMap((a) => misuseOf(Object.fromEntries(a.signals.map((s) => [s.kind, s.severity])))));
  const reached = [
    ["attempt", row.suspicious_blocked], ["delivery", row.suspicious_delivered], ["engagement", row.engaged],
    ["account_misuse", misuse.size], ["internal_spread", kinds.has("internal_spread")],
    ["exfil_or_fraud", kinds.has("external_forwarding") || kinds.has("large_external_send") || (row.engaged && misuse.has("recipient_fanout"))],
  ].filter(([, yes]) => yes).map(([s]) => STAGES.indexOf(s));
  return reached.length ? STAGES[Math.max(...reached)] : null;
}

/** {rows, total} of the own mailboxes with inbound or outbound mail. Suspicious mail is mail of an
 * external sender with an unsuppressed anomaly that is not benign. A targeted run lists who got mail
 * from the target; what the mailboxes sent themselves is null there. */
export function mailboxTable(messages, anomalies, profiles, b, target = null, cold = false) {
  const bad = new Map(anomalies.filter((a) => a.kind === "snd" && !a.own && !a.suppressed && a.entity !== "snd:<>"
    && a.analysis.verdict !== VERDICTS[0]).map((a) => [a.entity.slice(4), a]));
  const boxes = new Map();
  const box = (address) => {
    let r = boxes.get(address);
    if (!r) {
      boxes.set(address, r = { address, inbound: 0, delivered: 0, blocked: 0, external_senders: new Set(), first_contact: 0,
        suspicious_delivered: 0, suspicious_blocked: 0, suspicious_senders: new Map(), outbound: 0, external_recipients: new Set(), series: b.zeros() });
    }
    return r;
  };
  const known = new Map();
  for (const m of messages) {
    if (m.direction === "outbound" && m.sender) {
      if (target) continue;
      const r = box(m.sender);
      r.outbound++;
      for (const x of m.rcpts) r.external_recipients.add(x[0]);
      r.series[b.of(m.ts)]++;
    } else if (m.direction === "inbound") {
      const sender = m.sender_key || "<>";
      if (!known.has(sender)) known.set(sender, profiles.history(`snd:${sender}`) > 0);
      for (const [address, status] of m.rcpts) {
        if (STRUCTURAL.has(status)) continue;
        const r = box(address), ok = OK.has(status), blocked = BLOCKED.has(status);
        r.inbound++;
        r.delivered += +ok;
        r.blocked += +blocked;
        r.external_senders.add(sender);
        r.first_contact += +!known.get(sender);
        r.series[b.of(m.ts)]++;
        if (bad.has(sender)) {
          r.suspicious_delivered += +ok;
          r.suspicious_blocked += +blocked;
          if (ok || blocked) bump(r.suspicious_senders, sender);
        }
      }
    }
  }
  const ownFound = new Map();
  for (const a of anomalies) if (a.own && !a.suppressed && !target) push(ownFound, a.entity.slice(4), a);
  const rows = cut([...boxes.values()], (r) => ownFound.has(r.address) || r.suspicious_senders.size > 0,
    (r) => [-r.inbound, -r.outbound, r.address]).map((r) => {
    const own = ownFound.get(r.address) ?? [];
    const kinds = new Set(own.filter((a) => a.kind === "snd").flatMap((a) => a.signals.map((s) => s.kind)));
    const row = { ...r, external_senders: r.external_senders.size, external_recipients: r.external_recipients.size,
      suspicious_senders: topKeys(r.suspicious_senders, SAMPLES),
      campaigns: distinct([...own, ...[...r.suspicious_senders.keys()].map((s) => bad.get(s))].map((a) => a.campaign).filter(Boolean)),
      engaged: kinds.has("reply_to_suspect"), misuse: sorted(MISUSE_KINDS.filter((k) => kinds.has(k))), max_risk: maxRisk(own) };
    return { ...row, stage: stageOf(row, own),
      ...(target ? { outbound: null, external_recipients: null, engaged: null, misuse: null, stage: null } : {}),
      ...(cold ? { first_contact: null } : {}) };
  });
  return { rows: sortedBy(rows, (r) => [-(r.max_risk ?? -1), -r.suspicious_delivered, -r.inbound, r.address]), total: boxes.size };
}
