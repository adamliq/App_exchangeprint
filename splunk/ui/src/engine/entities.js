// entities.py in the browser (DESIGN.md section 9): the Threat senders tables (addresses, domains,
// source networks) and the Mailboxes table of a report.
//
// Built from the messages, so every sender counts, and joined with the finished anomalies.
// `messages` counts messages; `delivered`, `blocked`, `failed` and `other` are recipient rows.
// Delivered mail may be in Junk.
import { rollupKeys } from "./allowlist.js";
import { VERDICTS } from "./analyst.js";
import { MISUSE, STAGES, misuseOf } from "./campaigns.js";
import { push } from "./config.js";
import { BLOCKED, OK, STRUCTURAL } from "./parser.js";
import { sorted, sortedBy } from "./pystr.js";

const ROWS_MAX = 500;                    // quiet rows listed beside every flagged one
const SAMPLES = 10;
const SUBJECTS = 5;
export const IPS_MAX = 16;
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

function senderRow(kind, s, found, isNew) {
  const verdicts = found.map((a) => VERDICTS.indexOf(a.analysis.verdict));
  return {
    key: s.key, kind, own: s.own, first_seen: s.first, last_seen: s.last, messages: s.messages, recipients: s.rcpts.size,
    delivered: s.delivered, blocked: s.blocked, failed: s.failed, other: s.other, bytes: s.bytes, lures: s.lures,
    subjects: topKeys(s.subjects, SUBJECTS), sender_domains: topKeys(s.doms, SAMPLES), networks: topKeys(s.nets, SAMPLES),
    source_ips: topKeys(s.ips, IPS_MAX), n_ips: s.ips.size, no_ip: s.messages - s.with_ip, new: isNew,
    delivered_after_block: found.filter((a) => a.kind === found[0].kind).reduce((n, a) => n + (a.marks.after_block?.delivered ?? 0), 0),
    anomalies: found.length, types: distinct(found.flatMap((a) => a.types)),
    patterns: distinct(found.filter((a) => a.matched_patterns.length).map((a) => a.matched_patterns[0].id)),
    campaigns: distinct(found.map((a) => a.campaign).filter(Boolean)), mitre: distinct(found.flatMap((a) => a.analysis.attack_techniques)),
    max_risk: maxRisk(found), verdict: found.length ? VERDICTS[Math.max(...verdicts)] : null, series: s.series };
}

/** Every flagged row and the ROWS_MAX busiest others */
function cut(rows, flagged, busy) {
  return [...rows.filter(flagged), ...sortedBy(rows.filter((r) => !flagged(r)), busy).slice(0, ROWS_MAX)];
}

/** {tables: {senders, domains, networks}, totals: their full sizes}, unsorted (allowlist.apply
 * sorts). Own mailboxes are listed as senders only; networks are those of inbound mail. */
export function senderTables(messages, anomalies, profiles, b) {
  const seen = { senders: new Map(), domains: new Map(), networks: new Map() };
  const add = (table, key, own, m) => {
    let s = seen[table].get(key);
    if (!s) seen[table].set(key, s = new Sender(key, own, m.ts, b));
    s.add(m, b);
  };
  for (const m of messages) {
    add("senders", m.sender_key || "<>", m.own, m);
    if (!m.own && m.sreg) add("domains", m.sreg, false, m);
    if (m.direction === "inbound" && m.ipc === "public" && m.sender) add("networks", m.net, false, m);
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
      .map((s) => senderRow(kind, s, found[t].get(s.key) ?? [], isNew(s.key)));
  }
  return { tables, totals };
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
 * external sender with an unsuppressed anomaly that is not benign. */
export function mailboxTable(messages, anomalies, profiles, b) {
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
  for (const a of anomalies) if (a.own && !a.suppressed) push(ownFound, a.entity.slice(4), a);
  const rows = cut([...boxes.values()], (r) => ownFound.has(r.address) || r.suspicious_senders.size > 0,
    (r) => [-r.inbound, -r.outbound, r.address]).map((r) => {
    const own = ownFound.get(r.address) ?? [];
    const kinds = new Set(own.filter((a) => a.kind === "snd").flatMap((a) => a.signals.map((s) => s.kind)));
    const row = { ...r, external_senders: r.external_senders.size, external_recipients: r.external_recipients.size,
      suspicious_senders: topKeys(r.suspicious_senders, SAMPLES),
      campaigns: distinct([...own, ...[...r.suspicious_senders.keys()].map((s) => bad.get(s))].map((a) => a.campaign).filter(Boolean)),
      engaged: kinds.has("reply_to_suspect"), misuse: sorted(MISUSE_KINDS.filter((k) => kinds.has(k))), max_risk: maxRisk(own) };
    return { ...row, stage: stageOf(row, own) };
  });
  return { rows: sortedBy(rows, (r) => [-(r.max_risk ?? -1), -r.suspicious_delivered, -r.inbound, r.address]), total: boxes.size };
}
