// campaigns.py in the browser (DESIGN.md section 8): sessions that belong together across senders,
// networks and days, and the mail kill chain.
//
// Candidates that share a band (a pair or triple of signature parts) are linked, and so are
// sessions that a mark ties together. The chain is read from mail flow alone: its stages are
// attempts or inferences, never confirmed.
import { CAVEAT, STAGES } from "./catalogue.js";
import { isFreemail } from "./config.js";
import { OK, tplWords } from "./parser.js";
import { round6 } from "./pyfmt.js";
import { sorted, sortedBy } from "./pystr.js";
import { groupKey } from "./wording.js";

export { CAVEAT, STAGES };
export const ATTACK_MIN = 0.6;               // pattern score of a candidate
const SESSIONS_MAX = 200;
const ENTITIES_MAX = 50;
const RECIPIENTS_MAX = 5000;                 // remembered to count distinct recipients
const EVENTS_MAX = 200;                      // kill-chain evidence kept per campaign
export const OTHER = "(other)";

export const LATE_STAGES = ["account_misuse", "internal_spread", "exfil_or_fraud"];
const ATTEMPTS = ["recon", "attempt"];       // every other stage is "inferred"

const LURED = ["credential_lure", "payment_lure", "lookalike_domain", "brand_lookalike", "document_lure", "own_domain_spoof",
  "vip_lookalike", "threat_list", "adaptive_retry", "polymorphic_lure"];
export const MISUSE = ["novel_source_net", "recipient_fanout", "volume_spike", "message_burst"];
const SPREADING = ["internal_spread", "external_forwarding", "large_external_send"];
const BESIDE = ["novel_source_net", "credential_lure", "delivery_failures", "internal_spread", "external_forwarding"];
const any = (kinds, signals) => kinds.some((k) => k in signals);

/** The signals {kind: severity} of an own mailbox that suggest somebody else uses it. A rush of
 * mail alone does not: a monthly invoice run looks like that. */
export function misuseOf(signals) {
  const unusual = any(BESIDE, signals) || ["novel_recipients", "blocked_mail"].some((k) => signals[k] >= 2);
  return unusual ? Object.keys(signals).filter((k) => MISUSE.includes(k)) : [];
}

const iso = (ts) => new Date(Math.trunc(ts) * 1000).toISOString();
/** YYYY-MM-DD, UTC */
export const dayOf = (ts) => iso(ts).slice(0, 10);

/** The key with the largest count (ties by name) that passes `keep`, or "" */
function topKey(counts, keep = () => true) {
  const found = [...counts].filter(([k]) => k !== OTHER && keep(k));
  return found.length ? sortedBy(found, ([k, n]) => [-n, k])[0][0] : "";
}

/**
 * {P, T, D, N, Z, R}, only the parts that say something. usual(template) is true for a subject that
 * is common in the baseline.
 */
export function signature(agg, signals, pattern, usual) {
  const top = sortedBy(Object.keys(signals), (k) => -signals[k])[0] ?? "";
  const sig = { P: pattern || `anom:${top}` };
  if (agg.kind === "rcp") return sig;
  const tpl = topKey(agg.tpls, (t) => t && !usual(t));
  if (tpl) {
    sig.T = tpl;
    let kb = Math.floor(agg.size_max / 1024), z = 0;
    while (kb) { kb = Math.floor(kb / 2); z++; }
    sig.Z = String(z);
  }
  if (!agg.own && agg.kind !== "net") {
    const dom = topKey(agg.sdoms, Boolean);     // a freemail provider is not a sender
    if (dom) sig.D = isFreemail(dom) && agg.senders.size ? sorted(agg.senders.keys())[0] : dom;
  }
  if (!agg.own || "novel_source_net" in signals || "own_domain_spoof" in signals) {
    const net = topKey(agg.nets);
    if (net) sig.N = net;
  }
  if ("reply_to_suspect" in agg.marks) sig.R = "wrote_to_suspect";
  return sig;
}

/** The band keys of a signature. A band with a missing part is not formed. */
export function bandKeys(sig) {
  const bands = [["P", "T"], ["P", "D"], ["P", "N"], ["D", "N"]];
  if (tplWords(sig.T ?? "") >= 3) bands.unshift(["T", "Z"]);
  return bands.filter((b) => b.every((p) => p in sig)).map((b) => `${b.join("")}|${b.map((p) => sig[p]).join("|")}`);
}

// ------------------------------------------------------------------------------ linking

/** When a session last delivered to the own mailbox `box` before a time, or null */
function deliveredTo(agg, box, before) {
  let last = null;
  for (const v of agg.msgs) {
    const { ts } = v.message;
    if (ts < before && (last === null || ts > last) && v.rcpts.some(([a, s]) => a === box && OK.has(s))) last = ts;
  }
  return last;
}

/** Fill in signature and links of every candidate */
function link(cands, usual, cfg) {
  for (const c of cands) {
    const a = c.agg;
    c.signature = signature(a, c.signals, c.pattern, usual);
    c.links = [...bandKeys(c.signature), `S|${a.session_id}`];
    if (a.kind === "snd" && a.own) c.links.push(`M|${a.entity}`);         // one mailbox, several sessions
    if (a.marks.distributed) c.links.push(`DT|${a.marks.distributed.template}`);
    if (groupKey(a)) c.links.push(`AD|${groupKey(a)}`);                    // one linked group of senders
    if (a.marks.reply_to_suspect) c.links.push(`S|${a.marks.reply_to_suspect.suspect_session}`);
  }
  const lured = cands.filter((c) => !c.agg.own && c.agg.kind === "snd" && any(LURED, c.signals));
  // a misused mailbox and the last lure it received; a new network alone may be a journey
  for (const c of cands) {
    const a = c.agg;
    if (a.kind !== "snd" || !a.own || a.marks.reply_to_suspect
        || !(misuseOf(c.signals).some((k) => k !== "novel_source_net") || any(SPREADING, c.signals))) continue;
    const found = [];
    for (const x of lured) {
      const t = deliveredTo(x.agg, a.entity.slice(4), a.end);
      if (t !== null && a.start - t <= cfg.chain_window) found.push([-t, x.agg.session_id]);
    }
    if (found.length) c.links.push(`S|${sortedBy(found, (x) => x)[0][1]}`);
  }
}

/** Union-find over shared links: [[live members, stored campaigns they join]], in the order of the
 * earliest member */
function groups(cands, stored) {
  const parent = Array.from({ length: stored.length + cands.length }, (_, i) => i);
  const find = (i) => {
    while (parent[i] !== i) i = parent[i] = parent[parent[i]];
    return i;
  };
  const first = new Map();
  [...stored.map((c) => c.keys), ...cands.map((c) => c.links)].forEach((ks, i) => {
    for (const k of ks) {
      if (!first.has(k)) first.set(k, i);
      const j = find(first.get(k)), r = find(i);
      if (j !== r) parent[Math.max(j, r)] = Math.min(j, r);
    }
  });
  const out = new Map();
  cands.forEach((c, i) => {
    const r = find(stored.length + i);
    if (!out.has(r)) out.set(r, [[], []]);
    out.get(r)[0].push(c);
  });
  stored.forEach((c, i) => out.get(find(i))?.[1].push(c));
  return sortedBy([...out.values()], ([[c]]) => [c.agg.start, c.agg.entity]);
}

/** A new campaign needs a flagged session, and two cluster keys (a source network is only a copy),
 * two days, a link between sessions, or a high-confidence attack */
function qualifies(members) {
  if (!members.some((c) => c.flagged)) return false;
  if (new Set(members.filter((c) => c.agg.kind !== "net").map((c) => c.key)).size >= 2) return true;
  if (new Set(members.map((c) => dayOf(c.agg.start))).size >= 2) return true;
  if (members.some((c) => c.family === "attack" && c.confidence === "high")) return true;
  const sids = new Set(members.map((c) => c.agg.session_id));
  return members.some((c) => c.links.some((k) => k.startsWith("S|") && k.slice(2) !== c.agg.session_id && sids.has(k.slice(2))));
}

// ------------------------------------------------------------------------------ kill chain

const least = (xs, otherwise) => (xs.length ? xs.reduce((a, b) => (b < a ? b : a)) : otherwise);
const most = (xs, otherwise) => (xs.length ? xs.reduce((a, b) => (b > a ? b : a)) : otherwise);
const timesOf = (agg, pred) => agg.msgs.filter((v) => pred(v.message)).map((v) => v.message.ts);

/** The first message of a session after a time (and satisfying pred), else its first */
function firstOf(agg, after = 0, pred = () => true) {
  const ts = timesOf(agg, pred);
  return least(ts.filter((t) => t > after), least(ts, agg.start));
}

/** When the busiest `window` seconds of a session begin, after a time if it goes on after it */
function peakOf(agg, after, window, pred = () => true) {
  let ts = timesOf(agg, pred);
  const later = ts.filter((t) => t > after);
  if (later.length) ts = later;
  let best = 0, start = agg.start, first = 0;
  ts.forEach((t, i) => {
    while (t - ts[first] > window) first++;
    if (i - first + 1 > best) { best = i - first + 1; start = ts[first]; }
  });
  return start;
}

const outbound = (m) => m.direction === "outbound";
const sentTo = (to) => (m) => m.rcpts.some((r) => r[0] === to);

/** The first evidence of misuse: mail from the new network, or the start of the rush */
function misuseTs(c, after, cfg) {
  const ts = [];
  if (c.new_nets.length) ts.push(firstOf(c.agg, after, (m) => c.new_nets.includes(m.net)));
  if (misuseOf(c.signals).some((k) => k !== "novel_source_net")) ts.push(peakOf(c.agg, after, cfg.burst_window));
  return least(ts, c.agg.start);
}

/** The first forwarded message, the start of the outside fan-out or the largest message */
function exfilTs(c, kinds, after) {
  const a = c.agg, ts = [];
  if (kinds.includes("external_forwarding")) ts.push(firstOf(a, after, sentTo(a.marks.forwarding.to)));
  if (kinds.includes("recipient_fanout")) ts.push(peakOf(a, after, 3600, outbound));
  if (kinds.includes("large_external_send")) {
    const top = most(a.msgs.filter((v) => outbound(v.message)).map((v) => v.message.size), 0);
    ts.push(firstOf(a, after, (m) => outbound(m) && m.size === top));
  }
  return least(ts);
}

/** The first copy of the subject that reached most own mailboxes */
function spreadTs(agg, after) {
  const tpl = sortedBy([...agg.tpl_own_rcpts], ([t, n]) => [-n, t])[0]?.[0] ?? "";
  return firstOf(agg, after, (m) => m.direction === "internal" && m.tpl === tpl);
}

const rowsText = (n) => `${n} row${n !== 1 ? "s" : ""}`;
const words = (kinds) => kinds.join(", ").replaceAll("_", " ");
const inOrder = (events) => sortedBy(events, (e) => [e.ts, STAGES.indexOf(e.stage), e.session_id]).slice(0, EVENTS_MAX);

/** The kill-chain evidence of the members: [{stage, ts, session_id, what, suspect}], `suspect` being
 * the session that an engagement answers */
export function stageEvents(members, cfg) {
  const ev = [];
  const add = (stage, c, ts, what, suspect = "") => ev.push({ stage, ts, session_id: c.agg.session_id, what, suspect });
  const engaged = new Map();
  for (const c of members) {
    const a = c.agg, reply = a.kind === "snd" && a.own ? a.marks.reply_to_suspect : null;
    if (reply) {
      const ts = firstOf(a, 0, sentTo(reply.to));
      engaged.set(a.entity, Math.min(ts, engaged.get(a.entity) ?? ts));
      add("engagement", c, ts, `${a.display} wrote to ${reply.to}`, reply.suspect_session);
    }
  }
  for (const c of members) {
    const a = c.agg, rows = (...keys) => keys.reduce((n, k) => n + (a.status.get(k) ?? 0), 0);
    if (a.kind !== "snd") continue;                   // copies show the same messages again
    if (!a.own || "own_domain_spoof" in c.signals) {
      if ("recipient_harvest" in c.signals) add("recon", c, a.start, `${a.n_failed_rcpts} recipients failed for ${a.display}`);
      if (a.first_block !== null) add("attempt", c, a.first_block, `${rowsText(rows("spam", "quarantined"))} from ${a.display} blocked`);
      if (a.first_ok !== null && (any(LURED, c.signals) || c.flagged)) {
        add("delivery", c, a.first_ok, `${rowsText(rows("delivered"))} from ${a.display} delivered (may be in Junk)`);
      }
      continue;
    }
    const after = engaged.get(a.entity) ?? 0;
    const misuse = misuseOf(c.signals);
    if (misuse.length) add("account_misuse", c, misuseTs(c, after, cfg), `${a.display}: ${words(misuse)}`);
    if ("internal_spread" in c.signals) add("internal_spread", c, spreadTs(a, after), `${a.display} sent one subject to many colleagues`);
    const out = ["external_forwarding", "large_external_send"].filter((k) => k in c.signals);
    if (misuse.includes("recipient_fanout") && engaged.has(a.entity)) out.push("recipient_fanout");
    if (out.length) add("exfil_or_fraud", c, exfilTs(c, out, after), `${a.display}: ${words(out)} to external recipients`);
  }
  return inOrder(ev);
}

/** The chain of a campaign, or null with fewer than two stages. The delivery is that of the mail
 * somebody answered, when there is an answer. Every later stage takes its earliest evidence after
 * the stage it builds on; without any, its earliest. */
export function killChain(events, cfg) {
  if (new Set(events.map((e) => e.stage)).size < 2) return null;
  const chosen = {};
  for (const stage of STAGES) {
    let have = events.filter((e) => e.stage === stage);
    if (!have.length) continue;
    let after = 0;
    if (stage === "delivery") {
      const answered = new Set(events.filter((e) => e.suspect).map((e) => e.suspect));
      const those = have.filter((e) => answered.has(e.session_id));
      if (those.length) have = those;
    } else if (stage === "engagement" && chosen.delivery) after = chosen.delivery.ts;
    else if (LATE_STAGES.includes(stage) && chosen.engagement) after = chosen.engagement.ts;
    chosen[stage] = have.find((e) => e.ts > after) ?? have[0];
  }
  let full = false;
  if (chosen.delivery && chosen.engagement) {
    const t0 = chosen.delivery.ts, t1 = chosen.engagement.ts;
    full = t0 < t1 && LATE_STAGES.some((s) => chosen[s] && t1 < chosen[s].ts && chosen[s].ts <= t0 + cfg.chain_window);
  }
  const ts = Object.values(chosen).map((e) => e.ts);
  return { stages: STAGES.filter((s) => chosen[s]).map((stage) => ({ stage, ts: chosen[stage].ts,
    basis: ATTEMPTS.includes(stage) ? "attempt" : "inferred", session_id: chosen[stage].session_id, what: chosen[stage].what })),
  missing: STAGES.filter((s) => !chosen[s]), full_chain: full, elapsed_s: round6(most(ts) - least(ts)), caveat: CAVEAT };
}

// ------------------------------------------------------------------------------ campaigns

const entityOf = (sid) => sid.slice(0, sid.lastIndexOf("@"));
const sum = (xs) => xs.reduce((a, b) => a + b, 0);

/**
 * The campaign of these live members and the stored campaigns they join. Windows can overlap, and a
 * window that begins in the middle of a session gives it another id: a live session that overlaps a
 * stored one of the same entity is not new, and only its other messages count.
 */
function absorb(old, members, id, cfg) {
  const spans = new Map(old.flatMap((c) => Object.entries(c.spans)));
  const byEntity = new Map();
  for (const [sid, x] of spans) {
    const e = entityOf(sid);
    if (!byEntity.has(e)) byEntity.set(e, []);
    byEntity.get(e).push(x);
  }
  const seen = (entity, start, end) => (byEntity.get(entity) ?? []).some(([lo, hi]) => start <= hi && end >= lo);
  const fresh = members.filter((c) => !seen(c.agg.entity, c.agg.start, c.agg.end));
  const senders = members.filter((c) => c.agg.kind === "snd");
  const prim = (senders.length ? senders : members).map((c) => c.agg);
  const mail = prim.flatMap((a) => a.msgs.map((v) => v.message).filter((m) => !seen(a.entity, m.ts, m.ts)));
  const events = old.flatMap((c) => c.events);
  const told = new Set(events.map((e) => `${e.stage} ${entityOf(e.session_id)}`));
  for (const e of stageEvents(members, cfg)) {
    const entity = entityOf(e.session_id);
    if (!told.has(`${e.stage} ${entity}`) || !seen(entity, e.ts, e.ts)) events.push(e);
  }
  for (const { agg: a } of members) {
    const [lo, hi] = spans.get(a.session_id) ?? [a.start, a.end];
    spans.set(a.session_id, [Math.min(lo, a.start), Math.max(hi, a.end)]);
  }
  const patterns = {};
  const count = (p, n) => { patterns[p] = (patterns[p] ?? 0) + n; };
  for (const c of old) for (const [p, n] of Object.entries(c.patterns)) count(p, n);
  for (const c of fresh) if (c.pattern) count(c.pattern, 1);
  const merged = (name, values) => sorted(new Set([...old.flatMap((c) => c[name]), ...values]));
  const notNet = members.filter((c) => c.agg.kind !== "net");
  return {
    id, patterns, signature: old.length ? old[0].signature : members[0].signature,
    keys: merged("keys", members.flatMap((c) => c.links)),
    attack: old.some((c) => c.attack) || notNet.some((c) => c.family === "attack" && c.flagged),
    first_seen: least([...old.map((c) => c.first_seen), ...members.map((c) => c.agg.start)]),
    last_seen: most([...old.map((c) => c.last_seen), ...members.map((c) => c.agg.end)]),
    days: merged("days", fresh.map((c) => dayOf(c.agg.start))),
    sessions: sum(old.map((c) => c.sessions)) + fresh.length,
    entities: merged("entities", members.map((c) => c.agg.entity)),
    cluster_keys: merged("cluster_keys", notNet.map((c) => c.key)),
    sender_domains: merged("sender_domains", prim.filter((a) => !a.own).flatMap((a) => [...a.sdoms.keys()]).filter((d) => d && d !== OTHER)),
    networks: merged("networks", members.filter((c) => !c.agg.own || "N" in c.signature).flatMap((c) => [...c.agg.nets.keys()]).filter((n) => n !== OTHER)),
    recipients: merged("recipients", prim.flatMap((a) => a.msgs).filter((v) => ["inbound", "internal"].includes(v.message.direction))
      .flatMap((v) => v.rcpts).filter((r) => OK.has(r[1])).map((r) => r[0])).slice(0, RECIPIENTS_MAX),
    delivered: sum(old.map((c) => c.delivered)) + sum(mail.map((m) => m.n_ok)),
    blocked: sum(old.map((c) => c.blocked)) + sum(mail.map((m) => m.n_blocked)),
    events: inOrder(events),
    spans: Object.fromEntries(sorted(spans.keys()).map((sid) => [sid, spans.get(sid)])),
    max_risk: most(old.map((c) => c.max_risk), 0) };
}

const numberOf = (c) => Number(c.id.slice(1));

/**
 * {live (campaigns with live sessions), member (session id -> its campaign), stored (the list after
 * this run)}. A candidate is {agg, signals {kind: severity}, pattern, family, confidence, flagged,
 * key, new_nets}; they come in (start, entity) order. The stored campaigns are not changed.
 */
export function build(cands, stored, usual, cfg) {
  link(cands, usual, cfg);
  let last = most(stored.map(numberOf), 0);
  const live = [], member = new Map(), gone = new Set();
  for (const [members, joined] of groups(cands, stored)) {
    if (!joined.length && !qualifies(members)) continue;
    const old = sortedBy(joined, numberOf);                     // merged under the lowest number
    if (!old.length) last++;
    const c = absorb(old, members, old[0]?.id ?? `K${String(last).padStart(4, "0")}`, cfg);
    for (const x of old) gone.add(x.id);
    live.push(c);
    for (const m of members) member.set(m.agg.session_id, c);
  }
  return { live, member, stored: sortedBy([...stored.filter((c) => !gone.has(c.id)), ...live], numberOf) };
}

export const evict = (stored, now, cfg) => stored.filter((c) => now - c.last_seen <= cfg.campaign_ttl_days * 86400);

/** Two or more days or cluster keys */
export const isWide = (c) => c.days.length >= 2 || c.cluster_keys.length >= 2;

/** The report form: capped lists, this window's sessions first */
export function reportDict(c, liveIds, storedIds, chain) {
  const ids = Object.keys(c.spans);
  return { id: c.id, status: "active", new: !storedIds.has(c.id), patterns: c.patterns, signature: c.signature,
    first_seen: c.first_seen, last_seen: c.last_seen, days: c.days, sessions: c.sessions, entities: c.entities.slice(0, ENTITIES_MAX),
    n_entities: c.entities.length, sender_domains: c.sender_domains.slice(0, ENTITIES_MAX), networks: c.networks.slice(0, ENTITIES_MAX),
    recipients_hit: c.recipients.length, delivered: c.delivered, blocked: c.blocked, max_risk: c.max_risk, kill_chain: chain,
    session_ids: [...ids.filter((s) => liveIds.has(s)), ...ids.filter((s) => !liveIds.has(s))].slice(0, SESSIONS_MAX) };
}
