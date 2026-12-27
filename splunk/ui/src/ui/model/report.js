// The one query layer of the page: everything the views show comes from here, computed from the
// report JSON (DESIGN.md 9), whether the browser engine, the Python engine or the demo made it.
// Pure: no DOM, no clock. Every list has a named order.
import { epochOf } from "../format.js";
import { sigLabel, stageLabel, VERDICT_LABEL, kindLabel } from "../labels.js";
import { redactedPrompt } from "./prompt.js";
import { overlaps, parseNet } from "./ip.js";
import { readTarget } from "./target.js";
import { rollupKeys } from "../../engine/allowlist.js";
import { PAST_SIGNALS } from "../../engine/target.js";

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const arr = (x) => (Array.isArray(x) ? x : []);
const obj = (x) => (x && typeof x === "object" && !Array.isArray(x) ? x : {});
const sum = (o) => Object.values(obj(o)).reduce((s, n) => s + (Number(n) || 0), 0);
/** "snd:a@b" → ["snd", "a@b"]. "ip:192.0.2.1" is no entity of the engine: the page names a row of Threat IPs so. */
export const splitEntity = (e) => { const m = /^(snd|dom|net|rcp|ip):(.*)$/s.exec(String(e ?? "")); return m ? [m[1], m[2]] : ["", String(e ?? "")]; };
export const BLOCKED = ["spam", "quarantined"];
const TABLE = { snd: "senders", dom: "domains", net: "networks" };

/** Parse and check a report's text. Throws a readable error on anything else. */
export function parseReportText(text) {
  let r;
  try { r = JSON.parse(text); } catch { throw new Error("this file is not JSON"); }
  if (!r || typeof r !== "object" || !("exchangeprint" in r) || !Array.isArray(r.anomalies) || !Array.isArray(r.results)) {
    throw new Error("this is not an exchangeprint report");
  }
  if (r.schema !== 1) throw new Error(`report schema ${r.schema} is not supported (this build reads schema 1)`);
  return r;
}

/** Spreadsheet-safe CSV: a cell that could start a formula gets a leading apostrophe. */
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  if (typeof v !== "number" && /^[\s]*[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Counted values, most first (ties by value): [[value, n], ...] */
export function countBy(items) {
  const m = new Map();
  for (const x of items) if (x !== null && x !== undefined && x !== "") m.set(x, (m.get(x) || 0) + 1);
  return [...m].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
}

/** Sort rows by a column; empty values last whichever the direction; ties keep the report's order. */
export function sortRows(rows, sort, value = (r, k) => r[k]) {
  if (!sort?.key) return rows;
  const sign = sort.dir === "asc" ? 1 : -1;
  return rows.map((r, i) => [value(r, sort.key), i, r]).sort((a, b) => {
    const ea = a[0] === null || a[0] === undefined || a[0] === "", eb = b[0] === null || b[0] === undefined || b[0] === "";
    if (ea || eb) return ea - eb || a[1] - b[1];
    return sign * cmp(a[0], b[0]) || a[1] - b[1];
  }).map((x) => x[2]);
}

export class ReportModel {
  constructor(report, { label = "report", source = "engine" } = {}) {
    this.r = report;
    this.label = label;
    this.source = source;                       // "engine" (this browser) | "python" (imported)
    this.target = readTarget(report);           // the mail of one address or range only (DESIGN.md 16), or null
    this.anomalyOf = new Map(report.anomalies.map((a) => [a.session_id, a]));
    this.resultOf = new Map(report.results.map((x) => [x.session_id, x]));
    this.campaignOf = new Map(arr(report.campaigns).map((c) => [c.id, c]));
    this.patternOf = new Map(arr(report.patterns?.library).map((p) => [p.id, p]));
  }

  /** Was this left out because the run is about one address? k: a code of report.target.not_evaluated */
  skipped(k) { return !!this.target?.notEvaluated.includes(k); }
  /** Nothing in this run was compared with a baseline */
  get cold() { return !!this.target?.cold; }

  patternName(id) { return this.patternOf.get(id)?.name || String(id ?? "").replace(/_/g, " "); }

  /** The allow-list mark of an anomaly or a table row: null | "listed" | "conflict" (never hidden) */
  markOf(x) { return x?.allowlisted ? (arr(x.allowlisted.conflicts).length ? "conflict" : "listed") : null; }

  /** The Threat IPs row of an address, or null (none in a report of an earlier version). */
  ipRow(key) { return (this.ipOf ??= new Map(arr(this.r.ips).map((x) => [x.key, x]))).get(key) || null; }

  /** The anomalies that a row of the sender tables counts ("dom:x.example": those of its addresses
   * too, "net:192.0.2.0/24": those that used it), or those of any other entity. "ip:192.0.2.1": the
   * sessions its row names, since the addresses listed on an anomaly are capped. */
  anomaliesOf(entity) {
    if (splitEntity(entity)[0] === "ip") return arr(this.ipRow(splitEntity(entity)[1])?.sessions).map((s) => this.anomalyOf.get(s)).filter(Boolean);
    this.byRow ??= this.r.anomalies.reduce((m, a) => {
      for (const k of new Set([a.entity, ...rollupKeys(a).map(([table, key]) => `${table} ${key}`)])) m.set(k, [...(m.get(k) || []), a]);
      return m;
    }, new Map());
    const [kind, key] = splitEntity(entity);
    return this.byRow.get(TABLE[kind] ? `${TABLE[kind]} ${key}` : entity) || [];
  }

  /** Anomalies that count: allow-listed ones are left out unless they conflict or are asked for. */
  shown(all = false) { return all ? this.r.anomalies : this.r.anomalies.filter((a) => this.markOf(a) !== "listed"); }

  summary() {
    const r = this.r, an = this.shown();
    const count = (f) => an.reduce((n, a) => n + (f(a) ? 1 : 0), 0);
    return {
      label: this.label, source: this.source, version: r.exchangeprint, window: r.window, rows: r.rows, messages: r.messages, sessions: r.sessions,
      anomalies: an.length, hidden: r.anomalies.length - an.length,
      types: Object.fromEntries(["OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN"].map((t) => [t, count((a) => arr(a.types).includes(t))])),
      verdicts: Object.fromEntries(Object.keys(VERDICT_LABEL).map((v) => [v, count((a) => a.analysis?.verdict === v)])),
      clusters: this.skipped("clusters") ? null : arr(r.clusters).length, clusterSkipped: r.cluster_skipped || 0, emerging: this.skipped("population") ? null : arr(r.emerging).length, vanished: this.skipped("population") ? null : arr(r.vanished).length,
      campaigns: { total: arr(r.campaigns).length, new: this.cold ? null : arr(r.campaigns).filter((c) => c.new).length, full: this.skipped("replies") ? null : arr(r.campaigns).filter((c) => c.kill_chain?.full_chain).length },
    };
  }

  overview({ bins = 40, topN = 12, heatKinds = 10, maxPoints = 4000 } = {}) {
    const r = this.r, an = this.shown();
    const counts = Array(bins).fill(0);
    for (const x of r.results) if (typeof x.nn_score === "number") counts[Math.min(bins - 1, Math.max(0, Math.floor(x.nn_score * bins)))]++;
    const points = r.results.filter((x) => typeof x.nn_score === "number").map((x) => {
      const a = this.anomalyOf.get(x.session_id);
      return { start: x.start, nn: x.nn_score, sid: x.session_id, cls: a ? a.analysis?.verdict || "suspicious" : "normal" };
    });
    // every anomaly, and an even stride of the others when there are too many to draw
    const normal = points.filter((p) => p.cls === "normal"), flagged = points.filter((p) => p.cls !== "normal");
    const stride = Math.max(1, Math.ceil(normal.length / maxPoints));
    const drawn = [...normal.filter((_, i) => i % stride === 0), ...flagged];

    const byEntity = new Map();
    for (const a of an) {
      const e = byEntity.get(a.entity) || { entity: a.entity, risk: 0, anomalies: 0, kinds: new Map() };
      e.risk = Math.max(e.risk, a.analysis?.risk_score || 0);
      e.anomalies++;
      for (const k of new Set(arr(a.signals).map((s) => s.kind))) e.kinds.set(k, (e.kinds.get(k) || 0) + 1);
      byEntity.set(a.entity, e);
    }
    const top = [...byEntity.values()].sort((a, b) => b.risk - a.risk || b.anomalies - a.anomalies || cmp(a.entity, b.entity)).slice(0, topN);
    const kinds = countBy(top.flatMap((e) => [...e.kinds.keys()])).slice(0, heatKinds).map((x) => x[0]);
    const cells = top.flatMap((e, i) => kinds.flatMap((k, j) => (e.kinds.has(k) ? [[i, j, e.kinds.get(k)]] : [])));
    return {
      hist: counts, points: drawn, pointsTotal: points.length, thresholds: obj(r.thresholds),
      top: top.map(({ entity, risk, anomalies }) => ({ entity, risk, anomalies })), heat: { entities: top.map((e) => e.entity), kinds, cells },
      status: obj(r.status), directions: obj(r.directions), series: r.series || null, completeness: obj(r.completeness), parse: obj(r.parse_stats),
      own: { domains: arr(r.own_domains?.domains), source: r.own_domains?.source || null },
    };
  }

  /** One table row for a session; an anomaly adds its triage. */
  sessionRow(x) {
    const a = this.anomalyOf.get(x.session_id);
    const st = obj(x.status), total = sum(st);
    return {
      session_id: x.session_id, entity: x.entity, kind: x.kind, start: x.start, messages: x.messages, recipients: x.recipients, types: arr(x.types),
      nn_score: x.nn_score ?? null, signals: arr(x.signals).map((s) => s?.kind || s), pattern: x.top_pattern || null, campaign: x.campaign || null,
      outcome: x.outcome, sending: x.sending?.mode || x.sending || null, delivered: total ? (st.delivered || 0) / total : null,
      display: a?.display || "", risk: a?.analysis?.risk_score ?? null, verdict: a?.analysis?.verdict ?? null, cluster: a?.cluster || null,
      suppressed: a?.suppressed || null, mark: this.markOf(a),
    };
  }

  /** The Anomalies table: {rows, total}. scope "anomalies" | "all" (every session); entity: anomaliesOf only. */
  sessions({ scope = "anomalies", type, verdict, kind, pattern, campaign, text, entity, sort = { key: "risk", dir: "desc" }, listed = false } = {}) {
    const src = scope === "all" ? this.r.results : this.shown(true).map((a) => this.resultOf.get(a.session_id) || a);
    const q = String(text || "").trim().toLowerCase(), of = entity ? new Set(this.anomaliesOf(entity).map((a) => a.session_id)) : null;
    const rows = src.map((x) => this.sessionRow(x)).filter((x) => (listed || x.mark !== "listed") && (!of || of.has(x.session_id))
      && (!type || x.types.includes(type)) && (!verdict || x.verdict === verdict) && (!kind || x.kind === kind)
      && (!pattern || x.pattern === pattern) && (!campaign || x.campaign === campaign)
      && (!q || `${x.session_id} ${x.display} ${x.signals.map(sigLabel).join(" ")} ${x.pattern ? this.patternName(x.pattern) : ""}`.toLowerCase().includes(q)));
    const sorted = sortRows(rows, sort);
    // allow-listed rows rank last, as in the report
    return { rows: [...sorted.filter((x) => x.mark !== "listed"), ...sorted.filter((x) => x.mark === "listed")], total: rows.length };
  }

  facets(scope = "anomalies") {
    const rows = this.sessions({ scope, listed: true }).rows;
    return { types: countBy(rows.flatMap((x) => x.types)), verdicts: countBy(rows.map((x) => x.verdict)), kinds: countBy(rows.map((x) => x.kind)),
      patterns: countBy(rows.map((x) => x.pattern)), campaigns: countBy(rows.map((x) => x.campaign)), signals: countBy(rows.flatMap((x) => x.signals)) };
  }

  /** Everything known about one session, or null. A session that is no anomaly has its result only. */
  session(sid) {
    const x = this.resultOf.get(sid), a = this.anomalyOf.get(sid);
    if (!x && !a) return null;
    const cluster = a?.cluster ? arr(this.r.clusters).find((c) => c.id === a.cluster) || null : null;
    return { ...x, ...a, anomaly: !!a, clusterInfo: cluster, campaignInfo: this.campaignOf.get((a || x).campaign) || null, neighbours: arr(x?.neighbours),
      signals: a ? arr(a.signals) : arr(x.signals).map((k) => ({ kind: k })), mark: this.markOf(a), known: (id) => this.resultOf.has(id) || this.anomalyOf.has(id) };
  }

  /** Could no session of this run match the pattern? Then a run on one address, or one without a baseline, leaves out something it needs. */
  outOfReach(pattern) {
    if (!this.target) return false;
    const signals = new Set([["forwarding", "external_forwarding"], ["replies", "reply_to_suspect"], ["mailbox_floods", "inbound_flood"]].filter(([k]) => this.skipped(k)).map((x) => x[1]).concat(this.cold ? PAST_SIGNALS : []));
    const lost = (p) => (p.what === "f" ? this.cold && ["established", "history", "first_contact", "tpl_variety"].includes(p.arg)
      : p.what === "sig" && String(p.arg).split("|").map((a) => a.split(":")[0]).every((k) => signals.has(k) || (k === "thread_claim" && p.value >= 2 && this.skipped("thread_hijack"))));
    return arr(pattern.require).some(lost) || (arr(pattern.any_of).length > 0 && pattern.any_of.every(lost));
  }

  /** The pattern library with its matches; null for those that this run could not find */
  patterns() {
    const p = obj(this.r.patterns), counts = obj(p.counts), none = (x) => { const n = this.outOfReach(x) && !counts[x.id] ? null : 0; return { sessions: n, entities: n, anomalies: n }; };
    return { library: arr(p.library).map((x) => ({ ...x, ...none(x), ...obj(counts[x.id]) })), version: p.library_version, unmatched: p.unmatched,
      archetypes: arr(this.r.archetypes), emerging: arr(this.r.emerging), vanished: arr(this.r.vanished), drift: arr(this.r.drift) };
  }

  /** Campaigns and their timeline: one lane each, session dots and kill-chain stages. */
  campaigns() {
    const list = [...this.campaignOf.values()].sort((a, b) => (b.max_risk || 0) - (a.max_risk || 0) || epochOf(a.first_seen) - epochOf(b.first_seen) || cmp(a.id, b.id));
    const lane = new Map(list.map((c, i) => [c.id, i]));
    const dots = this.r.results.filter((x) => lane.has(x.campaign)).map((x) => ({ lane: lane.get(x.campaign), ts: x.start, messages: x.messages, sid: x.session_id,
      cls: this.anomalyOf.get(x.session_id)?.analysis?.verdict || "normal" }));
    const stages = list.flatMap((c, i) => arr(c.kill_chain?.stages).map((s) => ({ lane: i, ...s })));
    const here = new Set(dots.map((d) => `${d.lane} ${new Date(d.ts * 1000).toISOString().slice(0, 10)}`));
    const days = list.flatMap((c, i) => arr(c.days).map((d) => ({ lane: i, day: d, earlier: !here.has(`${i} ${d}`) })));
    return { list, dots, stages, days };
  }

  /** Threat senders: kind "address" | "domain" | "network"; filter "all" | "anomalous" | "malicious" | "new" | "after_block" */
  senders({ kind = "address", filter = "all", text = "", sort = null, listed = false } = {}) {
    const table = { address: "senders", domain: "domains", network: "networks" }[kind];
    const all = arr(this.r[table]);
    const test = { all: () => true, anomalous: (s) => s.anomalies > 0, malicious: (s) => s.verdict === "likely_malicious", new: (s) => s.new, after_block: (s) => s.delivered_after_block }[filter];
    const q = text.trim().toLowerCase();
    // the tiles that filter the list count what the list shows: own senders too, allow-listed ones not
    const shown = all.filter((s) => listed || this.markOf(s) !== "listed" || !s.anomalies);
    const rows = shown.filter((s) => test(s)
      && (!q || `${s.key} ${arr(s.sender_domains).join(" ")} ${arr(s.networks).join(" ")} ${arr(s.subjects).join(" ")}`.toLowerCase().includes(q)));
    const ext = all.filter((s) => !s.own);
    const total = (f) => ext.reduce((n, s) => n + (Number(f(s)) || 0), 0);
    return { rows: sortRows(rows, sort, (s, k) => (k === "types" ? arr(s.types).length : s[k])), listed: all.length, total: this.r.tables_total?.[table] ?? all.length,
      marked: all.filter((s) => s.anomalies && this.markOf(s) === "listed").length,
      tiles: { external: ext.length, malicious: shown.filter((s) => s.verdict === "likely_malicious").length, new: this.cold ? null : shown.filter((s) => s.new).length,
        messages: total((s) => s.messages), delivered: total((s) => s.delivered), blocked: total((s) => s.blocked), failed: total((s) => s.failed), other: total((s) => s.other),
        after_block: shown.filter((s) => s.delivered_after_block).length } };
  }

  /**
   * Threat IPs: the source addresses (DESIGN.md 9.1), or null for a report made before that table.
   * filter "all" | "anomalous" (a finding, or one on its whole network) | "malicious" (left out: shared addresses, and those whose worst finding rests on
   * free-mail senders alone) | "new" (its network) | "blocked" | "after_block" | "listed" (threat list) | "shared".
   * tiles: what each filter shows; totals: the window, whatever the lists hide.
   */
  ips({ filter = "all", text = "", sort = null, listed = false } = {}) {
    if (!Array.isArray(this.r.ips) || !this.r.ip_totals) return null;
    const all = this.r.ips, hidden = (s) => !!s.anomalies && this.markOf(s) === "listed";
    const test = { all: () => true, anomalous: (s) => s.anomalies > 0 || s.network_findings > 0, malicious: (s) => s.verdict === "likely_malicious" && !s.shared && !s.freemail_finding, new: (s) => s.new_net === true,
      blocked: (s) => s.blocked > 0, after_block: (s) => s.delivered_after_block > 0, listed: (s) => !!s.threat_list, shared: (s) => !!s.shared };
    // a whole address or network means itself, not every address that starts with the same digits
    const q = text.trim().toLowerCase(), net = parseNet(q);
    const hay = (s) => [s.key, s.network, ...arr(s.senders), ...arr(s.finding_senders), ...arr(s.sender_domains), ...arr(s.subjects), ...arr(s.mailboxes), ...arr(s.campaigns), ...arr(s.mitre),
      ...arr(s.patterns).map((p) => this.patternName(p))].join(" ").toLowerCase();
    const shown = all.filter((s) => listed || !hidden(s));
    const sorted = sortRows(shown.filter((s) => test[filter](s) && (!q || (net ? overlaps(net, parseNet(s.key)) : hay(s).includes(q)))), sort,
      (s, k) => (k === "types" || k === "campaigns" ? arr(s[k]).length : k === "finding_share" ? (s.messages ? s.finding_messages / s.messages : null) : k === "new_net" ? s.new_net === null ? null : Number(s.new_net) : s[k]));
    const last = (s) => this.markOf(s) === "listed";
    return { rows: [...sorted.filter((s) => !last(s)), ...sorted.filter(last)], listed: all.length, total: this.r.tables_total?.ips ?? all.length, marked: all.filter(hidden).length,
      totals: this.r.ip_totals, tiles: { ...Object.fromEntries(Object.keys(test).map((k) => [k, shown.filter(test[k]).length])), ...(this.cold ? { new: null } : {}) } };
  }

  /** Mailboxes: filter "all" | "received" (suspicious mail delivered) | "misuse" (behaves unlike its history) | "engaged" */
  mailboxes({ filter = "all", text = "", sort = null } = {}) {
    const all = arr(this.r.mailboxes);
    const test = { all: () => true, received: (m) => m.suspicious_delivered > 0, misuse: (m) => arr(m.misuse).length > 0, engaged: (m) => m.engaged }[filter];
    const q = text.trim().toLowerCase();
    const rows = all.filter((m) => test(m) && (!q || `${m.address} ${arr(m.suspicious_senders).join(" ")} ${arr(m.campaigns).join(" ")}`.toLowerCase().includes(q)));
    return { rows: sortRows(rows, sort, (m, k) => (k === "stage" ? stageLabel(m.stage || "") : k === "misuse" ? arr(m.misuse).length : m[k])), listed: all.length,
      total: this.r.tables_total?.mailboxes ?? all.length,
      tiles: { mailboxes: this.r.tables_total?.mailboxes ?? all.length, received: all.filter((m) => m.suspicious_delivered > 0).length, engaged: this.skipped("mailbox_activity") ? null : all.filter((m) => m.engaged).length,
        misuse: this.skipped("mailbox_activity") ? null : all.filter((m) => arr(m.misuse).length).length, blocked: all.reduce((n, m) => n + (m.suspicious_blocked || 0), 0) } };
  }

  /**
   * Who wrote to whom, from the anomalies' edges. scope "flagged" (likely malicious and suspicious)
   * | "all" anomalies | "entity" | "campaign" | "cluster", with value. Nodes are capped by weight.
   */
  graph({ scope = "flagged", value = "", maxNodes = 300 } = {}) {
    const mine = scope === "entity" ? new Set(this.anomaliesOf(value)) : null;
    const ip = scope === "entity" && splitEntity(value)[0] === "ip" ? this.ipRow(splitEntity(value)[1]) : null;
    const an = this.shown(scope === "entity").filter((a) => (scope === "all" ? true : scope === "campaign" ? a.campaign === value : scope === "cluster" ? a.cluster === value
      : scope === "entity" ? mine.has(a) || arr(a.edges).some((e) => `snd:${e.sender}` === value || `rcp:${e.recipient}` === value)
        : a.analysis?.verdict !== "benign"));
    const nodes = new Map(), edges = new Map();
    const node = (id, kind, weight, extra = {}) => {
      const n = nodes.get(id) || { id, kind, label: splitEntity(id)[1], weight: 0, verdict: null, risk: -1, anomalies: 0 };
      n.weight += weight;
      if ((extra.risk ?? -1) > n.risk) { n.risk = extra.risk; n.verdict = extra.verdict; }
      n.anomalies += extra.anomalies || 0;
      nodes.set(id, n);
    };
    const link = (a, b, kind, n) => {
      if (a === b) return;
      const k = `${a}\n${b}`;
      const e = edges.get(k) || { src: a, dst: b, kind, n: 0 };
      e.n += n;
      edges.set(k, e);
    };
    // the address itself gets no verdict: the risk is that of the findings, and decides only its place in the order
    if (ip && an.length) node(value, "ip", ip.messages, { risk: ip.max_risk, verdict: null });
    for (const a of an) {
      const [kind] = splitEntity(a.entity);
      if (ip) link(value, a.entity, "used by", 1);
      node(a.entity, kind, a.messages || 1, { risk: a.analysis?.risk_score, verdict: a.analysis?.verdict, anomalies: 1 });
      for (const e of arr(a.edges)) {
        // a sender entity is keyed with its digits taken out; the edge keeps the address as seen
        const s = kind === "snd" ? a.entity : `snd:${e.sender}`, r = kind === "rcp" ? a.entity : `rcp:${e.recipient}`;
        if (s !== a.entity) node(s, "snd", e.messages || 1);
        if (r !== a.entity) node(r, "rcp", e.messages || 1);
        link(s, r, "sent to", e.messages || 1);
        if (kind === "dom" || kind === "net") link(a.entity, s, kind === "dom" ? "domain of" : "network of", 1);
      }
      if (a.campaign) { node(a.campaign, "campaign", 1); link(a.campaign, a.entity, "in campaign", 1); }
      if (a.cluster) { node(a.cluster, "cluster", 1); link(a.cluster, a.entity, "in cluster", 1); }
    }
    const order = [...nodes.values()].sort((a, b) => b.risk - a.risk || b.weight - a.weight || cmp(a.id, b.id));
    const kept = order.slice(0, maxNodes);
    const index = new Map(kept.map((n, i) => [n.id, i]));
    const drawn = [...edges.values()].filter((e) => index.has(e.src) && index.has(e.dst)).sort((a, b) => b.n - a.n || cmp(a.src, b.src) || cmp(a.dst, b.dst));
    return { nodes: kept, edges: drawn, index, total: order.length };
  }

  /** The prompt an analyst can paste into an LLM they are allowed to use (nothing is sent); vips: names to mask. */
  prompt(sid, vips = []) { const s = this.session(sid); return s?.anomaly ? redactedPrompt(s, this, vips) : null; }

  /** {name, text, mime} of the report ("json"), its sessions ("jsonl"), the anomalies ("csv") or the listed source addresses ("ips"). */
  exportRun(format) {
    const about = this.target ? `ip-${this.target.cidrs.slice(0, 2).join("-").replace(/[^0-9a-z.]+/gi, "_")}-` : "";
    const base = `exchangeprint-${about}${String(this.r.window?.end || "report").slice(0, 10)}`;
    if (format === "json") return { name: `${base}.json`, text: JSON.stringify(this.r), mime: "application/json" };
    if (format === "jsonl") return { name: `${base}-sessions.jsonl`, text: this.r.results.map((x) => JSON.stringify(x)).join("\n") + "\n", mime: "application/x-ndjson" };
    const csv = (name, table) => ({ name: `${base}-${name}.csv`, text: table.map((l) => l.map(csvCell).join(",")).join("\r\n") + "\r\n", mime: "text/csv" });
    if (format === "ips") {
      const cols = ["key", "network", "shared", "max_risk", "verdict", "threat_list", "new_net", "net_senders", "first_seen", "last_seen", "messages", "finding_messages", "finding_delivered", "freemail_finding", "own_messages", "bounces", "freemail", "recipients", "n_mailboxes",
        "delivered", "blocked", "failed", "other", "bytes", "n_senders", "n_domains", "other_domains", "first_block", "delivered_after_block", "time_to_block", "anomalies", "network_findings", "types", "patterns", "campaigns", "mitre",
        "finding_senders", "senders", "sender_domains", "subjects"];
      const name = { key: "ip", max_risk: "worst_finding_risk", verdict: "worst_finding_verdict", new_net: "network_new", net_senders: "network_baseline_senders", first_seen: "first_seen_utc", last_seen: "last_seen_utc", first_block: "first_block_utc",
        n_mailboxes: "mailboxes_reached", freemail_finding: "worst_finding_freemail_only", time_to_block: "time_to_block_s", finding_senders: "finding_senders_max10", senders: "senders_max10", sender_domains: "sender_domains_max10", subjects: "subjects_max5" };
      const cell = (r, k) => (/^(first|last)_/.test(k) && r[k] !== null ? new Date(r[k] * 1000).toISOString() : Array.isArray(r[k]) ? r[k].join("; ") : r[k]);
      return csv("source-ips", [[...cols.map((k) => name[k] || k), "allowlisted"], ...this.ips({ listed: true }).rows.map((r) => [...cols.map((k) => cell(r, k)), this.markOf(r) || ""])]);
    }
    const cols = ["session_id", "entity", "kind", "risk", "verdict", "types", "display", "pattern", "campaign", "outcome", "sending", "start_utc", "messages", "recipients", "delivered_share", "nn_score", "signals", "allowlisted"];
    const rows = this.sessions({ listed: true }).rows.map((x) => [x.session_id, x.entity, kindLabel(x.kind), x.risk, x.verdict, x.types.join(" "), x.display, x.pattern, x.campaign, x.outcome,
      x.sending, new Date(x.start * 1000).toISOString(), x.messages, x.recipients, x.delivered, x.nn_score, x.signals.join(" "), x.mark || ""]);
    return csv("anomalies", [cols, ...rows]);
  }
}
