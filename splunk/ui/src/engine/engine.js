// engine.py in the browser: build a baseline, tune the threshold, detect (DESIGN.md sections 8-10).
//
// Every batch goes the same way: rows -> messages -> sessions -> fingerprints -> vectors. A baseline
// learns them in order. detect compares a live window with the finished baseline and never changes
// the state, unless `learn` asks it to add the sessions that nothing flagged.
//
// The state is JSON that the Python engine reads and writes too.
import * as allowlist from "./allowlist.js";
import * as campaigns from "./campaigns.js";
import { build as buildSessions } from "./aggregate.js";
import { analyse, isChurn } from "./analyst.js";
import { Archetypes, SparseIndex, emerging, populationReport } from "./archetypes.js";
import { MAXIMA, Profiles, TABLES } from "./baseline.js";
import { signalIds } from "./catalogue.js";
import { Config, Context, VERSION, domainOf, push, registrable } from "./config.js";
import { HashingEmbedder, dot, f32, percentile } from "./embed.js";
import { Buckets, IPS_MAX, ipTable, mailboxTable, senderTables } from "./entities.js";
import { fingerprint, fingerprintInOrder, knownSender, learnStopTokens } from "./fingerprint.js";
import { dumpsCompact, plain } from "./jsonio.js";
import { LIBRARY, LIBRARY_VERSION, MAX_CONFIDENCE } from "./library.js";
import { build as buildMessages, ownDomains } from "./messages.js";
import { buildView, match } from "./patterns.js";
import { parseJson } from "./pyjson.js";
import { pyRound, round6 } from "./pyfmt.js";
import { pyCmp, sorted, sortedBy } from "./pystr.js";
import { outcome, sending } from "./sending.js";
import { VectorStore } from "./store.js";
import { NoTargetMail, UNSEEN_STAGES, ownStats, unusable } from "./target.js";

const STATE_FORMAT = 1;
const REPORT_SCHEMA = 1;
const DAY = 86400;
const NEIGHBOURS = 5;
const CLUSTER_ENTITIES = 50;
const CLUSTER_MAX = 3000;                // different vectors compared with one another
const TUNE_MIN_SESSIONS = 10;
const TUNE_FLOOR = 0.6, TUNE_CEILING = 0.8;
const LEARNED_GAP = 3600;                // seconds without a row that a learned period may span
const COMPLETENESS = ["sender", "subject", "size", "ip", "to_ip", "mid"];

const lowest = (xs) => xs.reduce((a, b) => (b < a ? b : a));
const highest = (xs) => xs.reduce((a, b) => (b > a ? b : a));
const iso = (ts) => `${new Date(Math.trunc(ts) * 1000).toISOString().slice(0, 19)}Z`;

/** Calls onProgress({stage, done, total}) at the start of a stage, and within it at most twice a
 * second. Never in a report. */
class Progress {
  constructor(onProgress) { this.emit = onProgress ?? null; }
  step(stage, total = null) {
    this.stage = stage;
    this.total = total;
    this.tick(0, true);
  }
  tick(done, now = false) {
    if (!this.emit || !(now || done % 64 === 0)) return;
    const t = performance.now();
    if (!now && t - this.last < 500) return;
    this.last = t;
    this.emit({ stage: this.stage, done, total: this.total });
  }
}

// --------------------------------------------------------------------------------- the state

/** Everything learned: configuration, profiles, vectors, archetypes and campaigns */
export class State {
  constructor(config) {
    this.config = config;
    this.own_domains = { domains: [], source: "configured" };
    this.profiles = new Profiles(config);
    this.store = new VectorStore();
    this.stop_tokens = [];
    this.archetypes = new Archetypes();
    this.campaigns = [];
    this.results_until = null;           // end of the last window learned
    this.learned = [];                   // periods whose rows were learned, in order
  }

  /** The configuration; the profiles read it too */
  get config() { return this._config; }
  set config(config) {
    this._config = config;
    if (this.profiles) this.profiles.cfg = config;
  }

  /** `partners`: the domains that wrote to the organisation and were written to */
  context() {
    const { used, contacted } = this.profiles;
    return new Context(this.config, this.own_domains.domains, [...contacted.keys()].filter((d) => used.sdoms.has(d)));
  }

  hasLearned(ts) {
    let i = this.learned.length;
    while (i > 0 && this.learned[i - 1][0] > ts) i--;
    return i > 0 && ts <= this.learned[i - 1][1];
  }

  /** Note the periods of these rows, joined with those already learned */
  cover(times) {
    const join = (spans) => {
      const out = [];
      for (const [lo, hi] of spans) {
        const last = out[out.length - 1];
        if (last && lo - last[1] <= LEARNED_GAP) last[1] = Math.max(last[1], hi);
        else out.push([lo, hi]);
      }
      return out;
    };
    this.learned = join([...this.learned, ...join([...times].sort(pyCmp).map((t) => [t, t]))].sort(pyCmp));
  }

  embedder() { return new HashingEmbedder(this.store.dim, this.stop_tokens); }

  get window() { return [this.profiles.window_start, this.profiles.window_end]; }

  toDict() {
    const { used, ...profiles } = this.profiles.toDict();
    const { leaders, days } = this.archetypes.toDict();
    return { exchangeprint_state: STATE_FORMAT, version: VERSION, config: this.config.toDict(), own_domains: this.own_domains,
      window: this.window, popularity: used, profiles, stop_tokens: this.stop_tokens, vectors: this.store.toList(),
      archetypes: leaders, days, campaigns: this.campaigns, results_until: this.results_until, learned: this.learned };
  }

  /** The state file's text (Python: jsonio.dumps_compact(state.to_json())) */
  toJSON() { return dumpsCompact(this.toDict()); }

  /** Throws for anything that is not a state of this format */
  static fromJSON(text) {
    let d = null;
    try { d = parseJson(text); } catch { /* reported as a wrong format */ }
    if (!isDict(d) || d.exchangeprint_state !== STATE_FORMAT) throw new Error(`not an exchangeprint state (format ${STATE_FORMAT})`);
    const bad = misfit(d, STATE_SHAPE);
    if (bad) throw new Error(`damaged exchangeprint state (${bad})`);
    if (d.profiles.window.length !== 2) throw new Error("damaged exchangeprint state (state.profiles.window: expected two ends)");
    if (d.vectors.some((v) => !TYPES.scalar(v[0]))) throw new Error("damaged exchangeprint state (a vector has no session id)");
    try {
      const s = new State(Config.fromDict(d.config));
      s.own_domains = d.own_domains;
      s.profiles = Profiles.fromDict({ ...d.profiles, used: d.popularity }, s.config);
      s.stop_tokens = d.stop_tokens;
      s.store = VectorStore.fromList(d.vectors);
      s.archetypes = Archetypes.fromDict({ leaders: d.archetypes, days: d.days });
      s.campaigns = d.campaigns;
      s.results_until = d.results_until;
      s.learned = d.learned;
      return s;
    } catch (e) {
      throw new Error(`damaged exchangeprint state (${e.message})`);
    }
  }
}

// ---- the shape of a state: a type, [shape of every element] or {key: shape}, "*" for any key
const isDict = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const TYPES = { int: Number.isInteger, number: Number.isFinite, str: (x) => typeof x === "string",
  bool: (x) => typeof x === "boolean", scalar: (x) => x === null || typeof x !== "object", list: Array.isArray, dict: isDict };
const PROFILE = { sessions: "int", first_seen: "number", last_seen: "number", ...Object.fromEntries(MAXIMA.map((k) => [k, "number"])),
  sets: { "*": ["scalar"] } };
const LEADER = { sid: "str", label: ["str"], n: "int", entities: ["str"], cols: ["int"], vals: ["number"], days: { "*": "int" } };
const CAMPAIGN = { id: "str", patterns: { "*": "int" }, signature: { "*": "str" }, keys: ["str"], attack: "bool", first_seen: "number",
  last_seen: "number", days: ["str"], sessions: "int", entities: ["str"], cluster_keys: ["str"], sender_domains: ["str"], networks: ["str"],
  recipients: ["str"], delivered: "int", blocked: "int", max_risk: "int", spans: { "*": ["number"] },
  events: [{ stage: "str", ts: "number", session_id: "str", what: "str", suspect: "str" }] };
const STATE_SHAPE = {
  config: "dict", own_domains: { domains: ["str"], source: "str" }, window: ["number"],
  popularity: Object.fromEntries(TABLES.map((t) => [t, { "*": ["int"] }])),
  profiles: { n_sessions: "int", window: ["number"], entities: { "*": PROFILE }, contacted: { "*": "number" }, own_nets: { "*": "number" } },
  stop_tokens: ["str"], vectors: ["list"], archetypes: [LEADER], days: { "*": "int" }, campaigns: [CAMPAIGN], results_until: "number",
  learned: [["number"]] };

/** Where a parsed state first differs from `shape`, or "" */
function misfit(x, shape, where = "state") {
  if (typeof shape === "string") return TYPES[shape](x) ? "" : `${where}: expected ${shape}`;
  if (Array.isArray(shape)) {
    if (!Array.isArray(x)) return `${where}: expected list`;
    for (let i = 0; i < x.length; i++) {
      const bad = misfit(x[i], shape[0], `${where}[${i}]`);
      if (bad) return bad;
    }
    return "";
  }
  if (!isDict(x)) return `${where}: expected dict`;
  for (const k of "*" in shape ? Object.keys(x) : Object.keys(shape)) {
    const bad = Object.hasOwn(x, k) ? misfit(x[k], shape["*"] ?? shape[k], `${where}.${k}`) : `${where}.${k}: missing`;
    if (bad) return bad;
  }
  return "";
}

// ---------------------------------------------------------------------------------- baseline

/** Learn a baseline, or extend `state` in place with the rows of periods it has not learned (its own
 * configuration and own domains then stay as they are). Throws when there is no session. */
export function buildBaseline(rows, cfg, state = null, onProgress = null) {
  const prog = new Progress(onProgress), fresh = state === null;
  if (fresh) {
    state = new State(cfg);
    state.own_domains = ownDomains(rows, cfg);
  }
  const ctx = state.context(), given = rows.length;
  prog.step("sessions");
  rows = rows.filter((r) => !state.hasLearned(r.ts));
  const aggs = buildSessions(buildMessages(rows, state.config, ctx.own), ctx, state.profiles)
    .filter((a) => !state.store.index.has(a.session_id));
  if (!aggs.length) {
    throw new Error(fresh ? "no sessions: the files hold no usable message trace rows"
      : `no new sessions to add: ${given - rows.length} of ${given} rows are from periods already learned`);
  }
  state.cover(rows.map((r) => r.ts));
  prog.step("fingerprint", aggs.length);
  const fps = fingerprintInOrder(aggs, state.profiles, ctx);
  if (fresh) state.stop_tokens = learnStopTokens(fps.map((f) => f.tokens), state.config);
  prog.step("archetypes", aggs.length);
  const embedder = state.embedder(), first = oldestDay(state);
  aggs.forEach((a, i) => {
    if (a.start >= first) remember(state, a, fps[i], embedder.embedOne(fps[i].tokens));
    prog.tick(i + 1);
  });
  evict(state);
  state.results_until = state.profiles.window_end;
  return state;
}

function remember(state, a, fp, row) {
  state.store.add(a.session_id, a.entity, a.start, row, fp.signals.some((s) => !isChurn(s.kind, s.severity)));
  state.archetypes.learn(a.session_id, a.entity, campaigns.dayOf(a.start), row, fp.tokens);
}

/** The start of the first day still kept, counted from the end of the window */
const oldestDay = (state) => (Math.floor(state.profiles.window_end / DAY) - state.config.profile_ttl_days) * DAY;

/** Forget what is older than its time to live, counted from the end of the window. Vectors and
 * archetypes go by whole days. */
function evict(state) {
  const now = state.profiles.window_end, first = oldestDay(state);
  state.profiles.evict(now);
  const kept = state.store.rows().filter((r) => r[2] >= first);
  if (kept.length < state.store.length) {
    state.store = new VectorStore(state.store.dim);
    for (const r of kept) state.store.add(...r);
    state.archetypes.evict(campaigns.dayOf(first));
  }
  state.campaigns = campaigns.evict(state.campaigns, now, state.config);
}

// -------------------------------------------------------------------------------------- tune

/** Leave-one-out nearest-neighbour scores of the baseline, and the outlier threshold they suggest:
 * just below the score of one session in a thousand, from TUNE_FLOOR to TUNE_CEILING. A session with
 * nothing but everyday change counts as 1. The warm-up days are left out. */
export function tune(state, apply = false, onProgress = null) {
  const { store, config } = state;
  if (store.length < TUNE_MIN_SESSIONS) {
    throw new Error(`tuning needs at least ${TUNE_MIN_SESSIONS} baseline sessions, there are ${store.length}`);
  }
  const prog = new Progress(onProgress);
  const warm = state.window[0] + config.warmup_days * DAY;
  let rows = store.rows().filter((r) => r[2] >= warm);
  if (!rows.length) rows = store.rows();
  const n = rows.length, count = Math.min(n, config.tune_max_queries);
  prog.step("tune", count);
  const scores = [];
  for (let i = 0; i < count; i++) {
    const [sid, , , row, real] = rows[Math.floor((i * n) / count)];
    scores.push(real ? store.search(row, 1, { exclude: [sid] })[0][0][1] : 1);
    prog.tick(i + 1);
  }
  const p = [0.1, 1, 5, 50].map((q) => [q, percentile(scores, q)]);
  const fit = p[0][1] - 0.02;
  const suggested = Math.min(TUNE_CEILING, Math.max(TUNE_FLOOR, fit));
  const out = { sessions: store.length, queries: count, current: config.outlier_threshold, suggested: pyRound(suggested, 4),
    limited: fit !== suggested, percentiles: Object.fromEntries(p.map(([q, v]) => [`p${q}`, round6(v)])), applied: apply };
  if (apply) config.outlier_threshold = out.suggested;
  return out;
}

// ------------------------------------------------------------------------------------ detect

/** What counts as one source: the registrable domain of an external sender, else the entity */
export function clusterKey(a) {
  const address = a.entity.slice(4);
  if ((a.kind === "snd" || a.kind === "dom") && !a.own && address !== "<>") return registrable(a.kind === "dom" ? address : domainOf(address));
  return a.entity;
}

/** One session of the live window and everything found out about it */
class Live {
  constructor(a, fp, row) {
    this.a = a;
    this.fp = fp;
    this.row = row;
    this.key = clusterKey(a);
    this.severities = Object.fromEntries(fp.signals.map((s) => [s.kind, s.severity]));
    this.strongest = fp.signals.reduce((m, s) => Math.max(m, s.severity), 0);
    this.types = [];
    this.hits = [];
    this.own_best = null;
    this.matches = [];
    this.cluster = null;                 // [cluster, similarity to its centre]
    this.suppressed = null;
    this.archetype = null;               // [name, similarity]
    this.campaign = null;
    this.outcome = outcome(a.kind, a.own && !("own_domain_spoof" in this.severities), a.status);
    this.sending = sending(a, fp.timing, fp.features);
  }
  get nn() { return this.hits.length ? this.hits[0][1] : 0; }
  get top() { return this.matches[0] ?? null; }
  /** The best attack or abuse match, when that family leads */
  get maliciousTop() { return this.top && this.top.family !== "benign" ? this.top : null; }
}

/** The report on a live window. `allow` holds allow-list entries, `stats` the counters of the parser.
 * The state changes only with `learn`: it then gains the campaigns and the sessions that were not
 * flagged. `target` (a Target): only the mail of these source addresses (DESIGN.md section 16); then
 * `baseline` false compares with nothing and takes the configuration of an empty state. */
export function detect(rows, state, { learn = false, allow = null, stats = {}, onProgress = null, target = null, baseline = true } = {}) {
  if (target && learn) throw new Error("a targeted run never learns");
  if (!baseline && (!target || state.store.length)) throw new Error("a run without a baseline needs a target and an empty state");
  if (baseline && !state.store.length) throw new Error("the state holds no baseline");
  const prog = new Progress(onProgress), cold = !baseline;
  if (target) {
    rows = rows.filter((r) => target.keep(r));
    if (!rows.length) throw new NoTargetMail(plain(target.report(stats, { against: cold ? null : againstOf(rows, state) })), unusable(stats));
  }
  if (cold) {
    state = new State(state.config);
    state.own_domains = ownDomains(rows, state.config, true);
  }
  const cfg = state.config, ctx = state.context();
  Object.assign(ctx, { target, cold });
  prog.step("sessions");
  const messages = buildMessages(rows, cfg, ctx.own);
  const aggs = buildSessions(messages, ctx, state.profiles);
  if (!aggs.length) throw new Error("no sessions: the files hold no usable message trace rows");

  prog.step("fingerprint", aggs.length);
  const embedder = state.embedder();
  const lives = aggs.map((a, i) => {
    const fp = fingerprint(a, state.profiles, ctx);
    const x = new Live(a, fp, embedder.embedOne(fp.tokens));
    if (knownSender(a, fp.signals, ctx)) x.suppressed = "known sender";
    prog.tick(i + 1);
    return x;
  });
  prog.step("neighbours", lives.length);
  if (!cold) lives.forEach((x, i) => {
    [x.hits, x.own_best] = state.store.search(x.row, NEIGHBOURS, { entity: x.a.entity, exclude: [x.a.session_id] });
    prog.tick(i + 1);
  });
  prog.step("patterns", lives.length);
  lives.forEach((x, i) => {
    x.matches = match(LIBRARY, buildView(x.a, x.fp, state.profiles));
    x.types = typesOf(x, cfg, cold);
    prog.tick(i + 1);
  });
  prog.step("clusters");
  const { clusters, skipped } = target ? { clusters: [], skipped: 0 } : clustersOf(lives, cfg);
  prog.step("archetypes");
  const population = archetypesOf(lives, state, target);
  prog.step("campaigns");
  const { found, stored } = campaignsOf(lives, state);
  const chains = new Map(found.map((c) => [c.id, campaigns.killChain(c.events, cfg)]));
  if (target) {
    for (const chain of chains.values()) {
      if (!chain) continue;
      chain.not_evaluated = chain.missing.filter((s) => UNSEEN_STAGES.includes(s));
      chain.missing = chain.missing.filter((s) => !UNSEEN_STAGES.includes(s));
    }
  }

  prog.step("analyst");
  const anomalies = lives.filter((x) => x.types.length).map((x) => anomalyOf(x, chains, cold));
  const byId = new Map(found.map((c) => [c.id, c]));
  for (const a of anomalies) {
    const c = byId.get(a.campaign);
    if (c) c.max_risk = Math.max(c.max_risk, a.analysis.risk_score);
  }
  prog.step("tables");
  const start = messages[0].ts, end = highest(messages.map((m) => m.ts));
  const buckets = new Buckets(start, end);
  const { tables, totals } = senderTables(messages, anomalies, state.profiles, buckets, target, cold);
  const ips = ipTable(messages, lives.filter((x) => x.types.length).map((x, i) => [anomalies[i], x.a]), state.profiles, ctx, buckets);
  const boxes = mailboxTable(messages, anomalies, state.profiles, buckets, target, cold);
  const before = new Set(state.campaigns.map((c) => c.id)), here = new Set(lives.map((x) => x.a.session_id));
  const nn = lives.map((x) => x.nn);
  const report = {
    exchangeprint: VERSION, schema: REPORT_SCHEMA, org: sorted(new Set(messages.map((m) => m.org).filter(Boolean))),
    own_domains: state.own_domains, window: { start: iso(start), end: iso(end) }, rows: rows.length,
    messages: messages.filter((m) => !m.again).length, sessions: lives.length, parse_stats: stats, completeness: completenessOf(rows),
    thresholds: { outlier: cfg.outlier_threshold, cluster: cfg.cluster_threshold },
    baseline: cold ? null : { sessions: state.store.length, from: iso(state.window[0]), to: iso(state.window[1]), days: state.archetypes.days.size },
    score_distribution: { p1: percentile(nn, 1), p50: percentile(nn, 50) },
    status: countBy(messages.flatMap((m) => m.rcpts), (r) => r[1]), directions: countBy(messages, (m) => m.direction),
    series: seriesOf(messages, anomalies, buckets), clusters, cluster_skipped: skipped, anomalies, results: lives.map((x) => resultOf(x, cold)),
    patterns: patternCounts(lives), ...population,
    campaigns: sortedBy(found.map((c) => campaigns.reportDict(c, here, before, chains.get(c.id))), (c) => [-c.max_risk, c.id]),
    ...tables, ips: ips.rows, ip_totals: ips.totals, mailboxes: boxes.rows,
    tables_total: { ...totals, ips: ips.total, mailboxes: boxes.total } };
  if (target) asTargeted(report, target, stats, cold ? null : againstOf(rows, state), aggs, new Set(rows.map((r) => r.ip)));
  if (learn) {
    report.learned = learnFrom(lives, stored, state);
    state.cover(rows.map((r) => r.ts));
  }
  allowlist.apply(report, allow);
  return plain(report, round6);          // a copy: the report shares nothing with the state
}

/** The rows of a targeted run before, within and after the period of the baseline */
function againstOf(rows, state) {
  const [lo, hi] = state.window;
  const before = rows.filter((r) => r.ts < lo).length, after = rows.filter((r) => r.ts > hi).length;
  return { before, within: rows.length - before - after, after };
}

/** The target block, and null for what the choice of the rows decides or no baseline can tell */
function asTargeted(report, target, stats, against, aggs, ips) {
  report.target = target.report(stats, { rows: report.rows, messages: report.messages, sessions: aggs, against, ownSource: report.own_domains.source, ips });
  report.parse_stats = ownStats(stats);
  report.completeness.ip = null;
  report.thresholds.cluster = null;
  if (against) return;
  report.thresholds.outlier = null;
  report.score_distribution = { p1: null, p50: null };
  for (const c of report.campaigns) c.new = null;
}

function countBy(xs, key) {
  const out = new Map();
  for (const x of xs) out.set(key(x), (out.get(key(x)) ?? 0) + 1);
  return out;
}

/** OUTLIER (unlike the baseline, and more than everyday change) and PATTERN (a strong attack or abuse
 * match, as sure as that pattern can be, and always a sender on the threat list, however ordinary its
 * mail looks). Clusters and campaigns are added later. */
function typesOf(x, cfg, cold) {
  const out = [];
  if (!cold && x.nn < cfg.outlier_threshold && x.fp.signals.some((s) => !isChurn(s.kind, s.severity))) out.push("OUTLIER");
  const m = x.maliciousTop;
  if ("threat_list" in x.severities || (m && m.score >= cfg.pattern_flag_score && m.confidence === MAX_CONFIDENCE.get(m.id))) out.push("PATTERN");
  return out;
}

/**
 * Near-identical sessions of several sources, each with a real signal: single linkage at the cluster
 * threshold. Mail that is known to the baseline or was wholly blocked needs a strong signal. Adds
 * CLUSTER to the members. At most CLUSTER_MAX different vectors are compared, delivered mail and
 * strong signals first; `skipped` is the number of sessions left out.
 */
function clustersOf(lives, cfg) {
  const elig = lives.filter((x) => !x.suppressed
    && (x.strongest >= 3 || (x.strongest === 2 && x.nn < cfg.cluster_max_nn && x.outcome !== "blocked")));
  const same = new Map();                // equal vectors are compared once
  elig.forEach((x, i) => push(same, `${x.row.cols.join()}|${x.row.vals.join()}`, i));
  const kinds = sortedBy([...same.values()], (k) => [elig[k[0]].outcome === "blocked", -elig[k[0]].strongest, k[0]])
    .slice(0, CLUSTER_MAX).sort((a, b) => a[0] - b[0]);
  const skipped = elig.length - kinds.reduce((n, k) => n + k.length, 0);
  const index = new SparseIndex();
  const parent = kinds.map((_, i) => i);
  const links = kinds.map((k) => k.length - 1);          // near-identical others of each member
  const find = (i) => {
    while (parent[i] !== i) i = parent[i] = parent[parent[i]];
    return i;
  };
  kinds.forEach((members, i) => {
    const { row } = elig[members[0]];
    index.scores(row).forEach((s, j) => {
      if (f32(s) < cfg.cluster_threshold) return;
      links[i] += kinds[j].length;
      links[j] += members.length;
      const a = find(i), b = find(j);
      parent[Math.max(a, b)] = Math.min(a, b);
    });
    index.add(row);
  });
  const groups = new Map(), near = new Map();
  kinds.forEach((members, i) => {
    for (const m of members) {
      push(groups, find(i), m);
      near.set(m, links[i]);
    }
  });
  const clusters = [];
  for (const group of groups.values()) {                 // in the order of the earliest member
    const ms = group.sort((a, b) => a - b);
    const keys = new Set(ms.filter((i) => elig[i].a.kind !== "net").map((i) => elig[i].key));
    if (keys.size < cfg.cluster_min_entities) continue;
    const c = sortedBy(ms, (i) => [-near.get(i), i])[0];
    const sims = new Map(ms.map((i) => [i, i === c ? 1 : dot(elig[i].row, elig[c].row)]));
    const others = ms.filter((i) => i !== c).map((i) => sims.get(i));
    const names = sorted(new Set(ms.map((i) => elig[i].a.entity)));
    const cluster = { id: `C${clusters.length + 1}`, size: ms.length, entities: names.slice(0, CLUSTER_ENTITIES), n_entities: names.length,
      cluster_keys: keys.size, centre: elig[c].a.session_id, min_similarity: lowest(others), max_similarity: highest(others) };
    clusters.push(cluster);
    for (const i of ms) {
      elig[i].cluster = [cluster, sims.get(i)];
      elig[i].types.push("CLUSTER");
    }
  }
  return { clusters, skipped };
}

function archetypesOf(lives, state, target) {
  const arch = state.archetypes, names = arch.names();
  const seen = [], strangers = [];
  for (const x of lives) {
    const [i, sim] = arch.assign(x.row);
    if (names.has(i)) x.archetype = [names.get(i), sim];
    if (i < 0) {
      strangers.push({ sid: x.a.session_id, entity: x.a.entity, key: x.key, row: x.row, tokens: x.fp.tokens, severity: x.strongest,
        pattern: x.top?.id ?? null });
    }
    seen.push([i, campaigns.dayOf(x.a.start), x.key]);
  }
  if (target) return { archetypes: [], vanished: [], drift: [], emerging: [] };         // the volumes of all mail are not known
  const hours = (highest(lives.map((x) => x.a.end)) - lowest(lives.map((x) => x.a.start))) / 3600;
  return { ...populationReport(arch, seen, hours), emerging: emerging(strangers) };
}

/** {found (campaigns seen in this window), stored (all stored ones after it)}. Adds CAMPAIGN to the
 * members of a wide campaign with an attack pattern. */
function campaignsOf(lives, state) {
  const suspects = new Set(lives.filter((x) => x.a.marks.reply_to_suspect && !x.suppressed).map((x) => x.a.marks.reply_to_suspect.suspect_session));
  const cands = [], bySid = new Map();
  for (const x of lives) {
    const m = x.maliciousTop?.score >= campaigns.ATTACK_MIN ? x.maliciousTop : null;
    if (x.suppressed || !(m || (x.types.length && x.strongest >= 2) || suspects.has(x.a.session_id) || x.a.marks.adapted)) continue;
    bySid.set(x.a.session_id, x);
    cands.push({ agg: x.a, signals: x.severities, pattern: m?.id ?? "", family: m?.family ?? "", confidence: m?.confidence ?? "",
      flagged: x.types.length > 0, key: x.key, new_nets: x.fp.signals.find((s) => s.kind === "novel_source_net")?.details ?? [] });
  }
  const { live, member, stored } = campaigns.build(cands, state.campaigns, (t) => state.profiles.usualTemplate(t), state.config);
  for (const [sid, c] of member) {
    const x = bySid.get(sid);
    x.campaign = c;
    if (c.attack && campaigns.isWide(c)) x.types.push("CAMPAIGN");
  }
  return { found: live, stored };
}

/** Add the sessions that nothing flagged and that start after the last learned window, and keep the
 * campaigns */
function learnFrom(lives, stored, state) {
  const since = state.results_until;
  const fresh = lives.filter((x) => !x.types.length && !x.suppressed && x.a.start > since && !state.store.index.has(x.a.session_id));
  for (const x of fresh) {
    state.profiles.update(x.a);
    remember(state, x.a, x.fp, x.row);
  }
  state.campaigns = stored;
  state.results_until = Math.max(since, highest(lives.map((x) => x.a.end)));
  evict(state);
  return { sessions: fresh.length, campaigns: state.campaigns.length, results_until: iso(state.results_until) };
}

// ------------------------------------------------------------------------------ report pieces

function anomalyOf(x, chains, cold) {
  const { a, fp, campaign: c } = x;
  const ips = sortedBy([...a.ips], ([ip, n]) => [-n, ip]).map(([ip]) => ip).filter((ip) => ip !== campaigns.OTHER);
  const out = {
    session_id: a.session_id, entity: a.entity, display: a.display, kind: a.kind, own: a.own, start: a.start, end: a.end,
    messages: a.messages, recipients: a.recipients, status: a.status, directions: a.directions, types: x.types,
    nn_score: cold ? null : x.nn, nn_session: x.hits[0]?.[0] ?? null, own_history_score: x.own_best?.[1] ?? null,
    cluster: x.cluster?.[0] ?? null, cluster_score: x.cluster?.[1] ?? null, suppressed: x.suppressed,
    signals: fp.signals.map((s) => ({ ...s, catalogue: signalIds(s.kind) })), fingerprint: fp.text,
    features: { ...fp.features, nets: [...a.nets.keys()].filter((n) => n !== campaigns.OTHER), source_ips: ips.slice(0, IPS_MAX),
      n_ips: a.n_ips, no_ip: a.messages - [...a.ips.values()].reduce((n, k) => n + k, 0) },
    edges: a.edges, related: a.related, marks: a.marks, matched_patterns: x.matches,
    archetype: x.archetype && { id: x.archetype[0], sim: x.archetype[1] }, timing: fp.timing, outcome: x.outcome, sending: x.sending,
    campaign: c?.id ?? null };
  out.analysis = analyse(out, c, c && chains.get(c.id));
  out.cluster = out.cluster?.id ?? null;
  return out;
}

function resultOf(x, cold) {
  const { a, top } = x;
  return { session_id: a.session_id, entity: a.entity, kind: a.kind, start: a.start, end: a.end, messages: a.messages, recipients: a.recipients,
    status: a.status, types: x.types, nn_score: cold ? null : x.nn, nn_session: x.hits[0]?.[0] ?? null, signals: x.fp.signals.map((s) => s.kind),
    top_pattern: top?.id ?? null, pattern_score: top?.score ?? null, archetype: x.archetype?.[0] ?? null, campaign: x.campaign?.id ?? null,
    outcome: x.outcome, sending: x.sending.mode, neighbours: x.hits.map(([session_id, score]) => ({ session_id, score })) };
}

/** Sessions by their top pattern */
function patternCounts(lives) {
  const by = new Map();
  for (const x of lives) if (x.top) push(by, x.top.id, x);
  return { library_version: LIBRARY_VERSION, library: LIBRARY,
    counts: Object.fromEntries([...by].map(([id, xs]) => [id, { sessions: xs.length, entities: new Set(xs.map((x) => x.a.entity)).size,
      anomalies: xs.filter((x) => x.types.length).length }])),
    unmatched: lives.filter((x) => !x.top).length };
}

/** Rows by status, messages by direction (one to own and external recipients has two) and flagged
 * sessions by start, per bucket */
function seriesOf(messages, anomalies, b) {
  const byStatus = new Map(), byDirection = new Map(), flagged = b.zeros();
  const add = (map, key, i) => {
    if (!map.has(key)) map.set(key, b.zeros());
    map.get(key)[i]++;
  };
  for (const m of messages) {
    const i = b.of(m.ts);
    add(byDirection, m.direction, i);
    for (const r of m.rcpts) add(byStatus, r[1], i);
  }
  for (const a of anomalies) flagged[b.of(a.start)]++;
  return { unit: b.unit, t0: b.t0, buckets: b.n, by_status: byStatus, by_direction: byDirection, flagged };
}

/** The share of rows that have each field: an empty ToIP or subject is a gap in the feed */
function completenessOf(rows) {
  return Object.fromEntries(COMPLETENESS.map((f) => [f, rows.filter((r) => r[f] || (f === "sender" && r.bounce)).length / rows.length]));
}
