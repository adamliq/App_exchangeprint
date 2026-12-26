// archetypes.py in the browser (DESIGN.md section 8): the kinds of behaviour in an organisation's
// mail. Leader clustering, a single pass in (start, session id) order: a session joins the most
// similar leader (cosine >= 0.6, ties to the older) or becomes one; then how often each kind
// appears now is compared with the baseline (drift, vanished, emerging).
//
// A row is {cols, vals}: ascending columns and float32 values.
import { items } from "./jsonio.js";
import { pyRound, round6, round9g } from "./pyfmt.js";
import { cmpStr, pyCmp, sorted, sortedBy } from "./pystr.js";

export const JOIN_SIM = 0.6;
const MIN_SESSIONS = 3;
const MAX_ARCHETYPES = 48;
const LABEL_PREFIXES = ["sig:", "kind:", "dir:", "status:", "tpl:", "lure:", "tz:"];
const LABEL_TOKENS = 5;
const SAMPLES = 5;
const DRIFT_Z = 4.0;
const DRIFT_MIN = 20;
const VANISHED_MIN = 5.0;             // expected sessions
const VANISHED_SHARE = 0.1;           // a stray look-alike session does not count as life
const VANISHED_DAYS = 5;              // present on this many of the last 7 baseline days
const VANISHED_HOURS = 20.0;          // a shorter live window proves nothing
const EMERGING_SIM = 0.9;
const EMERGING_KEYS = 3;

const bump = (map, key) => map.set(key, (map.get(key) ?? 0) + 1);

/** Cosine of a sparse unit row against every row added so far, by an inverted index. Products are
 * summed in ascending column order, as everywhere. */
export class SparseIndex {
  constructor() {
    this.n = 0;
    this.postings = new Map();            // column -> [row numbers, values]
  }

  add({ cols, vals }) {
    for (let k = 0; k < cols.length; k++) {
      let p = this.postings.get(cols[k]);
      if (!p) this.postings.set(cols[k], p = [[], []]);
      p[0].push(this.n);
      p[1].push(vals[k]);
    }
    return this.n++;
  }

  /** The cosine of every row added so far, by index (float64) */
  scores({ cols, vals }) {
    const out = new Float64Array(this.n);
    for (let k = 0; k < cols.length; k++) {
      const p = this.postings.get(cols[k]);
      if (!p) continue;
      const v = vals[k], [rows, ws] = p;
      for (let i = 0; i < rows.length; i++) out[rows[i]] += v * ws[i];
    }
    return out;
  }

  /** [index, cosine] of the most similar row, the older one on a tie; [-1, 0] for none */
  best(row) {
    const scores = this.scores(row);
    let at = -1, sim = 0;
    for (let i = 0; i < scores.length; i++) if (scores[i] > sim) { sim = scores[i]; at = i; }
    return [at, sim];
  }
}

/** The heaviest bounded-vocabulary tokens of a session */
export function labelOf(tokens) {
  const kept = [...tokens].filter(([t]) => LABEL_PREFIXES.some((p) => t.startsWith(p)));
  return sortedBy(kept, ([t, w]) => [-w, t]).slice(0, LABEL_TOKENS).map(([t]) => t);
}

/** The leaders of the baseline and their daily populations */
export class Archetypes {
  constructor() {
    this.leaders = [];                    // {sid, label, n, entities, cols, vals, days: Map(day -> n)}
    this.days = new Map();                // day -> all sessions
    this.index = new SparseIndex();
  }

  /** Add one session. Call in (start, session id) order. */
  learn(sid, entity, day, row, tokens) {
    bump(this.days, day);
    let [i, sim] = this.index.best(row);
    if (i < 0 || sim < JOIN_SIM) {
      i = this.index.add(row);
      this.leaders.push({ sid, label: labelOf(tokens), n: 0, entities: [], cols: [...row.cols], vals: [...row.vals], days: new Map() });
    }
    const a = this.leaders[i];
    a.n++;
    bump(a.days, day);
    if (a.entities.length < SAMPLES && !a.entities.includes(entity)) a.entities.push(entity);
  }

  /** Forget the days before `firstDay` and the leaders that then have no session left */
  evict(firstDay) {
    const recent = (days) => new Map([...days].filter(([d]) => cmpStr(d, firstDay) >= 0));
    this.days = recent(this.days);
    for (const a of this.leaders) {
      a.days = recent(a.days);
      a.n = [...a.days.values()].reduce((x, y) => x + y, 0);
    }
    const kept = this.leaders.filter((a) => a.n);
    if (kept.length < this.leaders.length) {
      this.leaders = kept;
      this.index = new SparseIndex();
      for (const a of kept) this.index.add(a);
    }
  }

  /** Map(leader index -> "A01"...) of the archetypes, largest first, the older on a tie */
  names() {
    const order = this.leaders.map((a, i) => [-a.n, i]).filter(([n]) => -n >= MIN_SESSIONS).sort(pyCmp);
    return new Map(order.slice(0, MAX_ARCHETYPES).map(([, i], k) => [i, `A${String(k + 1).padStart(2, "0")}`]));
  }

  /** [leader index, similarity] of a live session; index -1 below JOIN_SIM */
  assign(row) {
    const [i, sim] = this.index.best(row);
    return [sim >= JOIN_SIM ? i : -1, sim];
  }

  toDict() {
    return { leaders: this.leaders.map((a) => ({ ...a, vals: a.vals.map(round9g) })),
      days: this.days };
  }

  static fromDict(d) {
    const a = new Archetypes();
    a.leaders = d.leaders.map((x) => ({ ...x, days: new Map(items(x.days)), vals: x.vals.map(Math.fround) }));
    a.days = new Map(items(d.days));
    for (const x of a.leaders) a.index.add(x);
    return a;
  }
}

/** The median of daily shares [share, sessions of the day], each day weighing as much as it has
 * sessions: neither the first days nor quiet weekends move it */
function usualShare(days) {
  const half = days.reduce((s, [, n]) => s + n, 0) / 2;
  let seen = 0;
  for (const [share, n] of [...days].sort(pyCmp)) {
    seen += n;
    if (seen >= half) return share;
  }
  return 0;
}

/** {archetypes, vanished, drift} of a live window of `hours`. `live` has one [leader index, day,
 * cluster key] per live session. Expected = the usual daily share of the baseline times the live
 * sessions; z = (observed - expected) / sqrt(expected + 1). */
export function populationReport(arch, live, hours) {
  const baseDays = sorted(arch.days.keys());
  const total = live.length;
  const seen = new Map();
  for (const [i, day, key] of live) {
    if (!seen.has(i)) seen.set(i, { n: 0, days: new Map(), keys: new Set() });
    const s = seen.get(i);
    s.n++;
    bump(s.days, day);
    s.keys.add(key);
  }
  const rows = [], vanished = [], drift = [];
  for (const [i, id] of arch.names()) {
    const a = arch.leaders[i];
    const counts = baseDays.map((d) => a.days.get(d) ?? 0);
    const share = usualShare(baseDays.map((d, k) => [counts[k] / arch.days.get(d), arch.days.get(d)]));
    const s = seen.get(i) ?? { n: 0, days: new Map(), keys: new Set() };
    const expected = share * total;
    const z = (s.n - expected) / Math.sqrt(expected + 1.0);
    let status = "stable";
    if (Math.abs(z) >= DRIFT_Z && Math.max(s.n, expected) >= DRIFT_MIN) status = z > 0 ? "drift_up" : "drift_down";
    if (s.n <= VANISHED_SHARE * expected && expected >= VANISHED_MIN && hours >= VANISHED_HOURS
        && counts.slice(-7).filter(Boolean).length >= VANISHED_DAYS) status = "vanished";
    const about = { expected: pyRound(expected, 3), sample_entities: [...a.entities] };
    rows.push({ id, label: [...a.label], status, size: a.n, live_sessions: s.n, live_keys: s.keys.size, ...about,
      z: pyRound(z, 3), share_base: round6(share), share_live: total ? round6(s.n / total) : 0,
      days: [...baseDays.map((d, k) => [d, counts[k]]), ...sorted(s.days.keys()).filter((d) => !arch.days.has(d)).map((d) => [d, s.days.get(d)])] });
    if (status === "vanished") vanished.push({ id, label: [...a.label], observed: s.n, ...about });
    else if (status !== "stable") drift.push({ id, status, z: pyRound(z, 3), observed: s.n, expected: about.expected });
  }
  return { archetypes: rows, vanished, drift: sortedBy(drift, (d) => [-Math.abs(d.z), d.id]) };
}

/** Groups among live sessions that resemble no leader, leader-clustered at 0.9 and seen from at
 * least three cluster keys. An item has sid, entity, key, row, tokens, severity, pattern; items
 * come in (start, session id) order. */
export function emerging(items) {
  const index = new SparseIndex(), groups = [];
  for (const it of items) {
    const [i, sim] = index.best(it.row);
    if (i < 0 || sim < EMERGING_SIM) {
      index.add(it.row);
      groups.push([it]);
    } else groups[i].push(it);
  }
  const out = [];
  for (const g of groups) {
    const keys = new Set(g.map((it) => it.key));
    if (keys.size < EMERGING_KEYS) continue;
    const pats = new Map();
    for (const it of g) if (it.pattern) bump(pats, it.pattern);
    const entities = sorted(new Set(g.map((it) => it.entity)));
    out.push({ label: labelOf(g[0].tokens), sessions: g.length, cluster_keys: keys.size,
      entities: entities.slice(0, 20), n_entities: entities.length,
      top_pattern: pats.size ? sortedBy([...pats], ([p, n]) => [-n, p])[0][0] : null,
      max_severity: g.reduce((m, it) => Math.max(m, it.severity), 0), session_ids: g.slice(0, 50).map((it) => it.sid) });
  }
  return sortedBy(out, (e) => [-e.sessions, e.session_ids[0]]).map((e, k) => ({ id: `E${k + 1}`, ...e }));
}
