// baseline.py in the browser: what each entity usually does, and how common domains, templates and
// networks are.
//
// Learned in order: every session is fingerprinted against the history before it and then added. Only
// delivered mail teaches anything, so a sender that is always blocked never becomes established. A
// set at `profile_set_cap` stops growing and is no longer used for novelty.
import { domainOf, isFreemail, registrable } from "./config.js";
import { tokenHash } from "./hash.js";
import { items } from "./jsonio.js";
import { cmpStr, sorted } from "./pystr.js";
import { sortedMap } from "./aggregate.js";

const POPULARITY_CAP = 64;         // distinct entities counted per key
const USUAL_ENTITIES = 5;          // a template or network of this many entities is common property
export const SETS = ["rcpts", "rdoms", "nets", "tpls", "hours"];
export const TABLES = ["sdoms", "tpls", "nets"];
export const MAXIMA = ["max_messages", "max_rcpts", "max_own_rcpts", "max_bytes_ext", "max_10m", "max_1h"];

/** History of one entity: sessions (with delivered mail), first_seen, last_seen, MAXIMA, and
 * `sets` {name: Set}. */
export class Profile {
  constructor(firstSeen) {
    this.sessions = 0;
    this.first_seen = this.last_seen = firstSeen;
    for (const k of MAXIMA) this[k] = 0;
    this.sets = Object.fromEntries(SETS.map((k) => [k, new Set()]));
  }

  toDict() {
    const { sets, ...d } = this;
    d.sets = Object.fromEntries(SETS.filter((k) => sets[k].size).map((k) => [k, sorted(sets[k])]));
    return d;
  }

  static fromDict(d) {
    const p = new Profile(d.first_seen);
    for (const k of ["sessions", "last_seen", ...MAXIMA]) p[k] = d[k];
    for (const [k, v] of items(d.sets)) p.sets[k] = new Set(v);
    return p;
  }
}

/** A Map without the entries that `keep(value)` refuses */
const kept = (map, keep) => new Map([...map].filter(([, v]) => keep(v)));

export class Profiles {
  constructor(cfg) {
    this.cfg = cfg;
    this.n_sessions = 0;                              // learned, of every kind
    this.window_start = this.window_end = null;
    this.entities = new Map();                        // entity -> Profile
    // table -> key -> hashes of the last POPULARITY_CAP sender entities (snd:) that used it, the
    // latest last (a Set keeps its order)
    this.used = Object.fromEntries(TABLES.map((t) => [t, new Map()]));
    this.contacted = new Map();                       // external address or domain -> last time
    this.own_nets = new Map();                        // networks own senders used -> last time
  }

  // ---------------------------------------------------------------------------- reading
  get(entity) { return this.entities.get(entity) ?? null; }

  history(entity) { return this.entities.get(entity)?.sessions ?? 0; }

  /** The known values of `name` (a Set), or null when it is full or there is no history. */
  usableSet(entity, name) {
    const p = this.entities.get(entity);
    return !p || p.sets[name].size >= this.cfg.profile_set_cap ? null : p.sets[name];
  }

  /** Enough baseline before `ts` to call something globally new. */
  warmed(ts) { return this.window_start !== null && ts - this.window_start >= this.cfg.warmup_days * 86400; }

  /** Distinct sender entities that used `key`, `exclude` left out; stops at 64. */
  popularity(table, key, exclude = "") {
    const who = this.used[table].get(key);
    if (!who) return 0;
    return who.size - (who.size < POPULARITY_CAP && who.has(tokenHash(exclude)));
  }

  usualTemplate(tpl) { return this.popularity("tpls", tpl) >= USUAL_ENTITIES; }

  /** A network many senders use (a mail service): new for one sender means little. */
  sharedNet(net) { return this.popularity("nets", net) >= USUAL_ENTITIES; }

  /** An established sender using a template it is known for. */
  routine(entity, tpl) {
    const p = this.entities.get(entity);
    return !!p && p.sessions >= this.cfg.min_history && p.sets.tpls.has(tpl);
  }

  /** Own mailboxes wrote to this address, or to its domain unless that is freemail. */
  wasContacted(address) {
    const dom = registrable(domainOf(address));
    return this.contacted.has(address) || !isFreemail(dom) && this.contacted.has(dom);
  }

  // --------------------------------------------------------------------------- learning
  update(a) {
    this.n_sessions++;
    if (this.window_start === null || a.start < this.window_start) this.window_start = a.start;
    if (this.window_end === null || a.end > this.window_end) this.window_end = a.end;
    if (a.first_ok === null) return;
    let p = this.entities.get(a.entity);
    if (!p) this.entities.set(a.entity, p = new Profile(a.start));
    p.sessions++;
    p.last_seen = Math.max(p.last_seen, a.end);
    const now = [a.messages, a.max_rcpt_1h, a.n_own_rcpts, a.bytes_ext, a.max_10m, a.max_1h];
    MAXIMA.forEach((k, i) => { p[k] = Math.max(p[k], now[i]); });
    for (const k of a.kind === "snd" || a.kind === "dom" ? SETS : ["hours"]) this._grow(p.sets[k], a.ok[k]);
    if (a.kind === "snd") this._learnGlobal(a);
  }

  _grow(known, values) {
    for (const v of values) {
      if (known.size >= this.cfg.profile_set_cap) return;
      known.add(v);
    }
  }

  _learnGlobal(a) {
    const who = tokenHash(a.entity);
    for (const [table, keys] of [["sdoms", a.sdoms.keys()], ["tpls", a.ok.tpls], ["nets", a.ok.nets]]) {
      for (const key of keys) {
        let seen = this.used[table].get(key);
        if (!seen) this.used[table].set(key, seen = new Set());
        seen.delete(who);
        seen.add(who);
        if (seen.size > POPULARITY_CAP) seen.delete(seen.values().next().value);
      }
    }
    if (!a.own) return;
    for (const net of a.ok.nets) this.own_nets.set(net, Math.max(a.end, this.own_nets.get(net) ?? 0));
    if (!a.n_ext_rcpts) return;
    for (const v of a.msgs) {
      if (v.message.direction !== "outbound") continue;
      for (const [addr, st, ts] of v.rcpts) if (st === "delivered") this._contact(addr, ts);
    }
  }

  _contact(addr, ts) {
    const dom = registrable(domainOf(addr));
    for (const key of isFreemail(dom) ? [addr] : [addr, dom]) {
      this.contacted.set(key, Math.max(ts, this.contacted.get(key) ?? 0));
    }
  }

  /** Forget entities, contacts and networks not seen for `profile_ttl_days`, and what only forgotten
   * senders used. */
  evict(now) {
    const limit = now - this.cfg.profile_ttl_days * 86400;
    this.entities = kept(this.entities, (p) => p.last_seen >= limit);
    this.contacted = kept(this.contacted, (t) => t >= limit);
    this.own_nets = kept(this.own_nets, (t) => t >= limit);
    const alive = new Set(Array.from(this.entities.keys(), tokenHash));
    for (const table of TABLES) {
      const left = new Map([...this.used[table]].map(([k, who]) => [k, new Set([...who].filter((h) => alive.has(h)))]));
      this.used[table] = kept(left, (who) => who.size);
    }
  }

  // ------------------------------------------------------------------------------ state
  /** JSON form, keys and sets sorted, except the popularity tables ("used"): latest last. Dicts with
   * data as keys are Maps. */
  toDict() {
    return { n_sessions: this.n_sessions, window: [this.window_start, this.window_end],
      entities: new Map([...sortedMap(this.entities)].map(([e, p]) => [e, p.toDict()])),
      used: Object.fromEntries(TABLES.map((t) =>
        [t, new Map([...this.used[t]].sort((x, y) => cmpStr(x[0], y[0])).map(([k, who]) => [k, [...who]]))])),
      contacted: sortedMap(this.contacted), own_nets: sortedMap(this.own_nets) };
  }

  /** From toDict() or the same as parsed JSON */
  static fromDict(d, cfg) {
    const self = new Profiles(cfg);
    self.n_sessions = d.n_sessions;
    [self.window_start, self.window_end] = d.window;
    self.entities = new Map(items(d.entities).map(([e, p]) => [e, Profile.fromDict(p)]));
    self.used = Object.fromEntries(TABLES.map((t) => [t, new Map(items(d.used[t]).map(([k, v]) => [k, new Set(v)]))]));
    self.contacted = new Map(items(d.contacted));
    self.own_nets = new Map(items(d.own_nets));
    return self;
  }
}
