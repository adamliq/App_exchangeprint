// target.py in the browser: targeted runs, the mail of one source address or range (DESIGN.md
// section 16). Only the normalised CIDR texts of parseTargets ever reach a search. The match is on
// FromIP, the last host that handed a message over, never on ToIP. The page may import this module.
import { BRACKETS, CidrSet, V4_PORT, normIp } from "./config.js";
import { inNetwork, parseNetwork, v4str, v6str } from "./net.js";
import { partition, sorted } from "./pystr.js";
import TABLES from "./generated/tables.json" with { type: "json" };

export const TARGET_VERSION = 1;
export const MAX_TARGETS = 16;
export const MAX_ITEM = 60;
export const MIN_PREFIX = { 4: 16, 6: 48 };
const SUBNET = { 4: 24, 6: 64 };         // the networks of net: sessions
const BITS = { 4: 32, 6: 128 };
export const MESSAGES = {
  empty: "no address given",
  too_long: `longer than ${MAX_ITEM} characters`,
  chars: "only an address or a range such as 203.0.113.7, 203.0.113.0/24 or 2001:db8::/64",
  address: "not an IPv4 or IPv6 address",
  prefix: "the length after the slash must be 0 to 32 (IPv4) or 0 to 128 (IPv6)",
  too_broad: "too broad: at least /16 (IPv4) or /48 (IPv6)",
  too_many: `more than ${MAX_TARGETS} addresses or ranges`,
  mapped: "a range of IPv4-mapped addresses (::ffff:a.b.c.d): give the IPv4 range itself",
};

// What a targeted run leaves out, shows in part, or may show as worse than it is (section 16.3)
export const NOT_EVALUATED = ["clusters", "population", "networks", "mailbox_floods", "mailbox_activity", "replies", "forwarding",
  "thread_hijack", "learn"];
export const PARTIAL = ["sender_sessions", "campaigns", "kill_chain", "distributed", "after_block", "wording_groups", "allowlist"];
export const CAN_OVERSTATE = ["sender_sessions", "first_contact", "own_domain_spoof", "varied_wording"];
export const WITHOUT_BASELINE = ["outlier", "new_sender", "source_network", "subjects", "recipients", "usual_hours", "usual_volume",
  "own_domain_spoof", "thread_claim", "varied_wording", "internal_spread", "correspondent_lookalike", "archetypes", "campaign_history"];
/** Signals that a run without a baseline never gives */
export const PAST_SIGNALS = TABLES.PAST_SIGNALS;
/** Kill-chain stages that come from what own mailboxes send */
export const UNSEEN_STAGES = ["engagement", "account_misuse", "internal_spread", "exfil_or_fraud"];
const UNREADABLE = ["bad_json", "bad_record", "truncated"];        // records that could be anybody's

const iso = (ts) => `${new Date(Math.trunc(ts) * 1000).toISOString().slice(0, 19)}Z`;
const span = (w) => w && { start: iso(w[0]), end: iso(w[1]) };

/** Bad items: name "TargetError", detail {errors: [{item, code}]} in the order given */
export class TargetError extends Error {
  constructor(errors) {
    super(`invalid target: ${errors.map((e) => (e.item ? `${e.item}: ` : "") + MESSAGES[e.code]).join("; ")}`);
    this.name = "TargetError";
    this.errors = errors;
    this.detail = { errors };
  }
}

/** The input holds no usable mail of the target: name "NoTargetMail", detail the target block and
 * `unusable`, the number of its rows that were there and could not be used */
export class NoTargetMail extends Error {
  constructor(target, unusable = 0) {
    const { input: got, window: w } = target, at = w ?? got.window;
    super(`${unusable || "no"} message trace row${unusable === 1 ? "" : "s"} with this source address (${target.cidrs.join(", ")}) ${w ? "in the window" : "in the input"}`
      + `${at ? ` ${at.start} to ${at.end}` : ""}${unusable ? ", but none could be used: no readable time or no recipient" : ""}. ${got.no_ip === null
        ? "Mail that the trace records without a source address cannot be found this way; how much of it there is is not known"
        : `${got.no_ip} rows there have no source address, so they could not be matched`}`
      + (got.unreadable ? `; ${got.unreadable} records could not be read` : ""));
    this.name = "NoTargetMail";
    this.detail = { ...target, unusable };
  }
}

/** The items of a text, separated by commas and ASCII blanks */
export const splitItems = (text) => text.split(/[ \t\n\r\f\v,]+/).filter(Boolean);

/** {net: {v, n, mask}, bits} or {code} */
function parseOne(item) {
  if ([...item].length > MAX_ITEM) return { code: "too_long" };
  if (!/^[0-9A-Fa-f.:/[\]]*$/.test(item)) return { code: "chars" };
  if (item.split("/").length > 2) return { code: "prefix" };
  const [addr, slash, size] = partition(item, "/");
  const bare = BRACKETS.exec(addr), inner = bare ? bare[1] : addr, plainPort = V4_PORT.test(inner);
  const written = inner.includes(":") && !plainPort ? 6 : 4;
  if (slash && !(/^[0-9]{1,3}$/.test(size) && Number(size) <= BITS[written])) return { code: "prefix" };
  const ip = /[[\]]/.test(inner) || (slash && (bare?.[2] || plainPort)) ? "" : normIp(inner);
  if (!ip) return { code: "address" };
  const version = ip.includes(":") ? 6 : 4;
  let bits = slash ? Number(size) : BITS[version];
  if (slash && version !== written) {                       // ::ffff:203.0.113.0/120 is 203.0.113.0/24
    bits -= 96;
    if (bits < 0) return { code: "mapped" };
  }
  if (bits < MIN_PREFIX[version]) return { code: "too_broad" };
  return { net: parseNetwork(`${ip}/${bits}`), bits };
}

/** {cidrs, query, errors: [{item, code}]} of a list of addresses and ranges (section 16.1) */
export function parseTargets(items) {
  const query = [], errors = [], nets = new Map();
  for (const raw of items) {
    const item = raw.replace(/^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g, "");
    if (!item) continue;
    query.push(item);
    let { net, bits, code } = parseOne(item);
    if (!code) {
      const text = `${net.v === 4 ? v4str(net.n) : v6str(net.n)}/${bits}`;
      if (!nets.has(text)) {
        if (nets.size < MAX_TARGETS) nets.set(text, [net.v, net.n, bits, text]);
        else if (errors.every((e) => e.code !== "too_many")) code = "too_many";
      }
    }
    if (code) errors.push({ item, code });
  }
  if (!query.length) errors.push({ item: "", code: "empty" });
  const order = [...nets.values()].sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : a[2] - b[2]));
  return { cidrs: order.map((x) => x[3]), query, errors };
}

/** What a targeted run is about. `window`: [from, to) in epoch seconds, or null for all of the input.
 * `prefiltered`: the rows come from a search that already filtered, so what it left out is not known. */
export class Target {
  constructor(cidrs, query, window = null, prefiltered = false) {
    Object.assign(this, { cidrs, query, window, prefiltered });
    this.set = new CidrSet(cidrs);
    this.nets = cidrs.map((c) => ({ ...parseNetwork(c), bits: Number(c.split("/")[1]) }));
    this.seen = new Map();
  }

  /** items: a text or a list; throws a TargetError for any bad one */
  static parse(items, window = null, prefiltered = false) {
    const { cidrs, query, errors } = parseTargets(typeof items === "string" ? splitItems(items) : items);
    if (errors.length) throw new TargetError(errors);
    return new Target(cidrs, query, window, prefiltered);
  }

  /** `ip` is a normIp result */
  contains(ip) {
    let yes = this.seen.get(ip);
    if (yes === undefined) this.seen.set(ip, yes = this.set.has(ip));
    return yes;
  }
  inWindow(ts) { return !this.window || ts === null || (this.window[0] <= ts && ts < this.window[1]); }
  keep(row) { return this.contains(row.ip) && this.inWindow(row.ts); }

  /** The addresses and ranges of the target that none of these addresses belongs to */
  withoutRows(ips) {
    return this.cidrs.filter((c) => { const one = new CidrSet([c]); for (const ip of ips) if (one.has(ip)) return false; return true; });
  }

  /** All of the network (a subnetOf result) belongs to the target */
  coversNet(key) {
    const net = parseNetwork(key);
    return this.nets.some((c) => c.v === net.v && c.bits <= SUBNET[c.v] && inNetwork(net, c));
  }
  /** Every /24 and /64 of the target is there as a whole */
  get allNets() { return this.nets.every((c) => c.bits <= SUBNET[c.v]); }

  /** The sessions a targeted run judges: senders, sender domains and whole networks */
  keepEntity(entity) {
    const kind = entity.slice(0, 4);
    return kind === "snd:" || kind === "dom:" || (kind === "net:" && this.coversNet(entity.slice(4)));
  }

  /** report.target. `ips`: the source addresses of the rows. `against`: the rows before, within and after the baseline; null without one. */
  report(stats, { rows = 0, messages = 0, sessions = [], against = null, ownSource = "", ips = [] } = {}) {
    const cold = against === null, known = !this.prefiltered && stats.target_records !== undefined;
    const got = Object.fromEntries(["records", "messages", "no_ip", "outside"].map((k) => [k, known ? stats[`target_${k}`] : null]));
    return {
      version: TARGET_VERSION, query: this.query, cidrs: this.cidrs, window: span(this.window), rows, messages, sessions: sessions.length,
      without_rows: this.withoutRows(ips),
      input: { filtered_by: this.prefiltered ? "splunk" : "engine",
        window: known && stats.target_from !== undefined ? span([stats.target_from, stats.target_to]) : null, ...got,
        unreadable: known ? UNREADABLE.reduce((n, k) => n + (stats[k] ?? 0), 0) : null },
      networks: sorted(new Set(sessions.filter((x) => x.kind === "net").map((x) => x.entity))),
      not_evaluated: NOT_EVALUATED.filter((x) => x !== "networks" || !this.allNets),
      partial: [...PARTIAL, ...(cold && ownSource === "inferred" ? ["own_domains"] : [])],
      can_overstate: [...CAN_OVERSTATE, ...(cold ? ["unknown_history"] : [])],
      baseline: cold ? "none" : "used", without_baseline: cold ? WITHOUT_BASELINE : [], against_baseline: against };
  }
}

/** The parser's counters without what is not about the target */
export function ownStats(stats) {
  const out = Object.fromEntries(Object.entries(stats).filter(([k]) => !k.startsWith("target_")));
  if (out.records !== undefined) out.records -= out.bad_record ?? 0;
  for (const k of UNREADABLE) if (k in out) out[k] = 0;
  return out;
}

/** How many records of the target the parser read and dropped, when it kept none; 0 if it did not know the target */
export const unusable = (stats) => (stats.target_records === undefined ? 0 : ownStats(stats).records ?? 0);

/** Takes the target's records out of an input, and counts the others */
export class Sieve {
  constructor(target) { Object.assign(this, { target, records: 0, no_ip: 0, outside: 0, keys: new Set(), times: [] }); }

  /** Is a record of this time and address the target's? key() gives its message key. */
  takes(ts, ip, key) {
    if (ts !== null) this.times.push(ts);
    if (!this.target.inWindow(ts)) { this.outside++; return false; }
    if (this.target.contains(ip)) return true;
    this.records++;
    if (!ip) this.no_ip++;
    if (ts !== null) this.keys.add(key());
    return false;
  }

  /** Adds to `stats` what was left out; `rows` are those kept. `inTime`: parser.js */
  count(rows, stats, inTime) {
    for (const r of rows) this.keys.delete(r.key);
    Object.assign(stats, { target_records: this.records, target_no_ip: this.no_ip, target_outside: this.outside, target_messages: this.keys.size });
    const times = inTime(this.times.sort((a, b) => a - b), (t) => t);
    if (times.length) Object.assign(stats, { target_from: times[0], target_to: times[times.length - 1] });
  }
}
