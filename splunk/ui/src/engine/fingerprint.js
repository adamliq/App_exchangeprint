// fingerprint.py in the browser: SessionAgg + history -> Fingerprint, Key Signals first, then
// weighted tokens and text.
//
// Signal: {pillar "novelty|pace|structure", kind, severity 1 (weak) .. 3 (strong), text, tags [],
// details []}; tags become tokens, details are for display only.
// Fingerprint: {session_id, entity, signals [], tokens Map, text, features {}, timing, max_severity}.
import { OTHER, busiest, bump, firstContact, imitation, sortedMap, threatBasis } from "./aggregate.js";
import { domainOf, isFreemail, isOfficial, registrable } from "./config.js";
import { MONEY_LURES, STRONG_LURES } from "./lexicons.js";
import { BLOCKED, FAILED, OK } from "./parser.js";
import { round6 } from "./pyfmt.js";
import { cmpStr, pyCmp, sorted } from "./pystr.js";
import { NAMED_MIN } from "./wording.js";

// Report order within a severity.
export const SIGNAL_KINDS = ["threat_list", "lookalike_domain", "brand_lookalike", "own_domain_spoof",
  "vip_lookalike", "recipient_harvest", "adaptive_retry", "polymorphic_lure", "delivered_after_block",
  "distributed_template", "inbound_flood",
  "external_forwarding", "reply_to_suspect", "internal_spread", "recipient_fanout",
  "blocked_mail", "delivery_failures", "bounce_flood", "large_external_send",
  "credential_lure", "payment_lure", "document_lure", "thread_claim", "varied_wording", "message_burst",
  "volume_spike",
  "novel_source_net", "novel_recipients", "novel_template", "unusual_hour", "new_domain",
  "new_sender", "periodic_send"];
const ORDER = new Map(SIGNAL_KINDS.map((k, i) => [k, i]));

export const LN2 = 0.6931471805599453;
export const WEIGHT = { 1: 2, 2: 4, 3: 6 };
const MAX_TAGS = 10;
const MAX_DETAILS = 5;
const TOP_VALUES = 8;
const FEW_TEMPLATES = 8;           // a sender with more known templates varies its subjects anyway
const STABLE_NETS = 8;             // a sender with more known networks moves about anyway
const HOUR_SESSIONS = 5;
const BOUNCES_MIN = 20;
const STRANGERS_MIN = 10;          // recipient domains that nobody here ever wrote to
const DOCUMENT_RCPTS = 5;
const FAST_WORDINGS = 8;           // different wordings within ten minutes
const ABOUT = { credential: "accounts or sign-in", money: "money", document: "a document or message to open",
  delivery: "a delivery" };
const IMITATED = ["lookalike_domain", "brand_lookalike", "vip_lookalike"];
const SPREAD_LURES = [...STRONG_LURES, "document"];
// Learned stop-lists never stop these: they carry the direction of the vector.
const NEVER_STOP_PREFIXES = ["sig:", "pillar:", "kind:", "lure:"];

export class Fingerprint {
  constructor(sid, entity, signals, tokens, text, features, timing) {
    this.session_id = sid;
    this.entity = entity;
    this.signals = signals;
    this.tokens = tokens;
    this.text = text;
    this.features = features;          // see featuresOf
    this.timing = timing;              // see timingShape
  }
  get max_severity() { return this.signals.reduce((n, s) => Math.max(n, s.severity), 0); }
}

// ------------------------------------------------------------------------- small helpers

/** floor(log2(x + 1)) of a whole number. */
function level(x) {
  let j = 0;
  for (let y = x + 1; y >= 2; y = Math.floor(y / 2)) j++;
  return j;
}

/** ln(1 + qn(x)), qn(x) the largest 2^j - 1 <= x: counts of the same size weigh the same. */
export const lnq = (x) => level(x) * LN2;

/** The busiest keys of a counter, OTHER left out; ties by name. */
const top = (c, n = TOP_VALUES) => busiest(c).map((kv) => kv[0]).filter((k) => k !== OTHER).slice(0, n);

const rowsWith = (a, statuses) => { let n = 0; for (const s of statuses) n += a.status.get(s) ?? 0; return n; };
/** Whole per cent, rounded down. */
const percent = (part, whole) => (whole ? Math.floor(part * 100 / whole) : 0);
const plural = (n, one, many = "") => `${n} ${n === 1 ? one : many || one + "s"}`;
function ago(seconds) {
  const s = Math.trunc(seconds);
  if (s < 120) return `${s} s`;
  return s < 7200 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h`;
}
const mb = (n) => `${Math.floor(n / 1048576)} MB`;
const sum = (list) => list.reduce((n, x) => n + x, 0);

/** Those of `nets` that an entity with few known networks has not used, shared ones left out: what
 * `novel_source_net` is about */
export function novelNets(entity, nets, profiles) {
  const known = profiles.usableSet(entity, "nets");
  return known?.size && known.size <= STABLE_NETS ? nets.filter((n) => !known.has(n) && !profiles.sharedNet(n)) : [];
}

/** Those of `nets` that no own sender used before, nor this one for outside mail now: what
 * `own_domain_spoof` is about */
export const foreignNets = (a, nets, profiles) => nets.filter((n) => n !== OTHER && !profiles.own_nets.has(n) && !a.out_nets.includes(n));

/** single | periodic | burst | machine | interactive | steady; the first that fits. */
export function timingShape(a) {
  if (a.messages <= 1) return "single";
  if (a.period_s !== null) return "periodic";
  if (a.max_10m >= 30) return "burst";
  if (a.gap_median < 5 && a.messages >= 10) return "machine";
  return a.gap_median >= 30 && a.gap_median <= 3600 ? "interactive" : "steady";
}

// ------------------------------------------------------------------------------- signals

const LOOKS = { "same-name": "uses the name of", confusable: "is spelt to look like",
  near: "is one or two letters away from", embedded: "contains the name of" };
const MONEY = { bank_details: "bank details", giftcard: "gift cards", payment: "payments", payroll: "pay" };
const WEAK = { delivery: "a delivery", document: "a document or message to open", urgency: "something urgent" };
const NONE = new Set();

/** The signal checks of one session. Each method adds what it finds to `out`. */
class Checks {
  constructor(a, profiles, ctx) {
    this.a = a; this.profiles = profiles; this.ctx = ctx; this.cfg = ctx.cfg;
    this.p = profiles.get(a.entity);
    this.history = this.p ? this.p.sessions : 0;
    this.established = this.history >= this.cfg.min_history;
    this.first_contact = firstContact(a, profiles);
    this.domain = a.kind === "dom" ? a.address : domainOf(a.address);
    this.external = !a.own && a.address !== "<>";
    this.strong = STRONG_LURES.some((k) => a.lures.has(k));
    this.blocked = rowsWith(a, BLOCKED);
    this.failed = rowsWith(a, FAILED);
    this.delivered = rowsWith(a, OK);
    this.trusted = this.external && this._hasHistory();
    this.out = [];
  }

  add(pillar, kind, severity, text, tags = [], details = []) {
    this.out.push({ pillar, kind, severity, text, tags: [...tags], details: details.slice(0, MAX_DETAILS) });
  }
  has(...kinds) { return this.out.some((s) => kinds.includes(s.kind)); }

  run() {
    if (this.a.kind === "rcp") this.mailbox();
    else if (this.a.address === "<>") this.bounces();
    else {
      if (this.external) { this.identity(); this.inbound(); this.subjectClaims(); } else this.ownSender();
      this.outcome();
      this.pace();
      this.novelty();
      if (this.a.own) this.spread();              // reads recipient_fanout and novel_source_net
    }
    return this.out.sort((x, y) => y.severity - x.severity || ORDER.get(x.kind) - ORDER.get(y.kind));
  }

  // ---- who it claims to be
  identity() {
    const { a, ctx } = this;
    const domains = this.domain ? [this.domain] : top(a.sdoms, a.sdoms.size);
    const basis = threatBasis(a, ctx);
    if (basis) this.add("structure", "threat_list", 3, `the sender's ${basis} is on the threat list`, [basis]);
    const found = [];
    for (const d of domains) {
      const f = imitation(a, d, this.profiles, ctx);
      if (f) found.push([-f[2], d, f[0], f[1]]);
    }
    found.sort(pyCmp);
    if (found.length) {
      const [sev, d, target, how] = found[0];
      const known = sev === -1 && ctx.lookalike(d) ? " (but the organisation has long exchanged mail with it)" : "";
      this.add("structure", "lookalike_domain", -sev, `${d} ${LOOKS[how]} ${target}${known}`, [how, target],
        found.map((f) => f[1]));
    }
    const brands = domains.map((d) => [ctx.brand(d), d]).filter((b) => b[0]).sort(pyCmp);
    if (brands.length) {
      this.add("structure", "brand_lookalike", 2, `${brands[0][1]} carries the brand name ${brands[0][0]} `
        + "but is not a known domain of that brand", [brands[0][0]], brands.map((b) => b[1]));
    }
    if (a.kind === "snd") {
      const vip = ctx.vip(a.address);
      if (vip) {
        this.add("structure", "vip_lookalike", 2, "the address uses the name of a VIP at an external domain",
          [a.freemail ? "freemail" : "domain"], [vip]);
      }
    }
  }

  // ---- what an external sender does
  inbound() {
    const { a, cfg } = this;
    if (a.n_failed_rcpts >= cfg.harvest_recipients && this.failed >= cfg.harvest_share * a.recipients) {
      this.add("structure", "recipient_harvest", 3,
        `${a.n_failed_rcpts} different recipients failed (${percent(this.failed, a.recipients)}% of all rows)`);
    }
    let m = a.marks.after_block;
    if (m) {
      const imitated = this._imitated();
      // filters stop a part of ordinary bulk mail, and a known sender's mail now and then
      const fresh = !this.established && a.kind !== "net";
      const severity = !this.established && (this.strong || imitated) ? 3 : imitated || fresh ? 2 : 1;
      const what = m.basis === "sender" ? "from this sender" : "with the same subject";
      this.add("structure", "delivered_after_block", severity,
        `${plural(m.delivered, "message")} delivered (may be in Junk) after mail ${what} was blocked`, [m.basis]);
    }
    m = a.marks.distributed;
    if (m) {
      const nets = m.nets ? ` and ${plural(m.nets, "network")}` : "";
      const subject = a.subjects.get(m.template);
      this.add("structure", "distributed_template",
        this.strong && !this.trusted || this.blocked && this.delivered ? 3 : 2,
        `one subject came from ${m.domains} sender domains${nets}`, [], subject ? [subject] : []);
    }
    this._wordings();
    const usual = this.established ? this.p.max_own_rcpts : 0;
    if (a.n_own_rcpts >= Math.max(cfg.fanout_inbound, cfg.volume_factor * usual)) {
      this.add("pace", "recipient_fanout", 2, usual
        ? `wrote to ${a.n_own_rcpts} own mailboxes (most before: ${usual})`
        : this.ctx.cold ? `wrote to ${a.n_own_rcpts} own mailboxes`
        : `a sender without history wrote to ${a.n_own_rcpts} own mailboxes`, ["inbound"]);
    }
  }

  _imitated() {
    return this.out.some((s) => s.severity > 1 && IMITATED.includes(s.kind));
  }

  /** Many wordings of one lure, and a change after a block (wording.js). What sent them is not known:
   * the same is done with templates and by hand. */
  _wordings() {
    const { adapted, varied: m } = this.a.marks;
    if (adapted) {
      const { changed, theme, senders } = adapted, last = changed.at(-1), most = changed.slice(0, -1).join(", ");
      const about = ABOUT[theme], allOf = adapted.themed === adapted.messages;
      this.add("structure", "adaptive_retry", changed.length > 1 || adapted.times > 1 ? 3 : 2,
        `${senders > 1 ? `${senders} linked senders: ` : ""}after ${plural(adapted.blocked_before, "blocked row")} the ${most && `${most} and `}${last} changed, and `
        + `${plural(adapted.delivered_after, "row")}${allOf ? ` about ${about}` : ""} got through (may be in Junk)`
        + (allOf ? "" : `; ${adapted.themed} of ${plural(adapted.messages, "message")} are about ${about}`),
        [...changed, theme], adapted.rounds.filter((r) => r.adapted && r.subject).map((r) => r.subject));
    }
    if (!m) return;
    const what = `${m.wordings} different wordings in ${plural(m.compared, "message")}`;
    const tags = [["fast", m.max_wordings_10m >= FAST_WORDINGS], ["personalised", m.names >= NAMED_MIN],
      ["group", m.senders > 1]].filter(([, on]) => on).map(([t]) => t);
    if (!m.theme) {
      this.add("structure", "varied_wording", 1, `${what}, without a common frame; no known lure theme`, tags, m.samples);
      return;
    }
    const strong = m.blocked && m.delivered || this._imitated();      // not several domains: customers of one billing host look like that
    const some = m.themed === m.compared ? "" : `, ${m.themed} of them`;
    this.add("structure", "polymorphic_lure", strong ? 3 : 2,
      `${what}${some} about ${ABOUT[m.theme]}${m.senders > 1 ? ` from ${m.senders} linked senders` : ""}, to ${plural(m.recipients, "mailbox", "mailboxes")}`,
      [m.theme, ...tags], m.samples);
  }

  subjectClaims() {
    const a = this.a;
    this._lures(this.trusted ? 1 : 2);
    this._documentLure();
    if (a.kind !== "snd" || !a.reply_n || !this.first_contact || this.ctx.cold) return;
    if (this.ctx.target) {                         // whether it answers anything is not known
      this.add("structure", "thread_claim", 1, "written as a reply or forward, from an address that is not in the baseline "
        + "(mail to it in this window is not part of a targeted run)");
    } else {
      this.add("structure", "thread_claim", this.strong ? 2 : 1,
        "written as a reply or forward, from an address never seen and never written to");
    }
  }

  /** An established sender, or one that an own mailbox wrote to. */
  _hasHistory() {
    const a = this.a;
    return this.established || a.kind !== "net" && (a.known_contact || this.profiles.wasContacted(a.address));
  }

  /** An established sender writes to far more mailboxes than ever, with a lure in a subject it never
   * used: what a hijacked account does. */
  _newBlast(wanted) {
    const a = this.a;
    if (!this.established || !this.has("recipient_fanout")) return false;
    const known = this.p && a.kind !== "net" ? this.p.sets.tpls : NONE;
    return [...a.tpl_lures].some(([t, ks]) => !known.has(t) && !this.profiles.usualTemplate(t)
      && ks.some((k) => wanted.includes(k)));
  }

  /** Lures about accounts and money. A trusted sender's count for more in a sudden blast, and when
   * they announce new bank details. */
  _lures(severity) {
    const a = this.a;
    if (a.lures.has("credential")) {
      this.add("structure", "credential_lure", this.external && this._newBlast(["credential"]) ? 2 : severity,
        `${plural(a.lures.get("credential"), "message")} with a subject about passwords, accounts or sign-in`,
        ["credential"], this._samples(["credential"]));
    }
    const money = MONEY_LURES.filter((k) => a.lures.has(k));
    if (money.length) {
      const raised = this.external && (money.includes("bank_details") || this._newBlast(MONEY_LURES));
      this.add("structure", "payment_lure", raised ? 2 : severity,
        "subjects about " + money.map((k) => MONEY[k]).join(" and "), money, this._samples(money));
    }
  }

  /** Subjects about shared documents, voicemail or parcels, or that press for action, and name neither
   * an account nor money. */
  _documentLure() {
    const a = this.a;
    const isWeak = (ks) => ks.length > 0 && !ks.some((k) => STRONG_LURES.includes(k));
    const weak = [...a.tpl_lures.values()].filter(isWeak);
    if (!weak.length || a.kind === "rcp") return;
    const kinds = sorted(new Set(weak.flat()));
    let severity = 1;
    if (this.trusted) severity += this._newBlast(kinds);
    else if (!isOfficial(this.domain)) severity += a.n_own_rcpts >= DOCUMENT_RCPTS || weak.some((ks) => ks.length > 1);
    this.add("structure", "document_lure", severity, "subjects about " + kinds.map((k) => WEAK[k]).join(" and "),
      kinds, this._subjects((t) => isWeak(a.tpl_lures.get(t))));
  }

  /** Redacted subjects of the templates that pass, busiest first. */
  _subjects(wanted) {
    const a = this.a;
    return top(a.tpls, a.tpls.size).filter((t) => a.subjects.get(t) && wanted(t)).map((t) => a.subjects.get(t));
  }
  /** Redacted subjects that hold one of the lures, busiest first. */
  _samples(wanted) { return this._subjects((t) => this.a.tpl_lures.get(t).some((k) => wanted.includes(k))); }

  // ---- what an own sender does
  ownSender() {
    const { a, cfg, profiles } = this;
    this._listedSource("with this own sender address");
    this._spoof();
    this._lures(1);
    let m = a.marks.forwarding;
    if (m && (m.exact >= cfg.forward_min || m.share >= 0.5)) {
      const free = isFreemail(domainOf(m.to)), fresh = !profiles.wasContacted(m.to);
      this.add("structure", "external_forwarding", free || fresh ? 3 : 2,
        `${plural(m.count, "received message")} passed on to ${m.to} within ${ago(cfg.forward_window)}`,
        [...(free ? ["freemail"] : []), ...(fresh ? ["new"] : [])]);
    }
    m = a.marks.reply_to_suspect;
    if (m) {
      this.add("structure", "reply_to_suspect", 2,
        `wrote to ${m.to} ${ago(m.delay_s)} after receiving suspect mail from it`);
    }
    this._largeSend();
  }

  /** An own or null sender names nobody hostile, but its mail can come from a listed address. */
  _listedSource(what) {
    const basis = threatBasis(this.a, this.ctx);
    if (basis) this.add("structure", "threat_list", 3, `mail ${what} came from an address on the threat list`, [basis]);
  }

  /** Mail between own addresses that came in from a public network own senders do not use. A network
   * from which this sender also wrote to outsiders is a sender really inside. */
  _spoof() {
    const a = this.a, m = a.marks.forged;
    if (m) {
      this.add("structure", "own_domain_spoof", 3,
        `${m.senders} own addresses sent one new subject to colleagues from ${m.net}, a network own `
        + "senders have not used; spoofing suspected", ["many"], [m.net]);
      return;
    }
    if (!a.directions.has("internal") || a.directions.has("outbound")) return;
    const nets = foreignNets(a, [...a.nets.keys()], this.profiles);
    if (!nets.length || !this.profiles.warmed(a.start)) return;
    // a colleague who works from a new place now and then writes about an invoice as well
    const lured = this.strong && (!this.established || a.lures.has("credential")
      || [...a.tpl_lures.values()].some((ks) => ks.length > 1));
    this.add("structure", "own_domain_spoof", lured || this.blocked ? 3 : 2,
      `claims an own address but came from ${nets[0]}, a network own senders have not used; spoofing suspected`,
      [], nets);
  }

  _largeSend() {
    const { a, cfg, profiles } = this;
    const usual = this.p ? this.p.max_bytes_ext : 0;
    if (a.bytes_ext < Math.max(cfg.large_send_bytes, cfg.volume_factor * usual)) return;
    const fresh = new Map([...a.ext_bytes].filter(([r]) => r !== OTHER
      && (isFreemail(domainOf(r)) || (!this.ctx.cold && !profiles.wasContacted(r)))));
    if (sum([...fresh.values()]) < cfg.large_send_bytes) return;
    const to = top(fresh);
    this.add("structure", "large_external_send", 2, `${mb(a.bytes_ext)} sent outside, mostly to ${to[0]}`,
      [isFreemail(domainOf(to[0])) ? "freemail" : "new"], to.map((r) => `${r}: ${mb(fresh.get(r))}`));
  }

  /** One new subject to many own mailboxes. */
  spread() {
    if (this.ctx.cold) return;                     // whether it is new is not known
    const { a, cfg } = this;
    const known = this.p ? this.p.sets.tpls : NONE;
    const floor = Math.max(cfg.fanout_inbound, this.p ? 2 * this.p.max_own_rcpts : 0);
    const found = [];
    for (const [t, n] of a.tpl_own_rcpts) {
      if (n < floor || known.has(t) || this.profiles.usualTemplate(t)) continue;
      const lured = a.tpl_lures.get(t).some((k) => SPREAD_LURES.includes(k));
      if (lured || this.has("recipient_fanout", "novel_source_net")) found.push([lured ? -3 : -2, -n, t]);
    }
    if (!found.length) return;
    const [sev, n, t] = found.sort(pyCmp)[0], subject = a.subjects.get(t);
    this.add("structure", "internal_spread", -sev, `one new subject went to ${-n} own mailboxes`, [],
      subject ? [subject] : []);
  }

  // ---- what Exchange did with it
  outcome() {
    const { a, cfg, blocked: n } = this;
    if (n) {
      const strong = n >= 5 && !this.established || n >= 2 && 2 * n >= a.recipients;
      this.add("structure", "blocked_mail", strong ? 2 : 1,
        `Exchange filtered or quarantined ${n} of ${plural(a.recipients, "row")}`,
        ["quarantined", "spam"].filter((s) => a.status.has(s)));
    }
    if (this.failed >= cfg.failure_min && this.failed >= cfg.failure_share * a.recipients) {
      this.add("structure", "delivery_failures", 2, `${this.failed} of ${a.recipients} rows failed`);
    }
  }

  // ---- how fast
  pace() {
    const { a, cfg, p } = this;
    if (a.own) {
      const usual = p ? p.max_rcpts : 0;
      if (a.max_rcpt_1h >= Math.max(cfg.fanout_external, cfg.volume_factor * usual)) {
        this.add("pace", "recipient_fanout", a.max_rcpt_1h >= 4 * cfg.fanout_external ? 3 : 2,
          `${a.max_rcpt_1h} different external recipients within an hour${this.ctx.cold ? "" : ` (most before: ${usual})`}`, ["outbound"]);
      }
    }
    if (a.max_10m >= cfg.burst_messages && !(this.established && a.max_10m < 2 * p.max_10m)) {
      this.add("pace", "message_burst", 2, `${a.max_10m} messages within ${ago(cfg.burst_window)}`);
    }
    if (this.established && a.messages >= cfg.volume_min && a.messages >= cfg.volume_factor * p.max_messages) {
      this.add("pace", "volume_spike", 2, `${a.messages} messages (most in an earlier session: ${p.max_messages})`);
    }
    if (a.period_s !== null) this.add("pace", "periodic_send", 1, `a message about every ${ago(a.period_s)}`);
  }

  // ---- what is new
  novelty() {
    const { a, profiles } = this;
    if (this.ctx.cold) return;
    if (!this.established) {
      this.add("novelty", "new_sender", 1,
        this.history ? `only ${plural(this.history, "earlier session")}` : this.ctx.target ? "not in the baseline" : "never seen before");
    } else this._entityNovelty();
    if (a.own && a.n_ext_rcpts) this._newRecipients();
    const reg = registrable(this.domain);
    if (this.external && this.domain && !isFreemail(reg) && profiles.warmed(a.start) && !profiles.popularity("sdoms", reg)) {
      this.add("novelty", "new_domain", 1, `nobody at ${reg} wrote before`);
    }
  }

  _entityNovelty() {
    const { a, profiles } = this;
    if (a.kind === "snd" || a.kind === "dom") {
      const nets = novelNets(a.entity, top(a.nets, a.nets.size), profiles);
      if (nets.length) this.add("novelty", "novel_source_net", 2, `an established sender now sends from ${nets[0]}`, [], nets);
      const tpls = profiles.usableSet(a.entity, "tpls");
      if (tpls?.size && tpls.size <= FEW_TEMPLATES && 2 * tpls.size <= this.history) {
        const fresh = top(a.tpls, a.tpls.size).filter((t) => !tpls.has(t));
        if (fresh.length) {
          this.add("novelty", "novel_template", 1,
            `${plural(fresh.length, "subject")} not used before by a sender that varies little`, [],
            fresh.map((t) => a.subjects.get(t)).filter(Boolean));
        }
      }
    }
    const hours = [...this.p.sets.hours];
    if (hours.length && this.history >= HOUR_SESSIONS) {
      const at = a.hours.find((h) => hours.every((k) => Math.min((h - k + 24) % 24, (k - h + 24) % 24) > 1));
      if (at !== undefined) {
        this.add("novelty", "unusual_hour", 1,
          `active at ${String(at).padStart(2, "0")}:00 UTC, away from its known hours`);
      }
    }
  }

  /** Recipient domains new to this sender. Many that are new to everybody here are a sign of misuse;
   * customers of the organisation are not. */
  _newRecipients() {
    const { a, profiles } = this;
    const outside = top(a.rdoms, a.rdoms.size).filter((d) => !this.ctx.isOwn(d));
    const strangers = outside.filter((d) => !profiles.contacted.has(d) && !isFreemail(d));
    if (strangers.length >= STRANGERS_MIN && 2 * strangers.length >= outside.length && profiles.warmed(a.start)) {
      this.add("novelty", "novel_recipients", 2,
        `${strangers.length} recipient domains that nobody here ever wrote to`, ["strangers"], strangers);
      return;
    }
    const doms = this.established ? profiles.usableSet(a.entity, "rdoms") : null;
    const fresh = doms ? outside.filter((d) => !doms.has(d)) : [];
    if (fresh.length >= 3) {
      this.add("novelty", "novel_recipients", 1, `${fresh.length} recipient domains it never wrote to`, [], fresh);
    }
  }

  // ---- mailboxes and bounces
  mailbox() {
    const { a, cfg } = this;
    const usual = this.p ? this.p.max_1h : 0;
    if (a.max_1h >= Math.max(cfg.bomb_messages, cfg.volume_factor * usual) && a.n_sdoms >= cfg.bomb_domains) {
      this.add("pace", "inbound_flood", 3, `${a.max_1h} messages within ${ago(cfg.bomb_window)} from ${a.n_sdoms} `
        + `sender domains (most before: ${usual})`);
    }
    if (a.bounce_n >= Math.max(BOUNCES_MIN, 2 * usual)) {
      this.add("pace", "bounce_flood", 2, `${a.bounce_n} bounces to one mailbox`);
    }
  }

  bounces() {
    const { rcpts } = this.a;
    this._listedSource("without a sender");
    const [box] = top(new Map([...rcpts].filter(([r]) => this.ctx.isOwn(domainOf(r)))), 1);
    if (box !== undefined && rcpts.get(box) >= BOUNCES_MIN) {
      this.add("pace", "bounce_flood", 2, `${rcpts.get(box)} bounces to ${box}`);
    }
  }
}

// ------------------------------------------------------------------------------ features

/** What the pattern library's predicates read (DESIGN section 8). Shares are of rows, except
 * `tpl_top_share`, `reply_share`, `bounce_share` and `group_share` (of messages). `lures` is the
 * number of distinct lures; which ones is in the signals' tags. */
export function featuresOf(a, history, contact, cfg) {
  const rows = a.recipients || 1, msgs = a.messages || 1;
  const share = (n, of) => round6(n / of);
  let busy = 0;
  for (const [t, n] of a.tpls) if (t !== OTHER) busy = Math.max(busy, n);
  return {
    messages: a.messages, recipients: a.recipients, n_rcpts: a.n_rcpts, n_ext_rcpts: a.n_ext_rcpts,
    n_own_rcpts: a.n_own_rcpts, n_senders: a.n_senders, n_sdoms: a.n_sdoms, n_nets: a.n_nets, n_tpls: a.n_tpls,
    ok_share: share(rowsWith(a, OK), rows), blocked_share: share(rowsWith(a, BLOCKED), rows),
    failed_share: share(rowsWith(a, FAILED), rows), tpl_top_share: share(busy, msgs),
    rcpts_per_msg: share(a.recipients, msgs), max_10m: a.max_10m, max_1h: a.max_1h, bytes_ext: a.bytes_ext,
    size_max: a.size_max, own: +a.own, freemail: +a.freemail, established: +(history >= cfg.min_history), history,
    reply_share: share(a.reply_n, msgs), bounce_share: share(a.bounce_n, msgs), group_share: share(a.groups_n, msgs),
    lures: a.lures.size, first_contact: +contact, hours_span: round6((a.end - a.start) / 3600) };
}

// -------------------------------------------------------------------------------- tokens

/** Weighted token bag (a Map in token order). Weights of a repeated token add up. */
export function tokensOf(a, signals, timing, ctx) {
  const t = new Map();
  for (const s of signals) {
    const w = WEIGHT[s.severity];
    bump(t, "sig:" + s.kind, w);
    bump(t, "pillar:" + s.pillar, w / 2);
    for (const tag of s.tags.slice(0, MAX_TAGS)) bump(t, `sig:${s.kind}:${tag}`, w / 2);
  }
  bump(t, "kind:" + a.kind, 2);
  for (const d of a.directions.keys()) bump(t, "dir:" + d);
  for (const [s, n] of a.status) bump(t, "status:" + s, 0.5 + 0.5 * lnq(n));
  for (const k of top(a.tpls)) bump(t, "tpl:" + k, 1 + lnq(a.tpls.get(k)));
  for (const k of a.lures.keys()) bump(t, "lure:" + k);
  bump(t, "tz:" + timing, 0.5);
  bump(t, `own:${+a.own}`);
  bump(t, `free:${+a.freemail}`, 0.5);
  if (a.own && a.kind === "snd") {
    for (const d of top(new Map([...a.rdoms].filter(([x]) => !ctx.isOwn(x))))) bump(t, "rdom:" + d, 0.5);
  }
  if (a.kind === "net" || a.kind === "rcp") for (const d of top(a.sdoms)) bump(t, "sdom:" + d, 0.5);
  for (const [name, x] of [["messages", a.messages], ["rcpts", a.n_rcpts],
    ["size_kb", Math.floor(a.size_max / 1024)], ["max_1h", a.max_1h]]) bump(t, `b:${name}:${level(x)}`);
  return sortedMap(t);
}

/** Tokens in more than `stop_df` of the baseline's token bags (Maps), sorted. None below
 * `stop_min_sessions` sessions. */
export function learnStopTokens(bags, cfg) {
  if (bags.length < cfg.stop_min_sessions) return [];
  const df = new Map();
  for (const bag of bags) for (const t of bag.keys()) bump(df, t);
  const limit = cfg.stop_df * bags.length;
  return [...df].filter(([t, n]) => n > limit && !NEVER_STOP_PREFIXES.some((p) => t.startsWith(p)))
    .map(([t]) => t).sort(cmpStr);
}

// ---------------------------------------------------------------------------------- text

/** 'Key Signals: ... . Session Summary: ...' for the reader and the analyst. */
function textOf(a, signals, timing) {
  const keys = signals.map((s) => s.text).join(" | ") || "none";
  const status = [...a.status].map(([s, n]) => `${n} ${s.replaceAll("_", " ")}`).join(", ");
  const parts = [`${plural(a.messages, "message")} ${a.kind === "rcp" ? "to" : "from"} ${a.display}`,
    `${plural(a.n_rcpts, "recipient")} (${a.n_own_rcpts} own, ${a.n_ext_rcpts} external)`,
    `rows: ${status}`, `timing: ${timing}`];
  const subjects = top(a.tpls, 3).map((t) => a.subjects.get(t)).filter(Boolean);
  if (subjects.length) parts.push("subjects: " + subjects.join(" / "));
  return `Key Signals: ${keys} . Session Summary: ${parts.join("; ")}`;
}

// ----------------------------------------------------------------------------------- API

const PAST_FEATURES = ["established", "history", "first_contact"];         // null without a baseline

/** Pure: neither the session nor the profiles change. */
export function fingerprint(a, profiles, ctx) {
  const c = new Checks(a, profiles, ctx);
  const signals = c.run(), timing = timingShape(a), features = featuresOf(a, c.history, c.first_contact, ctx.cfg);
  if (ctx.cold) for (const k of PAST_FEATURES) features[k] = null;
  return new Fingerprint(a.session_id, a.entity, signals, tokensOf(a, signals, timing, ctx),
    textOf(a, signals, timing), features, timing);
}

/** Baseline: each session, in (start, entity) order, against the history before it; then the profiles
 * learn it. */
export function fingerprintInOrder(aggs, profiles, ctx) {
  return [...aggs].sort((x, y) => x.start - y.start || cmpStr(x.entity, y.entity)).map((a) => {
    const fp = fingerprint(a, profiles, ctx);
    profiles.update(a);
    return fp;
  });
}

const DOUBTS = ["threat_list", "novel_source_net", "own_domain_spoof"];

/** Every message is from a known sender (`suppressed`). A sender address is only a claim, so an
 * address or domain entry does not count when something speaks against it; a network does. */
export function knownSender(a, signals, ctx) {
  if (!ctx.known.any || a.kind === "rcp" || a.address === "<>") return false;
  const ms = a.msgs.map((v) => v.message);
  if (ms.every((m) => ctx.known.match("", "", [m.ip]))) return true;
  return ms.every((m) => ctx.known.match(m.sender, m.sdom, [m.ip])) && !signals.some((s) => DOUBTS.includes(s.kind));
}
