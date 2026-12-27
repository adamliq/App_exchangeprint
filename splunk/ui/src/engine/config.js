// config.py in the browser: settings, and the address, domain and network helpers every module
// shares. Config fields keep their Python names; fields and defaults come from generated/config.json.
import CONFIG from "./generated/config.json" with { type: "json" };
import { BRANDS, CONFUSABLES, CONFUSABLE_PAIRS, FREEMAIL, INVISIBLE, MICROSOFT_RANGES, PRIVATE_RANGES,
  TWO_LEVEL_SUFFIXES } from "./lexicons.js";
import { inNetwork, parseIp, parseNetwork, parseV6, subnet6, v4str, v6str } from "./net.js";
import { reprStr } from "./pyjson.js";
import { cmpStr, cpLen, cpSlice, isAscii, lstripChars, partition, pyStrip, rstripChars, sorted, stripChars }
  from "./pystr.js";

export const VERSION = CONFIG.exchangeprint;
export const CACHE = 1 << 17;
export const SUBJECT_MODES = ["redacted", "none"];

/** functools.lru_cache for a function of one string; it starts again when full */
export function cached(fn, size = CACHE) {
  const seen = new Map();
  return (s) => {
    let v = seen.get(s);
    if (v === undefined) {
      if (seen.size >= size) seen.clear();
      seen.set(s, v = fn(s));
    }
    return v;
  };
}

const copy = (v) => (Array.isArray(v) ? [...v] : v);
const removePrefix = (s, p) => (s.startsWith(p) ? s.slice(p.length) : s);

export class Config {
  constructor() {
    for (const f of CONFIG.fields) this[f.name] = copy(f.default);
  }

  toDict() {
    return Object.fromEntries(CONFIG.fields.map((f) => [f.name, copy(this[f.name])]));
  }

  /** Unknown keys are ignored; a value of the wrong type or sign, or a list entry that cannot be
   * read, throws an Error naming the key. */
  static fromDict(d) {
    if (d === null || typeof d !== "object" || Array.isArray(d)) throw new Error("config: expected a JSON object");
    const cfg = new Config();
    for (const f of CONFIG.fields) {
      if (Object.hasOwn(d, f.name)) cfg[f.name] = checked(f.name, d[f.name], f.type);
    }
    if (!SUBJECT_MODES.includes(cfg.subject_mode)) {
      throw new Error(`config: subject_mode must be one of ${SUBJECT_MODES.join(", ")}`);
    }
    for (const key of ["known_senders", "threat_senders"]) {
      try { new SenderMatcher(cfg[key]); } catch (e) { throw new Error(`config: ${key}: ${e.message}`); }
    }
    return cfg;
  }
}
export const configFromDict = (d) => Config.fromDict(d);
export const configToDict = (cfg) => cfg.toDict();

function checked(key, v, kind) {
  if (kind === "list[str]") {
    if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
      throw new Error(`config: ${key} must be a list of strings`);
    }
    const list = v.map((x) => pyStrip(x).toLowerCase()).filter(Boolean);
    return key.endsWith("_domains") ? list.map(plainDomain) : list;
  }
  if (kind === "str") {
    if (typeof v !== "string") throw new Error(`config: ${key} must be a string`);
    return v;
  }
  if (typeof v !== "number" || !(v >= 0 && v < 1e15)) throw new Error(`config: ${key} must be a number, 0 or more`);
  if (kind === "int" && !Number.isInteger(v)) throw new Error(`config: ${key} must be a whole number`);
  return v;
}
const plainDomain = (s) => removePrefix(lstripChars(s, "@"), "*.");

// ----------------------------------------------------------------------------- addresses

const SPACE = new RegExp(`[\\u0000-\\u0020\\u007f-\\u00a0\\u2028\\u2029${INVISIBLE}]+`, "gu");

/** '<Alice@Contoso.COM>' -> 'alice@contoso.com' (NFKC, lower case, no blanks or invisible
 * characters, at most 320 characters). */
export function normAddr(s) {
  s = s.normalize("NFKC").replace(SPACE, "").toLowerCase();
  s = removePrefix(stripChars(s, "<>"), "smtp:");
  return rstripChars(cpSlice(s, 0, 320), ".");
}

export const SRS = "srs=";       // how parser.readSender starts a rewritten (forwarded) sender

/** The original sender that a rewritten (SRS) sender names, '' for any other address. Only the
 * forwarding domain vouches for it. */
export function claimed(address) {
  if (!address.startsWith(SRS)) return "";
  const [dom, , user] = partition(localOf(address).slice(4), "=");
  return user ? `${user}@${dom}` : "";
}

/** The part after the last '@' ('' when there is none). */
export function domainOf(address) {
  const i = address.lastIndexOf("@");
  return i >= 0 ? address.slice(i + 1) : "";
}
export function localOf(address) {
  const i = address.lastIndexOf("@");
  return i >= 0 ? address.slice(0, i) : address;
}

const VERP_RCPT = /[^=+]+=[a-z0-9.-]+\.[a-z]{2,}$/;      // ...+bob=contoso.com
const HEX_RUN = /[0-9a-f]{5,}/g, DIGIT_RUN = /[0-9]{3,}/g, HAS_DIGIT = /[0-9]/;

/** The address with per-message parts of its local part (VERP recipients, hex runs of 5+ with a
 * digit, runs of 3+ digits) replaced by '#', so one mailing system is one sender. Freemail
 * addresses are people: they are kept as they are. A rewritten sender
 * ('srs=<domain>=<user>@<forwarder>') keeps its parts; its user is folded in the same way. */
export const senderKey = cached((address) => {
  let local = localOf(address);
  const domain = domainOf(address);
  if (FREE.has(domain)) return address;
  if (local.startsWith(SRS) && local.includes("=", 4)) {
    const [dom, , user] = partition(local.slice(4), "=");
    return `${SRS}${dom}=${localOf(senderKey(`${user}@${dom}`))}@${domain}`;
  }
  local = local.replace(VERP_RCPT, "#").replace(HEX_RUN, (m) => (HAS_DIGIT.test(m) ? "#" : m)).replace(DIGIT_RUN, "#");
  return domain ? `${local}@${domain}` : local;
});

const SUFFIXES = new Set(TWO_LEVEL_SUFFIXES), FREE = new Set(FREEMAIL);

/** 'mail.shop.example.co.uk' -> 'example.co.uk'. A name with fewer labels, or an address literal,
 * is returned as it is. */
export const registrable = cached((domain) => {
  const labels = domain.split(".");
  if (labels.length < 3 || domain[0] === "[") return domain;
  let n = 2;
  while (n < labels.length && SUFFIXES.has(labels.slice(-n).join("."))) n++;
  return labels.slice(-n).join(".");
});

export const isFreemail = (domain) => FREE.has(domain);

/** `domain` is one of `domains` (a Set) or below one of them. */
export function inDomains(domain, domains) {
  while (domain) {
    if (domains.has(domain)) return true;
    const i = domain.indexOf(".");
    if (i < 0) return false;
    domain = domain.slice(i + 1);
  }
  return false;
}

// ------------------------------------------------------------------------------ networks

export const V4_PORT = /^([0-9.]+):[0-9]+$/;
const OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
const V4 = new RegExp(`^(?:${OCTET}\\.){3}${OCTET}$`);

/** Canonical text of an address ('' when it is not one). A port, brackets and the IPv4-in-IPv6
 * form are removed. */
export const normIp = cached((s) => {
  s = pyStrip(s);
  if (s[0] === "[") s = s.includes("]") ? s.slice(1, s.indexOf("]")) : s.slice(1);
  const m = V4_PORT.exec(s);
  if (m) s = m[1];
  if (V4.test(s)) return s;
  if (!s.includes(":") || s.includes("%")) return "";
  const a = parseV6(s);
  if (!a) return "";
  return a.n >> 32n === 0xffffn ? v4str(Number(a.n & 0xffffffffn)) : v6str(a.n);
});

export const BRACKETS = /^\[([^\][]*)\](:[0-9]+)?$/;

/** An entry of a list as parseNetwork reads it: an address in any form that normIp takes, or a network
 * whose address stands in brackets or in the IPv4-in-IPv6 form. Any other text is returned as it is,
 * for parseNetwork to refuse, so that no part of an entry is dropped. */
export function normNet(s) {
  const [addr, slash, size] = partition(s, "/");
  const bare = BRACKETS.exec(addr);
  if (!bare && addr.includes("[")) return s;                                    // text after the bracket
  if (slash && (bare?.[2] || V4_PORT.test(bare ? bare[1] : addr))) return s;    // a port and a length
  const ip = normIp(addr);
  if (!slash || !ip) return ip || s;
  if (!addr.includes(":") || ip.includes(":")) return `${ip}/${size}`;
  return `${ip}/${/^[0-9]{1,3}$/.test(size) ? Number(size) - 96 : "-"}`;        // ::ffff:203.0.113.0/120 is 203.0.113.0/24
}

const subnetV6 = cached(subnet6);
/** '198.51.100.23' -> '198.51.100.0/24'; IPv6 -> /64. `ip` is a normIp result. */
export function subnetOf(ip) {
  if (ip.includes(":")) return subnetV6(ip);
  return ip ? ip.slice(0, ip.lastIndexOf(".")) + ".0/24" : "";
}

/** Address membership in a list of CIDRs (or single addresses). */
export class CidrSet {
  constructor(cidrs) {
    this.nets = Array.from(cidrs, (c) => {
      const n = parseNetwork(c);
      if (!n) throw new Error(`${reprStr(c)} does not appear to be an IPv4 or IPv6 network`);
      return n;
    });
  }
  has(ip) {
    if (!ip || !this.nets.length) return false;
    const a = parseIp(ip);
    return !!a && this.nets.some((n) => inNetwork(a, n));
  }
}

const MICROSOFT = new CidrSet(MICROSOFT_RANGES), PRIVATE = new CidrSet(PRIVATE_RANGES);

/** none | private | microsoft | public. Only `public` addresses say anything about who sent the
 * mail. */
export const ipClass = cached((ip) => {
  if (!ip) return "none";
  if (PRIVATE.has(ip)) return "private";
  return MICROSOFT.has(ip) ? "microsoft" : "public";
});

// --------------------------------------------------------------------------- sender lists

/** A list of addresses, domains (subdomains included) and CIDRs. */
export class SenderMatcher {
  constructor(entries) {
    this.addresses = new Set();
    this.domains = new Set();
    const cidrs = [];
    for (const raw of entries) {
      let e = pyStrip(raw).toLowerCase();
      if (e.indexOf("@", 1) > 0) this.addresses.add(normAddr(e));
      else if (e[0] === "[" || e.includes(":") || /^[0-9./]+$/.test(e)) {
        e = normNet(e);                  // a port, brackets or IPv4 in IPv6, as in message rows
        if (!parseNetwork(e)) throw new Error(`not an address or CIDR: ${reprStr(raw)}`);
        cidrs.push(e);
      } else if (e) this.domains.add(plainDomain(e));
    }
    this.cidrs = new CidrSet(cidrs);
  }

  /** the list has an entry (Python: bool(matcher)) */
  get any() { return !!(this.addresses.size || this.domains.size || this.cidrs.nets.length); }

  /** 'address', 'domain', 'network' or ''; `ips` is any iterable of addresses */
  match(address, domain, ips = []) {
    if (address && this.addresses.has(address)) return "address";
    if (this.domains.size && inDomains(domain, this.domains)) return "domain";
    if (this.cidrs.nets.length) for (const ip of ips) if (this.cidrs.has(ip)) return "network";
    return "";
  }
}

// ----------------------------------------------------------------------- look-alike names

/** RFC 3492: 'xn--...' -> its Unicode form; anything malformed is returned unchanged. */
export function punyDecode(label) {
  if (!label.startsWith("xn--")) return label;
  const body = Array.from(label.slice(4));
  const i = body.lastIndexOf("-");
  const out = i > 0 ? body.slice(0, i) : [];
  let pos = i > 0 ? i + 1 : 0;
  let n = 128, at = 0, bias = 72;
  while (pos < body.length) {
    const old = at;
    let w = 1, k = 36;
    for (;;) {
      if (pos >= body.length) return label;
      const c = body[pos++];
      let digit;
      if (c >= "a" && c <= "z") digit = c.codePointAt(0) - 97;
      else if (c >= "0" && c <= "9") digit = c.codePointAt(0) - 22;
      else return label;
      at += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
      k += 36;
    }
    if (!Number.isSafeInteger(at)) return label;            // far beyond the last character
    const size = out.length + 1;
    let delta = Math.floor((at - old) / (old === 0 ? 700 : 2));
    delta += Math.floor(delta / size);
    k = 0;
    while (delta > 455) { delta = Math.floor(delta / 35); k += 36; }
    bias = k + Math.floor(36 * delta / (delta + 38));
    n += Math.floor(at / size);
    at %= size;
    if (n > 0x10ffff || n >= 0xd800 && n <= 0xdfff) return label;
    out.splice(at, 0, String.fromCodePoint(n));
    at++;
  }
  return out.join("");
}

const MARKS = /[\u0300-\u036f]/g;
const LOOKS = new Map(Object.entries(CONFUSABLES));

/** What a domain label looks like: punycode decoded, accents dropped, look-alike letters and
 * digits folded ('c0ntos\u043e' -> 'contoso', 'rn' -> 'm'). */
export const skeleton = cached((label) => {
  let s = "";
  for (const c of punyDecode(label).toLowerCase().normalize("NFD").replace(MARKS, "")) s += LOOKS.get(c) ?? c;
  for (const [a, b] of CONFUSABLE_PAIRS) s = s.replaceAll(a, b);
  return s;
});

const chars = (s) => (isAscii(s) ? s : Array.from(s));

/** Optimal string alignment distance (insert, delete, replace, swap neighbours), or limit + 1 when
 * it is larger than `limit`. */
export function editDistance(a, b, limit) {
  a = chars(a); b = chars(b);
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let prev2 = [], prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let low = i;
    for (let j = 1; j <= b.length; j++) {
      let d = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1]));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d = Math.min(d, prev2[j - 2] + 1);
      cur.push(d);
      low = Math.min(low, d);
    }
    if (low > limit) return limit + 1;
    prev2 = prev; prev = cur;
  }
  return Math.min(prev[prev.length - 1], limit + 1);
}

/** The first label of a registrable domain: 'contoso.co.uk' -> 'contoso'. */
export const nameOf = (reg) => reg.split(".", 1)[0];

// ------------------------------------------------------------------------------- context

const BRAND_LIST = Object.keys(BRANDS).sort(cmpStr).map((b) => [b, skeleton(b), BRANDS[b]]);
const OFFICIAL = new Set(Object.values(BRANDS).flat());
const WORD = /[-_]+/;
const PARTNER_NAME = 4, PARTNER_NEAR = 7;    // shortest names of correspondents compared: equal, one edit

/** A well-known service or company of the brand list sends from here. */
export const isOfficial = (domain) => OFFICIAL.has(registrable(domain));

const dashed = (s) => `-${s.split(WORD).join("-")}-`;
/** The words of `target` stand in `skel` one after the other: 'contoso-login', 'contoso'. */
const holds = (skel, target) => dashed(skel).includes(dashed(target));

/** `s` and every string made by dropping one character of it. Two strings one edit apart share a
 * member. */
function shorter(s) {
  const c = Array.from(s);
  return new Set([s, ...c.map((_, i) => c.slice(0, i).join("") + c.slice(i + 1).join(""))]);
}
const dots = (s) => s.split(".").length - 1;

/** A Config and the own domains with the look-ups derived from them. One per run. `partners`:
 * registrable domains the organisation exchanges mail with (from the baseline). */
export class Context {
  constructor(cfg, own, partners = []) {
    this.cfg = cfg;
    this.target = null;                     // a Target: only the mail of these source addresses is here
    this.cold = false;                      // no baseline: nothing is compared with the past
    this.own = new Set(own);
    this.known = new SenderMatcher(cfg.known_senders);
    this.threat = new SenderMatcher(cfg.threat_senders);
    this.trusted = new Set([...this.own, ...cfg.partner_domains, ...cfg.protected_domains].map(registrable));
    this.targets = sorted(this.trusted).filter((t) => !isFreemail(t))
      .map((t) => [t, nameOf(t), skeleton(nameOf(t))]);
    this.vips = new Map(sorted(cfg.vips).map((v) => [plainLocal(localOf(v)), localOf(v)]));
    this.partners = new Map();              // skeleton of a name -> domains
    this.near_partners = new Map();         // shortened skeleton -> skeletons
    for (const d of sorted(new Set(partners))) {
      if (this.trusted.has(d)) continue;
      const skel = skeleton(nameOf(d)), size = cpLen(skel);
      if (size < PARTNER_NAME || isFreemail(d)) continue;
      if (!this.partners.has(skel)) {
        if (size >= PARTNER_NEAR) for (const s of shorter(skel)) push(this.near_partners, s, skel);
      }
      push(this.partners, skel, d);
    }
    this._look = new Map();
    this._brand = new Map();
  }

  isOwn(domain) { return inDomains(domain, this.own); }

  /** [imitated domain, how] for an external domain that looks like an own, partner or protected
   * one, else null; how = same-name | confusable | near | embedded. */
  lookalike(domain) {
    if (!this._look.has(domain)) this._look.set(domain, this._lookalike(domain));
    return this._look.get(domain);
  }

  _lookalike(domain) {
    const reg = registrable(domain);
    if (!reg || this.trusted.has(reg) || isFreemail(reg) || this.isOwn(domain)) return null;
    const name = nameOf(reg), skel = skeleton(name);
    for (const [t, tname, tskel] of this.targets) {
      if (skel === tskel && cpLen(tskel) >= 4) return [t, name === tname ? "same-name" : "confusable"];
    }
    for (const [t, , tskel] of this.targets) {
      const size = cpLen(tskel), limit = size >= 9 ? 2 : size >= 5 ? 1 : 0;
      if (limit && editDistance(skel, tskel, limit) <= limit) return [t, "near"];
    }
    // the labels below the registered name
    const above = OFFICIAL.has(reg) ? [] : domain.split(".").slice(0, -1 - dots(reg)).map(skeleton);
    for (const [t, , tskel] of this.targets) {
      const size = cpLen(tskel);
      if (size >= 4 && [skel, ...above].some((s) => holds(s, tskel))) return [t, "embedded"];
      if (size >= 6 && (skel.startsWith(tskel) || skel.endsWith(tskel))) return [t, "embedded"];
      if (domain.startsWith(t + ".") || domain.includes(`.${t}.`)) return [t, "embedded"];   // contoso.com.sign-in.example
    }
    return null;
  }

  /** [imitated domain, how] for a domain whose name looks like that of a correspondent, else null;
   * how = same-name | confusable | near. For senders without history only: companies own many
   * names. */
  partnerLookalike(domain) {
    const reg = registrable(domain);
    if (!reg || this.trusted.has(reg) || isFreemail(reg)) return null;
    const name = nameOf(reg), skel = skeleton(name);
    const same = this.partners.get(skel) ?? [];
    if (same.includes(reg)) return null;
    if (same.length) {
      const t = same.find((d) => nameOf(d) === name);
      return t ? [t, "same-name"] : [same[0], "confusable"];
    }
    const near = new Set([...shorter(skel)].flatMap((s) => this.near_partners.get(s) ?? []));
    const close = sorted([...near].filter((k) => editDistance(skel, k, 1) <= 1));
    return close.length ? [this.partners.get(close[0])[0], "near"] : null;
  }

  /** The well-known brand named in a domain that is not that brand's, or ''. */
  brand(domain) {
    if (!this._brand.has(domain)) this._brand.set(domain, this._brandIn(domain));
    return this._brand.get(domain);
  }

  _brandIn(domain) {
    const reg = registrable(domain);
    if (!reg || this.trusted.has(reg) || isFreemail(reg) || this.isOwn(domain)) return "";
    const labels = domain.split(".");
    const skels = labels.slice(0, labels.length - dots(reg)).map(skeleton);      // without the public suffix
    const words = new Set(skels.flatMap((s) => s.split(WORD)));
    for (const [brand, skel, official] of BRAND_LIST) {
      if (official.includes(reg)) return "";
      if (words.has(skel) || skel.length >= 6 && skels.some((s) => s.startsWith(skel) || s.endsWith(skel))) return brand;
    }
    return "";
  }

  /** The VIP whose local part an external address uses, or ''. */
  vip(address) {
    return this.vips.size ? this.vips.get(plainLocal(localOf(address))) ?? "" : "";
  }
}

const VIP_DROP = /[._-]|[0-9]+$/g;
/** 'jane.doe', 'jane_doe7' -> 'janedoe'. */
const plainLocal = (local) => local.toLowerCase().replace(VIP_DROP, "");

/** dict.setdefault(key, []).append(value) */
export function push(map, key, value) {
  const list = map.get(key);
  if (list) list.push(value); else map.set(key, [value]);
}
