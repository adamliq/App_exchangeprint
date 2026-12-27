// allowlist.py in the browser (DESIGN.md section 9): sender addresses, domains and IP ranges the
// analyst trusts. Same names (camelCase), same results, same error codes and texts as Python
// (generated/vectors.json "allowlist").
//
// An allow-listed sender is still analysed and shown: apply() marks its anomalies and table rows
// (`allowlisted`), leaves the suppressed ones out of the alerts and ranks them last. Scores and
// verdicts never change, and a finding that must not be hidden is a conflict.
//
// Imported files are untrusted: size, line and entry limits, a strict grammar, cleaned reasons,
// own-property reads of parsed JSON only, forbidden keys refused, CSV cells formula-escaped.
import { VERSION, domainOf, isFreemail, registrable, senderKey } from "./config.js";
import { sha256Str } from "./hash.js";
import { INVISIBLE } from "./lexicons.js";
import { inNetwork, parseNetwork, v4str, v6str } from "./net.js";
import { cmpStr, cpLen, cpSlice, sorted, sortedBy } from "./pystr.js";

export const ALLOWLIST_VERSION = 1;
export const MAX_BYTES = 1 << 20;
export const MAX_LINES = 20000;
export const MAX_LINE_BYTES = 1024;
export const MAX_ENTRIES = 10000;
const MAX_ITEM = 254;
export const REASON_MAX = 200;
const ITEM_ECHO = 64;
export const REPORT_MAX = 200;        // errors and warnings listed (the rest counted)
export const CONFLICTS_MAX = 500;
const JSON_MAX_DEPTH = 3;
const MIN_PREFIX = { 4: 16, 6: 48 };         // wider than this is `too_broad` (an error)
const BROAD_PREFIX = { 4: 24, 6: 64 };       // wider than this is `broad` (a warning)
export const FORMATS = Object.freeze(["csv", "txt", "json"]);
export const KINDS = Object.freeze(["address", "domain", "ip"]);
const ITEM_KEYS = ["item", "address", "sender", "domain", "ip", "cidr"];
const FIELD_KEYS = ["reason", "expires", "added", "kind"];
const JSON_TOP_KEYS = ["version", "entries", "generator", "digest"];
const FORBIDDEN_KEYS = ["__proto__", "constructor", "prototype"];
const CONFLICT_SIGNALS = ["threat_list", "lookalike_domain"];
// the sender address is only claimed, so these hold against an address or domain entry
const CLAIM_SIGNALS = ["novel_source_net", "own_domain_spoof"];

export const MESSAGES = Object.freeze({
  too_large: "the file is larger than 1 MiB",
  encoding: "not UTF-8 text: save the file as CSV UTF-8 or plain UTF-8 text",
  too_many_lines: "more than 20000 lines",
  line_too_long: "the line is longer than 1024 bytes",
  too_many: "more than 10000 entries",
  empty: "no address, domain or IP range given",
  too_long: "longer than 254 characters",
  address: "not a sender address (local@domain, ASCII letters, digits and .!#$%&'*+/=?^_`{|}~-)",
  domain: "not a domain name (at least two labels of ASCII letters, digits and hyphens)",
  ip: "not an IPv4 or IPv6 address or CIDR range",
  too_broad: "too broad: at least /16 (IPv4) or /48 (IPv6), or a domain below its public suffix",
  host_bits: "host bits are set",
  kind: "the kind column does not match the item (address, domain or ip)",
  expires: "expires must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC, year 2000-2999)",
  header: "no item, address, sender, domain, ip or cidr column in the CSV header",
  header_semicolon: "no item, address, sender, domain, ip or cidr column in the CSV header (the file must be comma-separated, not semicolons)",
  columns: "more cells than the header",
  quote: "unterminated or misplaced quote (a quoted cell must close on its own line)",
  token: "unexpected text: a line is ITEM [expires=DATE] [# reason]",
  json: "not valid JSON",
  json_depth: "JSON nested deeper than 3 levels",
  json_top: "the top level must be an object {\"version\": 1, \"entries\": [...]}",
  json_entries: "entries must be a list",
  version: "version must be 1",
  version_config: "no entries list: this looks like a config file or a report, not an allow-list",
  entry_type: "an entry must be an object",
  field_type: "a field must be a string or null",
  forbidden_key: "forbidden key (__proto__, constructor or prototype)",
  dup: "the same item appears earlier; the first one is kept",
  no_reason: "no reason given",
  reason_truncated: "the reason is longer than 200 characters and was shortened",
  broad: "a wide entry: a range wider than /24 (IPv4) or /64 (IPv6), or a free-mail domain",
  unknown_column: "unknown column, ignored",
  unknown_key: "unknown key, ignored",
  digest_mismatch: "the digest does not match the entries: the file was edited after export",
  added_ignored: "added is not a valid date and was ignored",
});

const WS = " \t\n\r\f\v";
const WS_RUN = /[ \t\n\r\f\v]+/;
const TRIM = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;
const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})Z)?$/;
const FORMULA = "=+-@\t\r";
const NUMERIC = /^-?[0-9]+(\.[0-9]+)?([eE]-?[0-9]+)?$/;
const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const DOMAIN = new RegExp(`^${LABEL}(?:\\.${LABEL})+$`);
const LOCAL = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const IPISH = /^(?:[0-9.]+(?:\/[0-9]*)?|[0-9a-f:.]*:[0-9a-f:.]*(?:\/[0-9]*)?)$/;
const OCTET = /^(?:0|[1-9][0-9]{0,2})$/;
// C0 (white space is handled before), DEL, C1, surrogates, noncharacters and invisible characters
const DROP = new RegExp(`[\\u0000-\\u001f\\u007f-\\u009f\\ud800-\\udfff\\ufdd0-\\ufdef\\u2028\\u2029${INVISIBLE}]`, "gu");
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const trim = (s) => s.replace(TRIM, "");
/** ASCII lower case only, as in Python */
const lower = (s) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

// ------------------------------------------------------------------------------ small helpers

/** Untrusted text: white space to spaces, control and invisible characters removed, at most `cap`
 * code points. Empty or not a string: null. */
export function clean(s, cap) {
  if (typeof s !== "string") return null;
  let t = "";
  for (const ch of s.replace(/[ \t\n\r\f\v]+/g, " ").replace(DROP, "")) if ((ch.codePointAt(0) & 0xfffe) !== 0xfffe) t += ch;
  t = t.replace(/ +/g, " ").replace(/^ | $/g, "");
  if (!t) return null;
  return cpLen(t) > cap ? cpSlice(t, 0, cap - 1).replace(/ +$/, "") + "\u2026" : t;
}

function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

const leap = (y) => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
const DIM = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** Epoch seconds of an expiry (a date is its 23:59:59 UTC), or null */
export function expiresEpoch(text) {
  if (typeof text !== "string") return null;
  const m = DATE.exec(text);
  if (!m) return null;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  if (!(y >= 2000 && y <= 2999 && mo >= 1 && mo <= 12)) return null;
  const dim = mo === 2 && leap(y) ? 29 : DIM[mo - 1];
  if (!(d >= 1 && d <= dim)) return null;
  let hh = 23, mm = 59, ss = 59;
  if (m[4] !== undefined) {
    hh = Number(m[4]); mm = Number(m[5]); ss = Number(m[6]);
    if (hh > 23 || mm > 59 || ss > 59) return null;
  }
  return daysFromCivil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss;
}

/** A CSV cell: quoted when needed and formula-escaped */
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  const t = s.replace(/^'+/, "");
  if (t !== "" && FORMULA.includes(t[0]) && !NUMERIC.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

// ------------------------------------------------------------------------------ networks

/** {v, n (network), mask, p} of an address or CIDR text (host bits masked), or null. Strict: no
 * leading zeros, no zone, no embedded dotted quad. */
function parseNet(item) {
  const [addr, pre] = item.split("/");
  const v4 = !addr.includes(":");
  if ((!v4 && /[.%]/.test(addr)) || (pre !== undefined && !OCTET.test(pre))) return null;
  const p = pre ?? (v4 ? 32 : 128), net = parseNetwork(`${addr}/${p}`);
  return net && { ...net, p: Number(p) };
}

/** str(ip_network), as Python 3.13 writes it */
function netText({ v, n, p }) {
  const addr = v === 4 ? v4str(n) : n >> 32n === 0xffffn ? `::ffff:${v4str(Number(n & 0xffffffffn))}` : v6str(n);
  return `${addr}/${p}`;
}

const inside = (a, b) => a.p >= b.p && inNetwork(a, b);

const bad = (code) => ({ item: null, kind: null, code, broad: false });

/** {item (canonical), kind, code, broad} of one trimmed item. With code `host_bits` the item is
 * the range that was probably meant. */
export function parseItem(item) {
  if (!item) return bad("empty");
  if (cpLen(item) > MAX_ITEM) return bad("too_long");
  let s = lower(item);
  const at = s.indexOf("@");
  if (at === 0) s = s.slice(1);                          // "@contoso.com" means the domain
  else if (at > 0) {
    if (!LOCAL.test(s.slice(0, at)) || !DOMAIN.test(s.slice(at + 1))) return bad("address");
    return { item: s, kind: "address", code: null, broad: false };
  }
  if (IPISH.test(s)) {
    const net = parseNet(s);
    if (net === null) return bad("ip");
    if (net.p < MIN_PREFIX[net.v]) return bad("too_broad");
    const text = netText(net);
    if (parseNet(s.split("/")[0]).n !== net.n) return { item: text, kind: "ip", code: "host_bits", broad: false };
    return { item: text, kind: "ip", code: null, broad: net.p < BROAD_PREFIX[net.v] };
  }
  if (!DOMAIN.test(s) || s.length > 253) return bad("domain");
  if (registrable(s) === s && s.split(".").length === 2 && registrable("x." + s) !== s) return bad("too_broad");   // co.uk
  return { item: s, kind: "domain", code: null, broad: isFreemail(s) };
}

/** A single IP address without its /32 or /128 */
export function display(item) {
  return item.includes(":") ? item.replace(/\/128$/, "") : item.replace(/\/32$/, "");
}

/** Sort key of an entry: (kind, IP version, address, prefix, item) */
function keyOf(e) {
  const k = KINDS.indexOf(e.kind);
  if (e.kind !== "ip") return [k, 0, 0, 0, e.item];
  const n = parseNet(e.item);
  return [k, n.v, n.n, n.p, ""];
}

function utf8Len(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) { n += 4; i++; } else n += 3;
    } else n += 3;
  }
  return n;
}

function hasLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xe000) {
      if (c < 0xdc00 && i + 1 < s.length) {
        const d = s.charCodeAt(i + 1);
        if (d >= 0xdc00 && d < 0xe000) { i++; continue; }
      }
      return true;
    }
  }
  return false;
}

// ------------------------------------------------------------------------------ parsing

class Out {
  constructor(fmt) {
    this.fmt = fmt;
    this.errors = [];
    this.warnings = [];
    this.errorsMore = 0;
    this.warningsMore = 0;
    this.entries = [];
    this.seen = new Set();
    this.lines = 0;
  }

  rec(line, item, code, message, where) {
    const e = { line, item: typeof item === "string" ? clean(item, ITEM_ECHO) || "" : "", code, message: message || MESSAGES[code] };
    if (where !== null && where !== undefined) e.where = where;
    return e;
  }

  error(line, item, code, message = null, where = null) {
    if (this.errors.length < REPORT_MAX) this.errors.push(this.rec(line, item, code, message, where));
    else this.errorsMore++;
  }

  warn(line, item, code, message = null, where = null) {
    if (this.warnings.length < REPORT_MAX) this.warnings.push(this.rec(line, item, code, message, where));
    else this.warningsMore++;
  }

  fatal(code, message = null) {
    this.entries = [];
    this.errors = [this.rec(0, "", code, message, null)];
    this.errorsMore = 0;
    return this;
  }

  /** Validate one entry's fields (raw strings or null) and keep it. */
  entry(line, raw, kind, reason, expires, added, where = null) {
    const text = typeof raw === "string" ? trim(raw) : "";
    const r = parseItem(text);
    if (r.code !== null) {
      this.error(line, text, r.code, r.code === "host_bits" ? `host bits are set: did you mean ${r.item}?` : null, where);
      return;
    }
    if (typeof kind === "string" && trim(kind) && lower(trim(kind)) !== r.kind) { this.error(line, text, "kind", null, where); return; }
    const exp = typeof expires === "string" && trim(expires) ? trim(expires) : null;
    if (exp !== null && expiresEpoch(exp) === null) { this.error(line, exp, "expires", null, where); return; }
    if (this.seen.has(r.item)) { this.warn(line, text, "dup", null, where); return; }
    const full = clean(reason, 2 ** 30);
    if (full === null) this.warn(line, text, "no_reason", null, where);
    else if (cpLen(full) > REASON_MAX) this.warn(line, text, "reason_truncated", null, where);
    let ad = typeof added === "string" && trim(added) ? trim(added) : null;
    if (ad !== null && expiresEpoch(ad) === null) { this.warn(line, ad, "added_ignored", null, where); ad = null; }
    if (r.broad) this.warn(line, text, "broad", null, where);
    this.seen.add(r.item);
    this.entries.push({ item: r.item, kind: r.kind, reason: clean(reason, REASON_MAX) || "", expires: exp, added: ad });
  }

  result() {
    if (this.entries.length > MAX_ENTRIES) this.fatal("too_many");
    return { format: this.fmt, entries: canonical(this.entries), errors: this.errors, errors_more: this.errorsMore,
      warnings: this.warnings, warnings_more: this.warningsMore, lines: this.lines };
  }
}

function splitLines(text) {
  const lines = text.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines.map((x) => (x.endsWith("\r") ? x.slice(0, -1) : x));
}

/** The cells of one CSV record on one line, or null on a quote error */
function csvCells(line) {
  const cells = [];
  let i = 0;
  const n = line.length;
  for (;;) {
    while (i < n && (line[i] === " " || line[i] === "\t")) i++;
    let cell;
    if (i < n && line[i] === '"') {
      i++;
      let buf = "";
      for (;;) {
        if (i >= n) return null;
        const c = line[i];
        if (c === '"') {
          if (i + 1 < n && line[i + 1] === '"') { buf += '"'; i += 2; continue; }
          i++;
          break;
        }
        if (c === "\r" || c === "\n") return null;
        buf += c;
        i++;
      }
      while (i < n && (line[i] === " " || line[i] === "\t")) i++;
      cell = buf;
      if (i < n && line[i] !== ",") return null;
    } else {
      let j = line.indexOf(",", i);
      if (j < 0) j = n;
      cell = line.slice(i, j);
      if (cell.includes('"')) return null;
      i = j;
    }
    cell = trim(cell);
    if (cell[0] === "'") {
      const t = cell.replace(/^'+/, "");
      if (t !== "" && FORMULA.includes(t[0])) cell = cell.slice(1);
    }
    cells.push(cell);
    if (i >= n) return cells;
    i++;
  }
}

function headerIndex(cells) {
  const idx = new Map();
  const unknown = [];
  cells.forEach((c, i) => {
    const k = lower(c);
    if (ITEM_KEYS.includes(k) && !idx.has("item")) idx.set("item", i);
    else if (FIELD_KEYS.includes(k) && !idx.has(k)) idx.set(k, i);
    else unknown.push([i, c]);
  });
  return idx.has("item") ? { idx, unknown } : { idx: null, unknown };
}

function isCsvHeader(line) {
  const cells = csvCells(line);
  return cells !== null && cells.some((c) => ITEM_KEYS.includes(lower(c)));
}

function firstContentLine(lines) {
  for (const x of lines) {
    const t = trim(x);
    if (t && !t.startsWith("#")) return x;
  }
  return null;
}

const tooLong = (line) => line.length > MAX_LINE_BYTES / 4 && utf8Len(line) > MAX_LINE_BYTES;

function parseTxt(lines, out) {
  lines.forEach((raw, i) => {
    const ln = i + 1;
    if (tooLong(raw)) { out.error(ln, "", "too_long", MESSAGES.line_too_long); return; }
    let line = trim(raw);
    if (!line || line.startsWith("#")) return;
    let reason = null;
    for (let k = 1; k < line.length; k++) {
      if (line[k] === "#" && WS.includes(line[k - 1])) {
        reason = line.slice(k + 1);
        line = trim(line.slice(0, k));
        break;
      }
    }
    const toks = line.split(WS_RUN).filter((t) => t !== "");
    const item = toks.length ? toks[0] : "";
    let expires = null, bad = null;
    for (const t of toks.slice(1)) {
      if (lower(t.slice(0, 8)) === "expires=" && expires === null) {
        expires = t.slice(8);
        if (!expires) { bad = t; break; }
      } else { bad = t; break; }
    }
    if (bad !== null) { out.error(ln, bad, "token"); return; }
    out.entry(ln, item, null, reason, expires, null);
  });
}

function parseCsv(lines, out) {
  let header = null;
  for (let i = 0; i < lines.length; i++) {
    const ln = i + 1, raw = lines[i];
    if (tooLong(raw)) { out.error(ln, "", "too_long", MESSAGES.line_too_long); continue; }
    const t = trim(raw);
    if (header === null) {
      if (!t || t.startsWith("#")) continue;
      const cells = csvCells(raw);
      const { idx, unknown } = headerIndex(cells || []);
      if (cells === null || idx === null) {
        out.fatal("header", MESSAGES[raw.includes(";") ? "header_semicolon" : "header"]);
        return;
      }
      for (const [, name] of unknown) out.warn(ln, name, "unknown_column");
      header = { idx, width: cells.length };
      continue;
    }
    if (!t) continue;
    const cells = csvCells(raw);
    if (cells === null) { out.error(ln, t, "quote"); continue; }
    const { idx, width } = header;
    if (cells.length > width) { out.error(ln, t, "columns"); continue; }
    while (cells.length < width) cells.push("");
    const get = (k) => (idx.has(k) ? cells[idx.get(k)] : null);
    out.entry(ln, get("item"), get("kind"), get("reason"), get("expires"), get("added"));
  }
  if (header === null) out.fatal("header");
}

function jsonDepthOk(text) {
  let depth = 0, inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (c === 0x5c) i++;                       // "\\": skip the escaped character
      else if (c === 0x22) inStr = false;
      continue;
    }
    if (c === 0x22) inStr = true;
    else if (c === 0x5b || c === 0x7b) { if (++depth > JSON_MAX_DEPTH) return false; }
    else if (c === 0x5d || c === 0x7d) depth--;
  }
  return true;
}

function parseJsonDoc(text, out) {
  if (!jsonDepthOk(text)) { out.fatal("json", MESSAGES.json_depth); return; }
  let doc;
  try { doc = JSON.parse(text); } catch { out.fatal("json"); return; }
  if (!isObj(doc)) { out.fatal("json", MESSAGES.json_top); return; }
  const keys = Object.keys(doc).sort(cmpStr);
  if (keys.some((k) => FORBIDDEN_KEYS.includes(k))) { out.fatal("forbidden_key"); return; }
  if (!own(doc, "entries")) { out.fatal("version", MESSAGES.version_config); return; }
  if (!(own(doc, "version") && doc.version === 1)) { out.fatal("version"); return; }
  const ents = doc.entries;
  if (!Array.isArray(ents)) { out.fatal("json", MESSAGES.json_entries); return; }
  if (ents.length > MAX_ENTRIES) { out.fatal("too_many"); return; }
  for (const k of keys) if (!JSON_TOP_KEYS.includes(k)) out.warn(0, k, "unknown_key");
  out.lines = ents.length;
  ents.forEach((e, i) => {
    const ln = i + 1, where = `entries[${i}]`;
    if (!isObj(e)) { out.error(ln, "", "entry_type", null, where); return; }
    const ekeys = Object.keys(e).sort(cmpStr);
    if (ekeys.some((k) => FORBIDDEN_KEYS.includes(k))) { out.error(ln, "", "forbidden_key", null, where); return; }
    if (ekeys.some((k) => !(e[k] === null || typeof e[k] === "string"))) { out.error(ln, "", "field_type", null, where); return; }
    const ik = ITEM_KEYS.find((k) => own(e, k)) ?? null;
    for (const k of ekeys) if (!FIELD_KEYS.includes(k) && k !== ik) out.warn(ln, k, "unknown_key", null, where);
    const get = (k) => (k !== null && own(e, k) ? e[k] : null);
    out.entry(ln, get(ik), get("kind"), get("reason"), get("expires"), get("added"), where);
  });
  const dg = own(doc, "digest") ? doc.digest : null;
  if (typeof dg === "string" && dg !== (digest(out.entries) || "")) out.warn(0, "", "digest_mismatch");
}

/** csv, txt or json from the name's extension, else the content */
export function detectFormat(text, name = null) {
  const ext = typeof name === "string" && name.includes(".") ? lower(name.slice(name.lastIndexOf(".") + 1)) : "";
  if (ext === "csv" || ext === "json") return ext;
  if (ext !== "txt" && trim(text).startsWith("{")) return "json";
  const first = firstContentLine(splitLines(text));
  if (first !== null && isCsvHeader(first)) return "csv";
  return "txt";
}

/**
 * Parse and validate an allow-list file (a Uint8Array / ArrayBuffer of
 * its bytes, or text). Returns {format, entries (canonical), errors, errors_more, warnings,
 * warnings_more, lines}; any error means the file must not be applied.
 */
export function parseText(data, fmt = null, name = null) {
  if (fmt !== null && !FORMATS.includes(fmt)) throw new Error(`format must be one of ${FORMATS.join(", ")}`);
  let text;
  if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
    const b = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if (b.length > MAX_BYTES) return new Out(fmt || "txt").fatal("too_large").result();
    try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b); }
    catch { return new Out(fmt || "txt").fatal("encoding").result(); }
  } else if (typeof data === "string") {
    if (hasLoneSurrogate(data)) return new Out(fmt || "txt").fatal("encoding").result();
    if (utf8Len(data) > MAX_BYTES) return new Out(fmt || "txt").fatal("too_large").result();
    text = data;
  } else throw new TypeError("an allow-list is bytes or text");
  if (text.startsWith("\ufeff")) text = text.slice(1);
  const f = fmt || detectFormat(text, name);
  const out = new Out(f);
  if (f === "json") { parseJsonDoc(text, out); return out.result(); }
  const lines = splitLines(text);
  out.lines = lines.length;
  if (lines.length > MAX_LINES) return out.fatal("too_many_lines").result();
  if (f === "csv") parseCsv(lines, out);
  else parseTxt(lines, out);
  return out.result();
}

// ------------------------------------------------------------------------------ the list

/** Entries sorted by (kind, item; IP ranges by address), one per item, as fresh objects */
export function canonical(entries) {
  const seen = new Map();
  for (const e of entries || []) {
    if (!isObj(e)) continue;
    const get = (k) => (own(e, k) ? e[k] ?? null : null);
    const { item, kind, code } = parseItem(typeof get("item") === "string" ? e.item : "");
    if (code === null && !seen.has(item)) seen.set(item, { item, kind, reason: get("reason") || "", expires: get("expires"), added: get("added") });
  }
  return sortedBy([...seen.values()], keyOf);
}

/** sha256 of item, expires and reason of the canonical list; null for an empty one */
export function digest(entries) {
  const c = canonical(entries);
  return c.length ? sha256Str(c.map((e) => `${e.item}\t${e.expires || ""}\t${e.reason}`).join("\n")) : null;
}

/** The list after importing `incoming` into `current`: {entries, diff: {added, changed, removed,
 * unchanged}, errors} */
export function merge(current, incoming, mode = "merge") {
  if (mode !== "merge" && mode !== "replace") throw new Error("mode must be merge or replace");
  const cur = new Map(canonical(current).map((e) => [e.item, e]));
  const inc = canonical(incoming);
  const out = mode === "replace" ? new Map() : new Map(cur);
  const diff = { added: [], changed: [], removed: [], unchanged: [] };
  for (const e of inc) {
    const old = cur.get(e.item);
    const now = { ...e, added: e.added ?? old?.added ?? null };
    if (!old) diff.added.push(now);
    else if (old.reason !== now.reason || old.expires !== now.expires) {
      diff.changed.push({ item: e.item, before: { reason: old.reason, expires: old.expires }, after: { reason: now.reason, expires: now.expires } });
    } else diff.unchanged.push(now);
    out.set(e.item, now);
  }
  if (mode === "replace") diff.removed = [...cur.values()].filter((e) => !out.has(e.item));
  if (out.size > MAX_ENTRIES) {
    return { entries: [...cur.values()], diff, errors: [{ line: 0, item: "", code: "too_many", message: MESSAGES.too_many }] };
  }
  return { entries: canonical(out.values()), diff, errors: [] };
}

/** The canonical file text: csv (CRLF, formula-escaped cells), txt (LF) or json */
export function exportText(entries, fmt) {
  const c = canonical(entries);
  if (fmt === "csv") {
    return ["item,kind,reason,expires", ...c.map((e) => [display(e.item), e.kind, e.reason, e.expires || ""].map(csvCell).join(","))].join("\r\n") + "\r\n";
  }
  if (fmt === "txt") {
    const head = `# exchangeprint allow-list v${ALLOWLIST_VERSION}, ${c.length} entries${c.length ? `, sha256 ${digest(c)}` : ""}`;
    return [head, ...c.map((e) => display(e.item) + (e.expires ? `  expires=${e.expires}` : "") + (e.reason ? `  # ${e.reason}` : ""))].join("\n") + "\n";
  }
  if (fmt === "json") {           // keys in sorted order, as json.dumps(sort_keys=True) writes them
    return JSON.stringify({ digest: digest(c),
      entries: c.map((e) => ({ added: e.added, expires: e.expires, item: display(e.item), kind: e.kind, reason: e.reason })),
      generator: `exchangeprint ${VERSION}`, version: ALLOWLIST_VERSION }, null, 1) + "\n";
  }
  throw new Error(`format must be one of ${FORMATS.join(", ")}`);
}

// ------------------------------------------------------------------------------ matching

const setDefault = (map, key, value) => { if (!map.has(key)) map.set(key, value); return map.get(key); };

/** Finds the entry for a sender: the exact address first, then its domain (an entry covers its
 * subdomains; the longest wins), then the source addresses (longest prefix). null for none. */
export class Matcher {
  constructor(entries) {
    this.exact = new Map();
    this.addresses = new Map();          // sender key -> entry
    this.domains = new Map();
    this.nets = [];
    for (const e of entries) {
      if (e.kind === "address") {
        setDefault(this.exact, e.item, e);
        setDefault(this.addresses, senderKey(e.item), e);
      } else if (e.kind === "domain") setDefault(this.domains, e.item, e);
      else this.nets.push([parseNet(e.item), e]);
    }
    this.nets = sortedBy(this.nets, ([n]) => [-n.p, n.v, n.n]);
  }

  /** The entry for a sender key: own addresses as they are, others with VERP digits folded */
  address(key) { return this.exact.get(key) || this.addresses.get(key) || this.domain(domainOf(key)); }

  domain(dom) {
    while (dom) {
      if (this.domains.has(dom)) return this.domains.get(dom);
      const i = dom.indexOf(".");
      dom = i < 0 ? "" : dom.slice(i + 1);
    }
    return null;
  }

  /** The entry that contains every one of these addresses or ranges; null when there are none, when
   * `count` says that the list was cut, or when messages came without one */
  ips(texts, count = null, noIp = 0) {
    if (!texts.length || noIp || (count !== null && count > texts.length)) return null;
    const nets = texts.map(parseNet);
    return this.nets.find(([net]) => nets.every((n) => n !== null && inside(n, net)))?.[1] ?? null;
  }

  /** The entry for a session entity. Receiving mailboxes (`rcp:`) are never matched. */
  entity(entity, ips = [], nIps = null, noIp = 0) {
    const kind = entity.slice(0, 4), key = entity.slice(4);
    if (kind === "snd:") return this.address(key) || this.ips(ips, nIps, noIp);
    if (kind === "dom:") return this.domain(key) || this.ips(ips, nIps, noIp);
    if (kind === "net:") return this.ips([key]) || this.ips(ips, nIps, noIp);
    return null;
  }
}

// ------------------------------------------------------------------------------ the report

const TABLES = [["senders", "snd:"], ["domains", "dom:"], ["networks", "net:"]];

/** The [table, key] rows that an anomaly counts for: a sender counts for its address, its domain
 * and the networks it used */
export function rollupKeys(a) {
  const kind = a.entity.slice(0, 4), key = a.entity.slice(4);
  if (kind === "dom:") return [["domains", key]];
  if (kind === "net:") return [["networks", key]];
  if (kind !== "snd:") return [];
  const out = [["senders", key]];
  if (!a.own && key !== "<>") out.push(["domains", registrable(domainOf(key))], ...a.features.nets.map((n) => ["networks", n]));
  return out;
}

/** An anomaly or row that the allow-list hides: marked, with no conflict */
export const suppressed = (x) => isObj(x.allowlisted) && !x.allowlisted.conflicts?.length;

/** Report order: allow-listed last, then risk, start, entity */
export const anomalyOrder = (a) => [suppressed(a), -a.analysis.risk_score, a.start, a.entity];
export const rowOrder = (r) => [suppressed(r), -(r.max_risk ?? -1), -r.anomalies, -r.messages, r.key];

function conflictsOf(a, entry, chains) {
  const kinds = new Set(a.signals.filter((s) => s.severity >= 2).map((s) => s.kind));
  const out = new Set(CONFLICT_SIGNALS.filter((k) => kinds.has(k)));
  if (entry.kind !== "ip") {               // the sender is only a claim
    for (const k of CLAIM_SIGNALS) if (kinds.has(k)) out.add(k);
    if (!a.own) for (const s of a.signals) if (s.severity >= 3) out.add(s.kind);
  }
  if (chains.has(a.campaign)) out.add("full_chain");
  return sorted(out);
}

/** Mark the report's anomalies, sender rows and address rows with the active entries, in place. Earlier marks are
 * removed first, so an empty list restores the report as it was. */
export function apply(report, entries) {
  const ips = report.ips ?? [];            // a report of an earlier version has none
  for (const x of [report.anomalies, ips, ...TABLES.map(([t]) => report[t])].flat()) delete x.allowlisted;
  delete report.allowlist;
  const ents = canonical(entries);
  if (ents.length) mark(report, ents);
  const order = (list, key) => sortedBy(list, key).forEach((x, i) => { list[i] = x; });
  order(report.anomalies, anomalyOrder);
  for (const [t] of TABLES) order(report[t], rowOrder);
  order(ips, rowOrder);
  return report;
}

function mark(report, ents) {
  const end = expiresEpoch(report.window?.end);
  const active = ents.filter((e) => e.expires === null || end === null || expiresEpoch(e.expires) >= end);
  const m = new Matcher(active);
  const chains = new Set(report.campaigns.filter((c) => c.kill_chain?.full_chain).map((c) => c.id));
  const hits = new Map(active.map((e) => [e.item, { item: e.item, kind: e.kind, reason: e.reason, expires: e.expires, anomalies: 0, rows: 0 }]));
  const conflicts = new Map();
  const rolled = new Map();                // table + key -> the anomalies the row counts
  const hidden = { anomalies: 0, rows: 0 };
  for (const a of report.anomalies) {
    for (const [table, key] of rollupKeys(a)) setDefault(rolled, `${table} ${key}`, []).push(a);
    const f = a.features;
    const e = m.entity(a.entity, f.source_ips, f.n_ips, f.no_ip);
    if (e === null) continue;
    const why = conflictsOf(a, e, chains);
    a.allowlisted = { item: e.item, conflicts: why };
    hits.get(e.item).anomalies++;
    if (!why.length) hidden.anomalies++;
    for (const w of why) setDefault(conflicts, JSON.stringify([e.item, a.entity, w]), { item: e.item, entity: a.entity, reason: w });
  }
  const markRow = (r, e, found, more = []) => {
    if (e === null) return;
    const why = new Set([...more, ...found.flatMap((a) => conflictsOf(a, e, chains))]);
    r.allowlisted = { item: e.item, conflicts: sorted(why) };
    hits.get(e.item).rows++;
    if (r.anomalies && !why.size) hidden.rows++;
  };
  for (const [table, prefix] of TABLES) {
    for (const r of report[table]) markRow(r, m.entity(prefix + r.key, r.source_ips, r.n_ips, r.no_ip), rolled.get(`${table} ${r.key}`) || []);
  }
  const byId = new Map(report.anomalies.map((a) => [a.session_id, a]));
  for (const r of report.ips ?? []) {      // only an IP entry can vouch for an address
    markRow(r, m.ips([r.key]), r.sessions.map((s) => byId.get(s)).filter(Boolean), r.threat_list ? ["threat_list"] : []);
  }
  report.allowlist = {
    version: ALLOWLIST_VERSION, digest: digest(ents), entries: ents.length, active: active.length, expired: ents.length - active.length,
    hits: [...hits.values()].filter((h) => h.anomalies || h.rows), suppressed: hidden,
    conflicts: sortedBy([...conflicts.values()], (c) => [c.item, c.entity, c.reason]).slice(0, CONFLICTS_MAX) };
}
