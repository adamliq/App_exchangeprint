// parser.py in the browser: message trace records -> rows, one per recipient of a message.
//
// Reads both shapes the Splunk add-on writes, Splunk exports of them and CSV. Bad data never throws:
// it is counted by reason in `stats` (a plain object, one number per STAT_KEYS name).
//
// Row: {key, recipient, ts, status, sender, sender_key, bounce, srs, via_addr, tpl, subject, lures [],
// reply, forward, size, ip, to_ip, mid, org}; the fields are explained in parser.py. It keeps the
// redacted subject, the template and the lures, never the raw text.
import { SRS, cached, normAddr, normIp, senderKey } from "./config.js";
import { tokenHash } from "./hash.js";
import { loads } from "./jsonio.js";
import { CONFUSABLES, DIGIT_ZEROS, INVISIBLE, LOOKS_LIKE_I, LURES } from "./lexicons.js";
import { PyFloat } from "./pyjson.js";
import { cmpStr, cpLen, cpSlice, isAscii, pyLstrip, rstripChars } from "./pystr.js";
import { Sieve } from "./target.js";

export const STATUSES = ["delivered", "failed", "spam", "quarantined", "expanded", "resolved", "pending",
  "getting_status", "none", "recalled", "other"];
export const OK = new Set(["delivered"]);
export const BLOCKED = new Set(["spam", "quarantined"]);
export const FAILED = new Set(["failed"]);
export const TRANSIENT = new Set(["pending", "getting_status"]);
export const STRUCTURAL = new Set(["expanded", "resolved", "none"]);

const STATUS = new Map(Object.entries({ delivered: "delivered", failed: "failed", filteredasspam: "spam",
  quarantined: "quarantined", expanded: "expanded", resolved: "resolved", pending: "pending",
  gettingstatus: "getting_status", recalled: "recalled", none: "none" }));
const finality = (status) => (status === "getting_status" ? 0 : status === "pending" ? 1 : 2);

export const STAT_KEYS = ["records", "rows", "bad_json", "bad_record", "truncated", "no_time", "bad_time",
  "no_recipient", "duplicates", "status_upgraded", "unknown_status"];
const count = (stats, key, n = 1) => { stats[key] = (stats[key] ?? 0) + n; };

/** Total order of the rows of one (message, recipient): decides ties (Row.order). */
export function compareRows(a, b) {
  return a.ts - b.ts || cmpStr(a.status, b.status) || cmpStr(a.sender, b.sender)
    || cmpStr(a.via_addr, b.via_addr) || cmpStr(a.tpl, b.tpl) || cmpStr(a.subject, b.subject)
    || a.reply - b.reply || a.forward - b.forward || a.size - b.size || cmpStr(a.ip, b.ip)
    || cmpStr(a.to_ip, b.to_ip) || cmpStr(a.mid, b.mid) || cmpStr(a.org, b.org);
}

// ------------------------------------------------------------------------------ subjects

const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
const HIDDEN = new RegExp(`[${INVISIBLE}]`, "gu");
const DIGITS = new Map(DIGIT_ZEROS.flatMap((z) => Array.from({ length: 10 }, (_, i) => [String.fromCodePoint(z + i), String(i)])));
const OTHER_DIGIT = new RegExp(`[${[...DIGITS.keys()].join("")}]`, "gu");
const PREFIX = new RegExp("^(?: *(?:(re|aw|sv|automatic reply|automatische antwort|auto(?:-| )?reply|out of office"
  + "|accepted|declined|tentative)|(fwd?|wg|tr))(?:\\[[0-9]{1,3}\\])? *: *| *\\[external\\] *)");
const ADDRESS = /[^@]@[^@]/, LINK = /:\/\/|[a-z0-9-]\.[a-z]{2,}/, DIGIT = /[0-9]/;
// ASCII punctuation and blanks, then the Latin-1, general and CJK punctuation that subjects use
const PUNCT = new RegExp("[\\u0000-\\u002f\\u003a-\\u0040\\u005b-\\u0060\\u007b-\\u00a9\\u00ab-\\u00b1\\u00b4"
  + "\\u00b6-\\u00b8\\u00bb\\u00bf\\u00d7\\u00f7\\u2010-\\u2027\\u2030-\\u205e\\u3000-\\u3003\\u3008-\\u3011]+", "g");
const MAX_SUBJECT = 512;           // characters looked at
const MAX_TEMPLATE = 80;
const MAX_REDACTED = 120;

/** Control characters become blanks; NFKC; invisible characters and direction marks vanish (after
 * NFKC, which makes some); digits of every script become 0-9. */
function clean(s) {
  s = cpSlice(s, 0, MAX_SUBJECT).replace(CONTROL, " ");
  if (isAscii(s)) return s;
  return s.normalize("NFKC").replace(HIDDEN, "").normalize("NFKC").replace(OTHER_DIGIT, (c) => DIGITS.get(c));
}

/** [rest, reply, forward] of a cleaned, lower-case subject. */
function stripPrefixes(s) {
  let reply = false, forward = false;
  for (let m = PREFIX.exec(s); m; m = PREFIX.exec(s)) {
    reply ||= m[1] !== undefined;
    forward ||= m[2] !== undefined;
    s = s.slice(m[0].length);
  }
  return [s, reply, forward];
}

/** The template of a cleaned, lower-case subject without its reply prefixes. */
function template(s) {
  const out = [];
  for (const tok of s.split(" ")) {
    const words = ADDRESS.test(tok) ? ["@"] : LINK.test(tok) ? ["~"] : DIGIT.test(tok) ? ["#"]
      : tok.replace(PUNCT, " ").split(" ");
    for (const w of words) if (w && !(w === "#" && out[out.length - 1] === "#")) out.push(w);
  }
  return rstripChars(cpSlice(out.join(" "), 0, MAX_TEMPLATE), " ");
}

/** Lower-case words of a cleaned subject, one blank between and around them. */
export const subjectWords = (s) => ` ${s.replace(PUNCT, " ").split(" ").filter(Boolean).join(" ")} `;

const LURE_PHRASES = Object.keys(LURES).sort(cmpStr).map((k) => [k, LURES[k].map((p) => ` ${p} `)]);
const LATIN = /[a-z]/;
const LETTERS = new Map(Object.entries(CONFUSABLES).filter(([c]) => c.codePointAt(0) > 127));
for (const c of LOOKS_LIKE_I) LETTERS.set(c, "i");

/** A word that mixes Latin letters with look-alikes of other scripts, in Latin letters. */
const unmask = (word) => (isAscii(word) || !LATIN.test(word) ? word
  : Array.from(word, (c) => LETTERS.get(c) ?? c).join(""));

function luresOf(words) {
  if (!isAscii(words)) words += words.split(" ").map(unmask).join(" ");
  return LURE_PHRASES.filter(([, phrases]) => phrases.some((p) => words.includes(p))).map(([k]) => k);
}

/** The displayable form of a cleaned subject (case kept). */
function redact(s) {
  const out = s.split(" ").filter(Boolean).map((tok) => (ADDRESS.test(tok) ? "@"
    : cpLen(tok) >= 20 ? "\u2026" : tok.replace(/[0-9]{4,}/g, "#")));
  return rstripChars(cpSlice(out.join(" "), 0, MAX_REDACTED), " ");
}

const hex8 = (s) => tokenHash(s).toString(16).padStart(8, "0");
/** Stand-in for a template that must not be shown: '~h<16 hex>w<words>'. */
const hashed = (tpl) => (tpl ? `~h${hex8(tpl)}${hex8("+" + tpl)}w${tpl.split(" ").length}` : "");

/** Number of words of a template, hashed or not. */
export function tplWords(tpl) {
  if (tpl.startsWith("~h") && tpl.includes("w")) return Number(tpl.slice(tpl.lastIndexOf("w") + 1));
  return tpl ? tpl.split(" ").length : 0;
}

function subjectOf(raw, mode) {
  const s = clean(raw);
  const [low, reply, forward] = stripPrefixes(s.toLowerCase());
  const tpl = template(low), hide = mode === "none";
  return { tpl: hide ? hashed(tpl) : tpl, redacted: hide ? "" : redact(s), lures: luresOf(subjectWords(low)),
    reply, forward };
}
const readShown = cached((raw) => subjectOf(raw, "redacted")), readHidden = cached((raw) => subjectOf(raw, "none"));

/** Everything the engine keeps of a subject: {tpl, redacted, lures, reply, forward}. mode 'none'
 * blanks the text and hashes the template. */
export const readSubject = (raw, mode = "redacted") => (mode === "none" ? readHidden : readShown)(raw);
export const subjectTemplate = (s) => readSubject(s).tpl;
export const lures = (s) => [...readSubject(s).lures];
export const redactSubject = (s) => readSubject(s).redacted;

// ------------------------------------------------------------------------------- senders

const BOUNCE = /^(?:postmaster|mailer-daemon|microsoftexchange[0-9a-f]{8,})(@.*)?$/;
const BATV = /^(?:prvs=[0-9a-z]+=|btv1==[^=@]+==)([^@]+@.+)$/;
const SRS_EXCHANGE = /^([^@]*)\+srs=[^=@]+=[^=@]+=([^=@]+)=([^@]+)@(.+)$/;
const SRS0 = /^srs0[=+-][^=@]+=[^=@]+=([^=@]+)=([^@]+)@(.+)$/;
const SRS1 = /^srs1[=+-][^=@]+=[^=@]+=[=+-][^=@]+=[^=@]+=([^=@]+)=([^@]+)@(.+)$/;
const SRS_BOUNCE = /^[^@]*\+srs=[^=@]+=[^=@]+@(.+)$/;

/** [sender, bounce, srs, forwarding mailbox] of a claimed envelope sender. The original sender in
 * an SRS address is only a claim of the domain that forwards, so that domain stays the sender's:
 * 'srs=<original domain>=<user>@<forwarder>'. */
export const readSender = cached((raw) => {
  let s = normAddr(raw);
  let m = BATV.exec(s);
  if (m) s = m[1];
  if ((m = SRS_EXCHANGE.exec(s))) {
    const [, who, dom, user, via] = m;
    return [`${SRS}${dom}=${user}@${via}`, false, true, who && who !== "bouncesetr" ? `${who}@${via}` : ""];
  }
  if ((m = SRS0.exec(s) ?? SRS1.exec(s))) return [`${SRS}${m[1]}=${m[2]}@${m[3]}`, false, true, ""];
  if ((m = SRS_BOUNCE.exec(s))) return [`bounces@${m[1]}`, true, true, ""];
  if ((m = BOUNCE.exec(s))) return [m[1] ? s : "", true, false, ""];
  return [s, !s, false, ""];
});

// -------------------------------------------------------------------------------- values

const LONE_SURROGATE = /[\ud800-\udfff]/gu;
const BLANKS = " \t\r\n";
const isFloat = (v) => v instanceof PyFloat || (typeof v === "number" && !Number.isInteger(v));

/** Text of a field, '' when missing. A Splunk multi-value (a list, or lines in CSV) is one value
 * extracted twice: the first is taken. */
function str(v) {
  if (Array.isArray(v)) v = v.length ? v[0] : "";
  if (typeof v !== "string") {
    if (typeof v === "bigint") return String(v);
    return typeof v === "number" && Number.isInteger(v) ? String(v) : "";
  }
  let a = 0, b = v.length;
  while (a < b && BLANKS.includes(v[a])) a++;
  while (b > a && BLANKS.includes(v[b - 1])) b--;
  if (a || b < v.length) v = v.slice(a, b);
  const line = v.indexOf("\n");
  if (line >= 0) v = rstripChars(v.slice(0, line), BLANKS);
  if (v.length <= 4) {
    const low = v.toLowerCase();
    if (low === "" || low === "-" || low === "null" || low === "none") return "";
  }
  return isAscii(v) ? v : v.replace(LONE_SURROGATE, "\ufffd");
}

const INT = /^([0-9]{1,15})(?:\.[0-9]*)?$/;
/** A size in bytes; 0 when missing or unreadable. */
function int(v) {
  if (v instanceof PyFloat) v = v.v;
  if (typeof v === "number") return v > 0 && v < 1e15 ? Math.trunc(v) : 0;
  const m = INT.exec(str(v));
  return m ? Number(m[1]) : 0;
}

const ISO = new RegExp("^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})"
  + "(?:\\.([0-9]*))? ?(?:(Z|z|UTC|GMT)|([+-])([0-9]{2}):?([0-9]{2}))?$");
const EPOCH = /^([0-9]{9,10})(?:\.([0-9]*))?$/;
const DIM = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** Days since 1970-01-01 (Howard Hinnant's algorithm). */
function daysFromCivil(y, m, d) {
  if (m <= 2) y--;
  const era = Math.floor(y / 400), yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  return era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
}

/** ISO 8601 with any number of fractional digits (six are used), 'Z', an offset or nothing (UTC),
 * or epoch seconds -> epoch seconds from whole microseconds. null when it is not a time after
 * 1970. */
export function parseTime(s) {
  let secs, frac;
  let m = ISO.exec(s);
  if (m) {
    const y = +m[1], mo = +m[2], d = +m[3], hh = +m[4], mi = +m[5], ss = +m[6];
    if (mo < 1 || mo > 12 || hh > 23 || mi > 59 || ss > 59) return null;
    const leap = mo === 2 && y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
    if (d < 1 || d > DIM[mo] + leap) return null;
    secs = daysFromCivil(y, mo, d) * 86400 + hh * 3600 + mi * 60 + ss;
    if (m[9]) {
      const off = +m[10] * 3600 + +m[11] * 60;
      secs += m[9] === "-" ? off : -off;
    }
    frac = m[7] ?? "";
  } else {
    m = EPOCH.exec(s);
    if (!m) return null;
    secs = +m[1];
    frac = m[2] ?? "";
  }
  if (secs <= 0) return null;
  const micros = (frac + "000000").slice(0, 6);
  // the decimal text is the exact quotient, and reading it rounds once, as Python's division does
  return secs < 9e9 ? (secs * 1e6 + +micros) / 1e6 : Number(`${secs}.${micros}`);
}

// ------------------------------------------------------------------------------- records

// field -> accepted keys, lower case, in order of preference
export const ALIASES = {
  org: ["organization", "org"],
  mid: ["messageid", "message_id"],
  tid: ["messagetraceid", "traceid", "internal_message_id", "id"],
  time: ["received", "receiveddatetime"],
  time2: ["_time", "time"],
  sender: ["senderaddress", "sender", "src_user"],
  recipient: ["recipientaddress", "recipient"],
  subject: ["subject"],
  status: ["status"],
  fromip: ["fromip", "src"],
  toip: ["toip", "dest"],
  size: ["size"],
};
const FIELDS = Object.keys(ALIASES);
export const SENTINEL = "~end";     // last row of the Splunk app's own CSV exports

const PLANS = new Map();
/** For each field, the keys of this record shape that may hold it, best first. */
function planOf(rec) {
  const keys = Object.keys(rec), shape = keys.join("\n");
  let plan = PLANS.get(shape);
  if (!plan) {
    const low = new Map();
    for (const k of keys) if (!low.has(k.toLowerCase())) low.set(k.toLowerCase(), k);
    plan = Object.fromEntries(FIELDS.map((f) => [f, ALIASES[f].filter((a) => low.has(a)).map((a) => low.get(a))]));
    if (PLANS.size >= 4096) PLANS.clear();
    PLANS.set(shape, plan);
  }
  return plan;
}

const isDict = (x) => x !== null && typeof x === "object" && !Array.isArray(x) && !(x instanceof PyFloat);
const own = (d, k) => (Object.hasOwn(d, k) ? d[k] : undefined);

/** The trace record inside a Splunk export: {"result": {...}} and a JSON `_raw`; null for none. */
function unwrap(rec) {
  if (isDict(rec) && isDict(own(rec, "result"))) rec = rec.result;
  if (!isDict(rec)) return null;
  const raw = own(rec, "_raw");
  if (typeof raw === "string" && pyLstrip(raw)[0] === "{") {
    const plan = planOf(rec);
    if (!(plan.time.length && plan.recipient.length)) {
      let inner;
      try { inner = loads(raw); } catch { return rec; }
      if (isDict(inner)) return Object.hasOwn(rec, "_time") ? { _time: rec._time, ...inner } : inner;
    }
  }
  return rec;
}

/** The message of a record: its trace id, or what stands in for one */
const keyOf = (tid, mid, who, ts) => cpSlice(str(tid).toLowerCase(), 0, 64) || `${mid}|${who}|${Math.floor(ts * 1e6 + 0.5)}`;

/** One record -> Row, or null with the reason counted in `stats`. Never throws. `sieve` (target.js):
 * the records it does not take are counted there alone. */
export function parseRecord(rec, cfg, stats, sieve = null) {
  rec = unwrap(rec);
  if (rec === null) { count(stats, "records"); count(stats, "bad_record"); return null; }
  const plan = planOf(rec);
  const val = (field) => {
    let v = "";
    for (const name of plan[field]) {
      v = rec[name];
      if (isFloat(v) || str(v)) break;
    }
    return v;
  };
  const time = str(val("time"));
  if (time === SENTINEL) return null;
  if (!plan.time.length && !plan.recipient.length) { count(stats, "records"); count(stats, "bad_record"); return null; }
  let ts = parseTime(time);
  if (ts === null) {
    const v = val("time2");
    ts = parseTime(isFloat(v) ? String(Number(v)) : str(v));
  }
  const ip = normIp(str(val("fromip")));
  if (sieve && !sieve.takes(ts, ip, () => keyOf(val("tid"), cpSlice(str(val("mid")), 0, 320), readSender(str(val("sender")))[0], ts))) return null;
  count(stats, "records");
  if (ts === null) { count(stats, "no_time"); return null; }
  const rcpt = normAddr(str(val("recipient")));
  if (!rcpt) { count(stats, "no_recipient"); return null; }
  let status = STATUS.get(str(val("status")).toLowerCase().replaceAll("_", "").replaceAll(" ", "") || "none");
  if (!status) { count(stats, "unknown_status"); status = "other"; }
  const [who, bounce, srs, viaAddr] = readSender(str(val("sender")));
  const sub = readSubject(str(val("subject")), cfg.subject_mode);
  const mid = cpSlice(str(val("mid")), 0, 320);
  return { key: keyOf(val("tid"), mid, who, ts),
    recipient: rcpt, ts, status, sender: who, sender_key: senderKey(who), bounce, srs, via_addr: viaAddr,
    tpl: sub.tpl, subject: sub.redacted, lures: sub.lures, reply: sub.reply, forward: sub.forward,
    size: int(val("size")), ip, to_ip: normIp(str(val("toip"))), mid,
    org: cpSlice(str(val("org")).toLowerCase(), 0, 255) };
}

// --------------------------------------------------------------------------------- input

const CONTAINERS = ["value", "records", "results"];
const MAX_NESTING = 8;

/** Records of a parsed JSON value: a list, {"value": [...]}, {"records": [...]}, {"results": [...]}
 * or one record. Lists nested deeper than MAX_NESTING are no export. */
function* unpack(obj, stats, depth = 0) {
  let list = Array.isArray(obj) ? obj : null;
  if (isDict(obj)) {
    const k = CONTAINERS.find((c) => Array.isArray(own(obj, c)));
    if (k) list = obj[k];
  }
  if (!list) yield obj;
  else if (depth >= MAX_NESTING) count(stats, "bad_json");
  else for (const x of list) yield* unpack(x, stats, depth + 1);
}

function* jsonOrBad(text, stats) {
  let obj;
  try { obj = loads(text); } catch { count(stats, "bad_json"); return; }
  yield* unpack(obj, stats);
}

const BLANK = /^[ \t\n\r\x0b\f]*$/;             // what bytes.strip() removes in Python
const trimmed = (s) => s.replace(/^[ \t\n\r\x0b\f]+|[ \t\n\r\x0b\f]+$/g, "");

/** Records of one text: a JSON array, NDJSON, a JSON document or CSV, told apart by the first
 * character that is not blank. */
export function* iterRecords(text, stats) {
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const first = /[^ \t\n\r\x0b\f]/.exec(text)?.[0];
  if (first === "[") yield* arrayRecords(text, stats);
  else if (first === "{") yield* lineRecords(text, stats);
  else if (first) yield* csvRecords(text);
}

function* arrayRecords(text, stats) {
  let whole = null;
  try { whole = loads(text); } catch { /* element by element, to keep the good ones */ }
  if (whole) { for (const x of whole) yield* unpack(x, stats); return; }
  for (const el of elements(text)) {
    if (el === null) count(stats, "truncated"); else yield* jsonOrBad(el, stats);
  }
}

/** The text of each element of a top-level JSON array; then null when the array has no end. */
function* elements(text) {
  let depth = 0, start = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) {                                       // a string: go to its end
      for (i++; i < text.length && text.charCodeAt(i) !== 0x22; i++) if (text.charCodeAt(i) === 0x5c) i++;
    } else if (c === 0x5b || c === 0x7b) {
      if (++depth === 1) start = i + 1;
    } else if (c === 0x5d || c === 0x7d || c === 0x2c && depth === 1) {
      if (c !== 0x2c) depth--;
      if (depth > 1 || depth === 1 && c !== 0x2c) continue;
      const el = trimmed(text.slice(start, i));
      if (el) yield el;
      if (!depth) return;
      start = i + 1;
    }
  }
  yield null;
}

/** NDJSON; when its first line is not a complete value, the text is one JSON document. */
function* lineRecords(text, stats) {
  let at = 0;
  const next = () => {                                      // the next line that is not blank, or ""
    while (at < text.length) {
      const i = text.indexOf("\n", at), end = i < 0 ? text.length : i + 1;
      const line = text.slice(at, end);
      at = end;
      if (!BLANK.test(line)) return line;
    }
    return "";
  };
  const line = next();
  let obj;
  try { obj = loads(line); } catch {
    const from = at, rest = next();
    if (trimmed(rest)[0] !== "{" || /[[{,:]$/.test(trimmed(line))) {           // it goes on
      yield* jsonOrBad(line + text.slice(from), stats);
      return;
    }
    count(stats, "bad_json");
    yield* jsonOrBad(rest, stats);
    obj = null;
  }
  if (obj !== null) yield* unpack(obj, stats);
  for (let l = next(); l; l = next()) yield* jsonOrBad(l, stats);
}

/** csv.reader (excel dialect, not strict) over the text: arrays of cells, [] for a blank line. */
export function* csvRows(text) {
  const n = text.length;
  let i = 0;
  while (i < n) {
    const row = [];
    let cell = "", open = true;
    if (text[i] === "\n" || text[i] === "\r") open = false;       // a blank line
    while (open) {
      cell = "";
      if (text[i] === '"') {
        for (i++;;) {                                             // quoted: up to a lone quote
          const q = text.indexOf('"', i);
          if (q < 0) { cell += text.slice(i); i = n; break; }
          cell += text.slice(i, q);
          i = q + 1;
          if (text[i] !== '"') break;
          cell += '"';
          i++;
        }
      }
      let j = i;                                                  // plain: up to a comma or the line end
      while (j < n) {
        const c = text.charCodeAt(j);
        if (c === 0x2c || c === 0x0a || c === 0x0d) break;
        j++;
      }
      row.push(cell + text.slice(i, j));
      open = text[j] === ",";
      i = open ? j + 1 : j;
    }
    if (text[i] === "\r") i++;
    if (text[i] === "\n") i++;
    yield row;
  }
}

/** Records of a CSV text with a header row (csv.DictReader). Cells that are missing are null. */
function* csvRecords(text) {
  let names = null;
  for (const row of csvRows(text.replaceAll("\0", ""))) {
    if (!names) { names = row; continue; }
    if (!row.length) continue;
    const rec = {};
    for (let i = 0; i < names.length; i++) {
      if (names[i] === "__proto__") continue;               // no field has this name
      rec[names[i]] = i < row.length ? row[i] : null;
    }
    yield rec;
  }
}

/** One row per (message, recipient): the most final status wins, then the smaller row. The result
 * is sorted by (time, key, recipient), whatever the input order. `sparse`: the mail of one address,
 * where a few rows after a long silence are no wrong dates. */
export function dedupe(rows, stats, sparse = false) {
  const best = new Map(), lowest = new Map();               // lowest: keys seen in a transient status
  let n = 0;
  for (const r of rows) {
    n++;
    const k = `${r.key}\n${r.recipient}`, f = finality(r.status);
    if (f < 2) lowest.set(k, Math.min(f, lowest.get(k) ?? 2));
    const old = best.get(k);
    if (!old) { best.set(k, r); continue; }
    const fo = finality(old.status);
    if (f > fo || f === fo && compareRows(r, old) < 0) best.set(k, r);
  }
  count(stats, "duplicates", n - best.size);
  let upgraded = 0;
  for (const [k, f] of lowest) upgraded += finality(best.get(k).status) > f;
  count(stats, "status_upgraded", upgraded);
  const out = inTime([...best.values()]
    .sort((a, b) => a.ts - b.ts || cmpStr(a.key, b.key) || cmpStr(a.recipient, b.recipient)), (r) => r.ts, sparse);
  count(stats, "bad_time", best.size - out.length);
  count(stats, "rows", out.length);
  for (const k of STAT_KEYS) stats[k] ??= 0;
  return out;
}

const STRAY_DAYS = 400, STRAY_GAP = 7 * 86400, STRAY_SHARE = 0.01;

/** `rows` (in order of their time at(row)) without wrong dates, judged without a clock: one row dated years ahead
 * would make the whole baseline look out of date. Dropped are rows more than STRAY_DAYS from the
 * middle row and, unless `sparse`, groups of under STRAY_SHARE of the rows with STRAY_GAP of silence
 * around them. */
function inTime(rows, at, sparse = false) {
  if (!rows.length) return rows;
  const middle = at(rows[Math.floor(rows.length / 2)]);
  rows = rows.filter((r) => Math.abs(at(r) - middle) <= STRAY_DAYS * 86400);
  if (sparse) return rows;
  const groups = [[rows[0]]];
  for (let i = 1; i < rows.length; i++) {
    if (at(rows[i]) - at(rows[i - 1]) >= STRAY_GAP) groups.push([]);
    groups[groups.length - 1].push(rows[i]);
  }
  return groups.length === 1 ? rows : groups.filter((g) => g.length >= STRAY_SHARE * rows.length).flat();
}

function* rowsOf(docs, cfg, stats, sieve) {
  for (const text of docs) {
    // Python encodes the text on the way: a lone surrogate becomes '?'
    for (const rec of iterRecords(isWellFormed(text) ? text : text.replace(LONE_SURROGATE, "?"), stats)) {
      const r = parseRecord(rec, cfg, stats, sieve);
      if (r) yield r;
    }
  }
}
const isWellFormed = (s) => (s.isWellFormed ? s.isWellFormed() : !LONE.test(s));
const LONE = /[\ud800-\udfff]/u;

/** De-duplicated, sorted rows of one text, or of several complete documents; with a Target only its
 * rows, the others counted as `target_*`. */
export function rowsFromText(text, cfg, stats = {}, target = null) {
  const sieve = target && new Sieve(target);
  const rows = dedupe(rowsOf(typeof text === "string" ? [text] : text, cfg, stats, sieve), stats, !!target);
  sieve?.count(rows, stats, inTime);
  return rows;
}
