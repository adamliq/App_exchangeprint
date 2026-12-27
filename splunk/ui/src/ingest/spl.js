// The searches the page runs and the CSV they return. Macro calls only, so a customer repoints the
// app by editing `exchangeprint_index` / `exchangeprint_sourcetype`, never the code.
import { parseNetwork, v4str, v6str } from "../engine/net.js";

/** The rows of one time range, ended by a row whose received is "~end". */
export const ROWS_SEARCH = "`exchangeprint_rows`";

// ---- the rows of one source address (DESIGN.md 16.7), as target_search in exchangeprint/spl.py

/** Only the normalised texts of parseTargets (engine/target.js) are let into a search */
function networks(cidrs) {
  const nets = Array.from(cidrs, (c) => {
    const net = /^(?:[0-9.]{7,15}\/[0-9]{1,2}|[0-9a-f:]{2,39}\/[0-9]{1,3})$/.test(c) ? parseNetwork(c) : null;
    const text = net && (net.v === 4 ? v4str(net.n) : v6str(net.n));
    if (!net || c !== `${text}/${Number(c.split("/")[1])}`) throw new Error(`not a normalised range: ${c}`);
    return { ...net, text, bits: Number(c.split("/")[1]) };
  });
  if (!nets.length) throw new Error("no range");
  return nets;
}

const any = (words) => (words.length === 1 ? words[0] : `(${words.join(" OR ")})`);
const hex = (n) => n.toString(16);
/** One group of an IPv6 address as a word, with any number of leading zeros */
const groupWord = (g) => any(Array.from({ length: 5 - hex(g).length }, (_, i) => `"${"0".repeat(i)}${hex(g)}"`));

/** What every event of the range holds as indexed terms, or "" when there is no such thing */
function termsOf(net) {
  if (net.v === 4) {
    const octets = net.text.split(".").slice(0, Math.floor(net.bits / 8));
    return `TERM(${octets.join(".")}${octets.length === 4 ? "*)" : ".*)"}`;
  }
  const groups = Array.from({ length: Math.floor(net.bits / 16) }, (_, i) => Number((net.n >> BigInt(16 * (7 - i))) & 0xffffn));
  const words = groups.slice(0, 6).filter(Boolean).map(groupWord);
  if (groups.length === 8 && (groups[6] || groups[7])) {       // these two may be written as a dotted quad
    const quad = v4str(Number(net.n & 0xffffffffn)).split(".").map((x) => `"${x}"`).join(" ");
    words.push(`((${groups.slice(6).filter(Boolean).map(groupWord).join(" ")}) OR (${quad}))`);
  }
  return words.length ? `(${words.join(" ")})` : "";
}

/** A filter on indexed terms that no event of these source addresses fails, or "" */
export function targetTerms(cidrs) {
  const nets = networks(cidrs), terms = [...new Set(nets.map(termsOf))];
  if (terms.includes("")) return "";
  if (nets.some((n) => n.v === 4)) terms.push('"ffff"');       // ::ffff:203.0.113.7, in every spelling
  return `(${terms.join(" OR ")})`;
}

/** The filter on xp_ip. It may let too much pass, never too little: the engine filters again. */
export function targetWhere(cidrs) {
  const nets = networks(cidrs);
  const out = nets.flatMap((n) => [`cidrmatch("${n.text}/${n.bits}", xp_ip)`,
    ...(n.v === 4 ? [`cidrmatch("::ffff:${hex(n.n >>> 16)}:${hex(n.n & 0xffff)}/${96 + n.bits}", xp_ip)`] : [])]);
  if (nets.some((n) => n.v === 6)) out.push('match(xp_ip, ":.*[.]")');      // a dotted quad at the end
  return `where ${out.join(" OR ")}`;
}

/** The rows of these source addresses, ended like ROWS_SEARCH */
export function targetSearch(cidrs) {
  const terms = targetTerms(cidrs);
  return `\`exchangeprint_base\` ${terms && `${terms} `}| \`exchangeprint_source\` | ${targetWhere(cidrs)} | \`exchangeprint_columns\` | \`exchangeprint_end\``;
}

/** Events per hour: columns t (epoch), count, ended by a row whose t is "~end". */
export const CENSUS_SEARCH = '| `exchangeprint_census` | eval t=_time | table t count | append [| makeresults | eval t="~end" | table t]';
export const SENTINEL = "~end";

/** The first `max` cells of one CSV record (quotes undone). */
export function csvCells(record, max = Infinity) {
  const out = [];
  let i = 0;
  while (out.length < max) {
    let cell = "";
    if (record[i] === '"') {
      for (i++; i < record.length; i++) {
        const j = record.indexOf('"', i);
        if (j < 0) { cell += record.slice(i); i = record.length; break; }
        cell += record.slice(i, j);
        i = j + 1;
        if (record[i] !== '"') break;
        cell += '"';
      }
    }
    const j = record.indexOf(",", i);
    cell += j < 0 ? record.slice(i) : record.slice(i, j);
    out.push(cell);
    if (j < 0) break;
    i = j + 1;
  }
  return out;
}

/** Splits CSV text that arrives in pieces into records; a quoted line break stays in its record. */
export class CsvRecords {
  constructor() { this.rest = ""; this.at = 0; this.quoted = false; }

  /** The records completed by this piece of text (without their line ends; blank ones dropped). */
  push(text) {
    const s = this.rest + text;
    const out = [];
    let start = 0;
    for (let i = this.at; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 34) this.quoted = !this.quoted;
      else if (c === 10 && !this.quoted) {
        const end = s.charCodeAt(i - 1) === 13 ? i - 1 : i;
        if (end > start) out.push(s.slice(start, end));
        start = i + 1;
      }
    }
    this.rest = s.slice(start);
    this.at = this.rest.length;
    return out;
  }

  /** The last record when the text did not end with a line break. */
  end() {
    const last = this.rest.replace(/\r$/, "");
    this.rest = ""; this.at = 0;
    return last ? [last] : [];
  }
}

export function csvRecords(text) {
  const r = new CsvRecords();
  return [...r.push(text), ...r.end()];
}

/** Generic CSV text → [{column: value}] (small results only). */
export function csvObjects(text) {
  const [head, ...rows] = csvRecords(text).map((r) => csvCells(r));
  return rows.map((r) => Object.fromEntries((head || []).map((h, k) => [h, r[k] ?? ""])));
}

/** Seconds since 1970 of a Splunk or Exchange time (epoch, ISO, `... GMT`); no zone = UTC; NaN if unreadable. */
export function epochOf(v) {
  const s = String(v ?? "").trim();
  if (/^\d+(\.\d+)?$/.test(s)) return Number(s);
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?\s*(Z|GMT|UTC|[+-]\d{2}:?\d{2})?$/i.exec(s);
  if (!m) return NaN;
  let t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000 + Number(m[7] || 0);
  const z = /^([+-])(\d{2}):?(\d{2})$/.exec(m[8] || "");
  if (z) t -= (z[1] === "-" ? -1 : 1) * (Number(z[2]) * 3600 + Number(z[3]) * 60);
  return t;
}

/** Census CSV → sorted [[hour start, events]], hours without events left out; null when its last row is missing. */
export function parseCensus(text) {
  const hours = new Map(), rows = csvObjects(text);
  if (!rows.some((o) => o.t === SENTINEL)) return null;
  for (const o of rows) {
    const t = Math.floor(epochOf(o.t ?? o._time) / 3600) * 3600;
    const n = Number(o.count);
    if (Number.isFinite(t) && n > 0) hours.set(t, (hours.get(t) || 0) + n);
  }
  return [...hours].sort((a, b) => a[0] - b[0]);
}
