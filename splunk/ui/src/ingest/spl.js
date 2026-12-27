// The searches the page runs and the CSV they return. Macro calls only, so a customer repoints the
// app by editing `exchangeprint_index` / `exchangeprint_sourcetype`, never the code.

/** The rows of one time range, ended by a row whose received is "~end". */
export const ROWS_SEARCH = "`exchangeprint_rows`";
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
