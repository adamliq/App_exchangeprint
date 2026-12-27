// Formatters. Pure functions (test/format.test.mjs); every one returns an en dash for a value that
// is not usable, since an imported report can hold anything.
export const DASH = "\u2013";
const bad = (n) => n === null || n === undefined || n === "" || (typeof n === "number" && Number.isNaN(n));

export const fmtNum = (n, d = 0) => (bad(n) ? DASH : Number(n).toLocaleString("en-US", { maximumFractionDigits: d, minimumFractionDigits: d }));
export const fmtScore = (s) => (bad(s) || !Number.isFinite(Number(s)) ? DASH : Number(s).toFixed(3));
export const fmtPct = (x, d = 0) => (bad(x) || !Number.isFinite(Number(x)) ? DASH : `${(100 * x).toFixed(d)}%`);
/** a / b as a percentage; a dash when there is nothing to divide by (never a misleading 0%). */
export const fmtShare = (a, b) => (Number(b) > 0 ? fmtPct((Number(a) || 0) / Number(b)) : DASH);

/** Epoch seconds of an epoch or ISO value, else null. ISO without a zone is read as UTC. */
export function epochOf(t) {
  if (typeof t === "number") return Number.isFinite(t) ? t : null;
  if (typeof t !== "string" || !t) return null;
  const v = Date.parse(/[zZ]$|[+-]\d\d:?\d\d$/.test(t) || !t.includes("T") ? t : `${t}Z`);
  return Number.isFinite(v) ? v / 1000 : null;
}
const dateOf = (t) => {
  const s = epochOf(t);
  if (s === null || (typeof t === "number" && s === 0)) return null;
  const d = new Date(s * 1000);
  return Number.isFinite(d.getTime()) ? d : null;
};
/** UTC "YYYY-MM-DD HH:MM:SSZ" from epoch seconds or ISO text. */
export const fmtTime = (t) => { const d = dateOf(t); return d ? `${d.toISOString().replace("T", " ").slice(0, 19)}Z` : DASH; };
export const fmtMinute = (t) => { const d = dateOf(t); return d ? `${d.toISOString().replace("T", " ").slice(0, 16)}Z` : DASH; };
export const fmtDay = (t) => { const d = dateOf(t); return d ? d.toISOString().slice(0, 10) : DASH; };

export function fmtBytes(b) {
  if (bad(b)) return DASH;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  b = Number(b);
  while (Math.abs(b) >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(Math.abs(b) >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
/** 45s, 12m, 3.5h, 2.0d */
export function fmtDur(s) {
  if (bad(s)) return DASH;
  s = Math.abs(Number(s));
  return s < 120 ? `${Math.round(s)}s` : s < 7200 ? `${Math.round(s / 60)}m` : s < 172800 ? `${(s / 3600).toFixed(1)}h` : `${(s / 86400).toFixed(1)}d`;
}
/** What the engine's tune result means: {suggested, limited, percentiles, queries}. */
export function tuneNote(r) {
  const low = r?.percentiles?.["p0.1"];
  const seen = low === undefined ? "" : `One baseline session in a thousand scores below ${fmtScore(low)}${r.queries ? ` (${plural(r.queries, "session")} compared)` : ""}. `;
  return seen + (r?.limited ? `The suggestion is held at ${fmtScore(r.suggested)}, the ${low === undefined || low - 0.02 < r.suggested ? "lowest" : "highest"} value this check gives, so it does not describe your own mail.`
    : "The suggestion is just below that.");
}
/** Offset from the start of a chain: "+0s", "+6m", "+1.2h". */
export const fmtOffset = (s) => (bad(s) ? DASH : `+${fmtDur(s)}`);
/** "1 session", "3 sessions", "1 entity", "2 entities". */
export const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${Number(n) === 1 ? one : many}`;

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** The label of bucket i of a series: "13:00" (hour; "Dec 14 00:00" at midnight or when long) or "Dec 14" (day). */
export function bucketLabel(unit, t0, i, long = false) {
  const d = new Date(((epochOf(t0) ?? NaN) + i * (unit === "hour" ? 3600 : 86400)) * 1000);
  if (!Number.isFinite(d.getTime())) return String(i);
  const day = `${MON[d.getUTCMonth()]} ${d.getUTCDate()}`;
  if (unit !== "hour") return day;
  const hh = `${String(d.getUTCHours()).padStart(2, "0")}:00`;
  return long || d.getUTCHours() === 0 ? `${day} ${hh}` : hh;
}
