// Targeted runs on the page (DESIGN.md 16): checks what was typed into "Analyse one IP", and reads
// report.target. A report can come from a file, so nothing in the block is taken for granted.
import { parseTargets, splitItems } from "../../engine/target.js";
import { targetTerms } from "../../ingest/spl.js";
import { TARGET_ERROR } from "../labels.js";
import { epochOf, fmtMinute } from "../format.js";

const DAY = 86400;
const obj = (x) => (x && typeof x === "object" && !Array.isArray(x) ? x : null);
const words = (x) => (Array.isArray(x) ? x.filter((k) => typeof k === "string") : []);
const count = (x) => (Number.isFinite(x) ? x : null);

/** "203.0.113.7/32" → "203.0.113.7"; a range keeps its length */
export const bare = (cidr) => cidr.replace(/^([0-9.]+)\/32$|^([0-9a-f:]+)\/128$/, "$1$2");
export const namesOf = (cidrs) => cidrs.map(bare).join(", ");

/** The text of the field: {ok, cidrs, messages: [text], slow: the index cannot find it, so Splunk reads all mail} */
export function checkTarget(text) {
  const { cidrs, errors } = parseTargets(splitItems(String(text ?? "")));
  const messages = errors.map((e) => (e.item && e.code !== "too_many" ? `${e.item}: ${TARGET_ERROR[e.code]}` : TARGET_ERROR[e.code]));
  return { ok: !errors.length, cidrs, messages, slow: !errors.length && targetTerms(cidrs) === "" };
}

/** What a search for addresses (checkSearch) can be analysed as: {text} for the field, {why} it cannot, or null */
export function targetOfSearch(q) {
  const value = !q?.ok ? null : q.kind === "ip" ? q.value : q.kind === "entity" && /^(ip|net):/.test(q.value) ? q.value.replace(/^(ip|net):/, "") : null;
  if (!value) return null;
  const c = checkTarget(value);
  return c.ok ? { text: namesOf(c.cidrs) } : { why: c.messages[0] };
}
/** The window of a run in whole UTC days: [from, to], from null when unknown; or null. A window that was asked for ends before its end, any other with its last message. */
function openWindow(model) {
  const w = model?.target?.window || model?.r.window, from = epochOf(w?.start), end = epochOf(w?.end);
  return end === null ? null : [from === null ? null : Math.floor(from / DAY) * DAY, Math.ceil((end + (model.target?.asked ? 0 : 1)) / DAY) * DAY];
}
/** The window to analyse an address of the open run in, never shorter than that of the run: the month up to its end, the quarter
 * when it covers a month already, and the same when it covers a quarter. [from, to] or null */
export function longerWindow(model) {
  const [from, to] = openWindow(model) || [];
  if (to === undefined) return null;
  const had = from === null ? 0 : to - from;
  return had >= 90 * DAY ? [from, to] : [to - (had >= 30 * DAY ? 90 : 30) * DAY, to];
}
/** The button that opens the card for a text of targetOfSearch. model: the open run, if any */
export function analyseLabel(text, model = null) {
  const many = text.includes(","), [from, to] = openWindow(model) || [], quarter = to !== undefined && from !== null && to - from >= 90 * DAY;
  return `Analyse ${many ? "these addresses" : text.includes("/") ? "this range" : "this IP"} ${quarter ? `on ${many ? "their" : "its"} own` : "over a longer window"}`;
}

/**
 * report.target, checked: {cidrs, name, window (the time covered; without a window that was asked for, the times of the whole input, or
 * when even that is unknown, of the mail of the address), spans ("asked" | "input" | "mail"), rows, messages, sessions, cold (no baseline), against, input,
 * without (addresses without a usable row), unusable (rows of the target that could not be used), networks, notEvaluated, partial, overstate, withoutBaseline} or null for a run on all mail.
 */
export function readTarget(r) {
  const t = obj(r?.target);
  if (!t) return null;
  const cidrs = words(t.cidrs), input = obj(t.input) || {}, against = obj(t.against_baseline), parse = obj(r.parse_stats) || {};
  const window = obj(t.window) || obj(input.window) || obj(r.window), spans = obj(t.window) ? "asked" : obj(input.window) ? "input" : "mail";
  return { cidrs, name: namesOf(cidrs) || "one address", window, spans, asked: spans === "asked", without: words(t.without_rows), unusable: ["no_time", "no_recipient", "bad_time"].reduce((n, k) => n + (count(parse[k]) || 0), 0), rows: count(t.rows), messages: count(t.messages), sessions: count(t.sessions), cold: t.baseline === "none",
    networks: words(t.networks), notEvaluated: words(t.not_evaluated), partial: words(t.partial), overstate: words(t.can_overstate), withoutBaseline: words(t.without_baseline),
    input: { splunk: input.filtered_by === "splunk", messages: count(input.messages), noIp: count(input.no_ip), outside: count(input.outside), unreadable: count(input.unreadable) },
    against: against && [against.before, against.within, against.after].every(Number.isFinite) ? against : null };
}

/** What else to say about the window of a target */
export const spanNote = (t) => ({ asked: "", input: " (all of the input)", mail: " (first to last message of the address)" }[t.spans]);
export const windowText = (w) => (w ? `${fmtMinute(w.start)} \u2013 ${fmtMinute(w.end)}` : "all of the input");
