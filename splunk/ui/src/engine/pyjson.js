// json.dumps as Python writes it, the canonical form, and json.loads with Python's number types.
//
// JS numbers do not know int from float. A parsed float with an integral value ("1.0") is a PyFloat
// where the difference matters (parser.js: a float is no text). Written numbers are ints when
// integral, else repr(float); the canonical form ignores the difference by design.

import { reprFloat } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";

export class PyFloat {
  constructor(v) { this.v = v; }
  valueOf() { return this.v; }
  toJSON() { return this.v; }
}

const SHORT = { 0x22: '\\"', 0x5c: "\\\\", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t", 0x08: "\\b", 0x0c: "\\f" };
const NEEDS = /["\\\x00-\x1f]/;
const NEEDS_ASCII = /["\\\x00-\x1f\x7f-\uffff]/;

/** A JSON string literal, Python's escaping (ensure_ascii as given; lone surrogates kept). */
export function jsonStr(s, ensureAscii = false) {
  if (!(ensureAscii ? NEEDS_ASCII : NEEDS).test(s)) return '"' + s + '"';
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const sh = SHORT[c];
    if (sh) out += sh;
    else if (c < 0x20 || (ensureAscii && c > 0x7e)) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += s[i];
  }
  return out + '"';
}

function num(v, canon) {
  if (Number.isNaN(v)) return "NaN";
  if (v === Infinity) return "Infinity";
  if (v === -Infinity) return "-Infinity";
  if (Number.isInteger(v)) {
    if (Number.isSafeInteger(v)) return String(v === 0 ? 0 : v);
    return canon ? reprFloat(v) : BigInt(v).toString();
  }
  return reprFloat(v);
}

/**
 * json.dumps(obj, sort_keys, ensure_ascii), compact separators. Maps and plain objects are dicts,
 * Sets, arrays and typed arrays lists. `canon`: whole numbers of 2^53 and more as floats.
 */
export function dumps(obj, { sortKeys = true, ensureAscii = false, canon = false } = {}) {
  let parts = [];
  const folded = [];
  const enc = (v) => {
    if (parts.length >= FOLD_PARTS) { folded.push(parts.join("")); parts = []; }
    if (v === null || v === undefined) { parts.push("null"); return; }
    const t = typeof v;
    if (t === "string") { parts.push(jsonStr(v, ensureAscii)); return; }
    if (t === "boolean") { parts.push(v ? "true" : "false"); return; }
    if (t === "number") { parts.push(num(v, canon)); return; }
    if (t === "bigint") {
      parts.push(canon && (v >= 2n ** 53n || v <= -(2n ** 53n)) ? reprFloat(Number(v)) : v.toString());
      return;
    }
    if (v instanceof PyFloat) { parts.push(canon ? num(v.v, true) : reprFloat(v.v)); return; }
    if (v instanceof Set) v = [...v];
    if (Array.isArray(v) || ArrayBuffer.isView(v)) {
      parts.push("[");
      for (let i = 0; i < v.length; i++) { if (i) parts.push(","); enc(v[i]); }
      parts.push("]");
      return;
    }
    const ents = v instanceof Map ? [...v] : Object.entries(v);
    if (sortKeys) ents.sort((a, b) => cmpStr(a[0], b[0]));
    parts.push("{");
    for (let i = 0; i < ents.length; i++) {
      parts.push(i ? "," : "", jsonStr(ents[i][0], ensureAscii), ":");
      enc(ents[i][1]);
    }
    parts.push("}");
  };
  enc(obj);
  folded.push(parts.join(""));
  return folded.length === 1 ? folded[0] : folded.join("");
}
const FOLD_PARTS = 65536;

const CONSTANTS = { NaN, Infinity, "-Infinity": -Infinity };

/** JSON.parse that also accepts Python's NaN / Infinity / -Infinity tokens. */
export function parseJson(text, reviver = undefined) {
  try {
    return JSON.parse(text, reviver);
  } catch (e) {
    if (!/NaN|Infinity/.test(text)) throw e;
    // the constants travel as strings that no real field holds
    const mark = "\u0000";
    const marked = text.replace(/"(?:[^"\\]|\\.)*"|-?Infinity|NaN/g, (m) => (m[0] === '"' ? m : `"\\u0000${m}"`));
    return JSON.parse(marked, (k, v, ctx) => (typeof v === "string" && v[0] === mark && Object.hasOwn(CONSTANTS, v.slice(1))
      ? CONSTANTS[v.slice(1)] : reviver ? reviver(k, v, ctx) : v));
  }
}

const NUM_SRC = /^-?\d+$/;
function typedReviver(k, v, ctx) {
  if (typeof v !== "number" || !ctx || ctx.source === undefined) return v;
  const src = ctx.source;
  if (NUM_SRC.test(src)) return Number.isSafeInteger(v) ? v : BigInt(src);
  return Number.isInteger(v) ? new PyFloat(v) : v;
}

/**
 * json.loads with Python's types where JS has none: an integer beyond 2**53 is a BigInt and a
 * float with an integral value ("1.0", "1e3") is a PyFloat. Needs JSON.parse source access
 * (Chrome 114); without it the values are plain numbers (only "1.0"-style fields then differ).
 */
export const pyLoads = (text) => parseJson(text, typedReviver);

/** Python's repr() of a str */
export function reprStr(s) {
  // Python repr of a str: single quotes unless the text has ' and no "
  const q = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = q;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === q || ch === "\\") out += "\\" + ch;
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (c < 0x20 || c === 0x7f) out += "\\x" + c.toString(16).padStart(2, "0");
    else if (c >= 0x80 && c <= 0xa0 || c === 0xad) out += "\\x" + c.toString(16).padStart(2, "0");
    else if (c >= 0xd800 && c < 0xe000) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += ch;   // printable: other non-printables (rare) are not escaped here
  }
  return out + q;
}
