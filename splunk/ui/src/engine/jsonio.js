// jsonio.py in the browser: reading and writing JSON the way Python does, and the number texts of
// sentences. Files and gzip are the worker's business (src/ingest/files.js).
import { PyFloat, dumps, parseJson, pyLoads } from "./pyjson.js";

/** The input ends in the middle of a value. */
export class Truncated extends Error {}

/** A number of 0 or more for a text, as a whole number, halves rounded up. */
export const whole = (x) => String(Math.floor(x + 0.5));

/** A number of 0 or more for a text, with two decimals, halves rounded up. */
export function fixed2(x) {
  const n = Math.floor(x * 100 + 0.5);
  return `${Math.floor(n / 100)}.${String(n % 100).padStart(2, "0")}`;
}

// A number that JavaScript cannot tell from another type or value: 1.0, 1e3, 12345678901234567.
// It may match inside a string as well; that only costs time.
const TYPED = /[:[,][ \t\r\n]*-?[0-9]+(?:\.|[eE]|(?<=[0-9]{16}))/;
const LONG_INT = /[:[,\s-][0-9]{4301}/;        // Python refuses to convert more digits

/** json.loads: throws on bad input. A leading byte-order mark is ignored. Whole numbers too large
 * for a double are BigInts and floats with a whole value PyFloats (pyjson.js). */
export function loads(text) {
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  if (!TYPED.test(text)) return parseJson(text);
  if (LONG_INT.test(text)) throw new SyntaxError("a number with too many digits");
  return pyLoads(text);
}

/** Compact JSON, keys sorted by code point, no ASCII escaping. */
export const dumpsCompact = (obj) => dumps(obj);

/** The canonical form both engines compare: numbers as float64 (whole values below 2^53 as
 * integers, others as Python's repr), keys sorted by code point, compact, no ASCII escaping. */
export const canonical = (obj) => dumps(obj, { canon: true });

/** The entries of a dict in either form: a Map, or an object of parsed JSON. */
export const items = (d) => (d instanceof Map ? [...d] : Object.entries(d));

/** A deep copy in plain objects and arrays, for a report that leaves the engine: Maps become
 * objects (also with keys like "__proto__"), Sets and typed arrays become arrays. `leaf` maps
 * every number. */
export function plain(x, leaf = (n) => n) {
  if (typeof x === "number") return leaf(x);
  if (x === null || typeof x !== "object") return x === undefined ? null : x;
  if (x instanceof PyFloat) return leaf(x.v);
  if (Array.isArray(x)) return x.map((v) => plain(v, leaf));
  if (x instanceof Set || ArrayBuffer.isView(x)) return Array.from(x, (v) => plain(v, leaf));
  const out = {};
  for (const [k, v] of items(x)) {
    if (k === "__proto__") {
      Object.defineProperty(out, k, { value: plain(v, leaf), enumerable: true, writable: true, configurable: true });
    } else out[k] = plain(v, leaf);
  }
  return out;
}
