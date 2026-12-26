// embed.py in the browser: fingerprint tokens -> sparse vector, with the signed hashing trick.
//
// Each weighted token is hashed (FNV-1a 32 over UTF-8, then fmix32) to a slot h % dim and a sign
// (+1 when the top bit is set); the weights are summed per slot in float64 in sorted token order,
// and the row is L2-normalised to float32.
//
// A row is {cols, vals}: Int32Array of ascending columns, Float32Array of values.
import { tokenHash } from "./hash.js";
import { fsum } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";

export { tokenHash };
export const DIM = 2048;
export const STOP_TOKENS = new Set(["b:size_kb:0"]);      // says nothing: the size is missing or tiny
const TOKEN_CACHE = 1 << 18;

export const f32 = Math.fround;

/** L2-normalised row of a Map column -> weight: divide in float64 by sqrt(fsum of squares), round
 * to float32, sorted by column, zeros dropped. An all-zero row stays empty. */
export function normalise(acc) {
  const cols = [...acc.keys()].sort((a, b) => a - b);
  const vals = cols.map((c) => acc.get(c));
  const n = Math.sqrt(fsum(vals.map((v) => v * v)));
  if (n === 0) return { cols: new Int32Array(0), vals: new Float32Array(0) };
  const out = Float32Array.from(vals, (v) => v / n);
  if (!out.includes(0)) return { cols: Int32Array.from(cols), vals: out };
  return { cols: Int32Array.from(cols.filter((_, i) => out[i] !== 0)), vals: out.filter((v) => v !== 0) };
}

/** Cosine of two normalised rows: products in float64, summed in ascending column order from 0,
 * then rounded to float32. */
export function dot(a, b) {
  let s = 0, i = 0, j = 0;
  while (i < a.cols.length && j < b.cols.length) {
    const x = a.cols[i], y = b.cols[j];
    if (x === y) s += a.vals[i++] * b.vals[j++];
    else if (x < y) i++;
    else j++;
  }
  return f32(s);
}

/** Linear-interpolation percentile, step by step as numpy.percentile's default (the lerp runs from
 * the upper neighbour when gamma >= 0.5). */
export function percentile(values, p) {
  const xs = Float64Array.from(values).sort();
  if (!xs.length) throw new RangeError("percentile of an empty sequence");
  const virtual = (xs.length - 1) * (p / 100);
  const lo = Math.floor(virtual);
  if (lo >= xs.length - 1) return xs[xs.length - 1];
  const gamma = virtual - lo, a = xs[lo], b = xs[lo + 1];
  return gamma >= 0.5 ? b - (b - a) * (1 - gamma) : a + (b - a) * gamma;
}

/** Signed hashing embedder producing L2-normalised sparse rows. */
export class HashingEmbedder {
  constructor(dim = DIM, stop = []) {
    if (dim <= 0) throw new RangeError("dim must be positive");
    this.dim = dim;
    this.stop = new Set([...STOP_TOKENS, ...stop]);
    this.slots = new Map();
  }

  _slot(token) {
    let s = this.slots.get(token);
    if (!s) {
      if (this.slots.size >= TOKEN_CACHE) this.slots.clear();
      const h = tokenHash(token);
      this.slots.set(token, s = [h % this.dim, h >>> 31 ? 1 : -1]);
    }
    return s;
  }

  /** One token bag (Map token -> weight) -> row */
  embedOne(tokens) {
    const acc = new Map();
    for (const tok of [...tokens.keys()].sort(cmpStr)) {
      if (this.stop.has(tok)) continue;
      const [j, sign] = this._slot(tok);
      acc.set(j, (acc.get(j) ?? 0) + sign * tokens.get(tok));
    }
    return normalise(acc);
  }
}
