// store.py in the browser: exact cosine search over sparse rows ({cols, vals}, see embed.js) with an
// inverted index in typed arrays.
//
// Rows keep their insertion order; the older row wins a tie. A score is the float64 sum of the
// products in ascending column order, rounded to float32: the same bits as embed.dot and as Python.
import { push } from "./config.js";
import { DIM, f32 } from "./embed.js";
import { round9g } from "./pyfmt.js";

export class VectorStore {
  constructor(dim = DIM) {
    this.dim = dim;
    this.sids = [];
    this.entities = [];
    this.starts = [];
    this.vectors = [];
    this.real = [];                 // it had a signal beyond everyday change
    this.index = new Map();         // session id -> row number
    this._post = null;              // {cut, nums, vals}: the rows of column j are at cut[j]..cut[j + 1]
    this._of = new Map();           // entity -> row numbers
  }

  /** number of rows (Python: len(store)) */
  get length() { return this.sids.length; }

  /** Append, or replace the row of a known session id in place. */
  add(sid, entity, start, row, real = true) {
    let i = this.index.get(sid);
    if (i === undefined) {
      i = this.sids.length;
      this.index.set(sid, i);
      this.sids.push(sid);
    }
    this.entities[i] = entity;
    this.starts[i] = start;
    this.vectors[i] = row;
    this.real[i] = real;
    this._post = null;
  }

  /** [session id, entity, start, row, real] of every row, oldest first */
  rows() {
    return this.sids.map((sid, i) => [sid, this.entities[i], this.starts[i], this.vectors[i], this.real[i]]);
  }

  // ------------------------------------------------------------------------- searching
  _build() {
    const cut = new Int32Array(this.dim + 1);
    for (const r of this.vectors) for (const j of r.cols) cut[j + 1]++;
    for (let j = 0; j < this.dim; j++) cut[j + 1] += cut[j];
    const next = cut.slice(0, this.dim), n = cut[this.dim];
    const nums = new Int32Array(n), vals = new Float32Array(n);
    this.vectors.forEach((r, i) => {
      for (let k = 0; k < r.cols.length; k++) {
        const at = next[r.cols[k]]++;
        nums[at] = i;
        vals[at] = r.vals[k];
      }
    });
    this._post = { cut, nums, vals };
    this._sums = new Float64Array(this.length);
    this._of = new Map();
    this.entities.forEach((e, i) => push(this._of, e, i));
  }

  /** Cosine of `row` with every stored row, not yet rounded, in an array that the next call reuses */
  _score(row) {
    if (!this._post) this._build();
    const { cut, nums, vals } = this._post, out = this._sums.fill(0);
    for (let k = 0; k < row.cols.length; k++) {
      const j = row.cols[k], x = row.vals[k];
      for (let i = cut[j], end = cut[j + 1]; i < end; i++) out[nums[i]] += vals[i] * x;
    }
    return out;
  }

  /** float32 cosine of `row` with every stored row */
  scores(row) { return new Float32Array(this._score(row)); }

  /** [hits, own]: the k best rows as [session id, score] (score descending, ties to the older row)
   * and the best row of `entity` itself, or null. Rows named in `exclude` are left out of both. */
  search(row, k = 3, { entity = null, exclude = [] } = {}) {
    if (!this.length) return [[], null];
    const scores = this._score(row);
    const out = new Set();
    for (const s of exclude) if (this.index.has(s)) out.add(this.index.get(s));
    for (const i of out) scores[i] = -2;
    let own = null;
    for (const i of this._of.get(entity) ?? []) {
      if (!out.has(i) && (own === null || f32(scores[i]) > f32(scores[own]))) own = i;
    }
    own = own === null ? null : [this.sids[own], f32(scores[own])];
    k = Math.min(k, this.length - out.size);
    if (k <= 0) return [[], own];
    const top = [], best = [];      // row numbers and their scores, best first
    let least = -Infinity;          // what a row must exceed once there are k
    for (let i = 0; i < scores.length; i++) {
      const s = f32(scores[i]);
      if (s <= least) continue;
      let at = top.length;
      while (at > 0 && s > best[at - 1]) at--;
      top.splice(at, 0, i);
      best.splice(at, 0, s);
      if (top.length > k) { top.pop(); best.pop(); }
      if (top.length === k) least = best[k - 1];
    }
    return [top.map((i, n) => [this.sids[i], best[n]]), own];
  }

  // ----------------------------------------------------------------------------- state
  /** [[session id, entity, start, [columns], [values], real]]; nine significant digits are enough
   * to restore a float32. */
  toList() {
    return this.rows().map(([sid, e, start, r, real]) =>
      [sid, e, start, Array.from(r.cols), Array.from(r.vals, round9g), real]);
  }

  static fromList(rows, dim = DIM) {
    const self = new VectorStore(dim);
    for (const [sid, entity, start, cols, vals, real] of rows) {
      if (cols.length !== vals.length) throw new Error("columns and values differ in length");
      const at = cols.map((_, i) => i);
      if (cols.some((c, i) => i && c <= cols[i - 1])) at.sort((a, b) => cols[a] - cols[b]);
      self.add(sid, entity, start,
        { cols: Int32Array.from(at, (i) => cols[i]), vals: Float32Array.from(at, (i) => f32(vals[i])) }, !!real);
    }
    return self;
  }
}
