// Python number formatting: repr(float), round(x, n) and f"{x:.{n}f}" half to even on the exact binary
// value (never toFixed), f"{x:.{p}g}", and math.fsum.

const F64 = new Float64Array(1);
const U32 = new Uint32Array(F64.buffer);

/** [sign, mantissa BigInt, exponent] with |x| = m * 2^e (x finite). */
function decompose(x) {
  F64[0] = x;
  const lo = U32[0], hi = U32[1];
  const sign = hi >>> 31 ? -1 : 1;
  const ex = (hi >>> 20) & 0x7ff;
  let m = (BigInt(hi & 0xfffff) << 32n) | BigInt(lo);
  let e;
  if (ex === 0) e = -1074;
  else { m |= 1n << 52n; e = ex - 1075; }
  return [sign, m, e];
}

/** The decimal string of |x| rounded half-even to n fractional digits (n >= 0), with sign. */
export function fixed(x, n) {
  if (Number.isNaN(x)) return "nan";
  if (x === Infinity) return "inf";
  if (x === -Infinity) return "-inf";
  const [sign, m, e] = decompose(x);
  let q, k;   // value = q / 10^n after rounding
  if (e >= 0) {
    q = (m << BigInt(e)) * 10n ** BigInt(n);
  } else {
    k = -e;                                   // value = m * 5^k / 10^k
    const N = m * 5n ** BigInt(k);
    if (k <= n) q = N * 10n ** BigInt(n - k);
    else {
      const div = 10n ** BigInt(k - n);
      q = N / div;
      const r2 = (N % div) * 2n;
      if (r2 > div || (r2 === div && (q & 1n))) q += 1n;
    }
  }
  let s = q.toString();
  if (n > 0) {
    s = s.padStart(n + 1, "0");
    s = s.slice(0, s.length - n) + "." + s.slice(s.length - n);
  }
  return (sign < 0 ? "-" : "") + s;
}

/** Python round(x, n) for a float x and int n >= 0 (a float). */
export function pyRound(x, n = 0) {
  if (!Number.isFinite(x)) return x;
  const v = Number(fixed(x, n));
  return v === 0 && (x < 0 || Object.is(x, -0)) ? -0 : v;
}

/** round(x, 6), the precision of everything in a report. The scaled value is decided without the
 * exact expansion unless it is close to a half. */
export function round6(x) {
  if (Number.isInteger(x) || !Number.isFinite(x)) return x;
  const v = x * 1e6, n = Math.floor(v), d = v - n;
  if (Math.abs(v) < 4e12 && Math.abs(d - 0.5) > 0.001) {
    const r = d > 0.5 ? n + 1 : n;
    if (r !== 0 || x > 0) return r / 1e6;
  }
  return pyRound(x, 6);
}

/** [digits, exponent] of |x| rounded to p significant digits, a tie to the even digit as Python
 * does (toExponential and toPrecision round it up). No number with more than 101 digits is a tie. */
function significant(x, p) {
  const [m, e] = Math.abs(x).toExponential(100).split("e");
  const all = m.replace(".", "");
  if (/^50*$/.test(all.slice(p)) && Number(all[p - 1]) % 2 === 0) return [all.slice(0, p), Number(e)];
  const [r, re] = Math.abs(x).toExponential(p - 1).split("e");
  return [r.replace(".", ""), Number(re)];
}

/** float(f"{x:.9g}"): nine significant digits are enough to restore a float32 */
export function round9g(x) {
  const ten = x.toExponential(9);
  if (Number(ten) !== x || x === 0) return Number(x.toExponential(8));       // cannot be a tie
  const [d, e] = significant(x, 9);
  return Number(`${x < 0 ? "-" : ""}${d}e${e - 8}`);
}

/** f"{x:.{p}g}" */
export function fmtG(x, p = 6) {
  if (!Number.isFinite(x)) return Number.isNaN(x) ? "nan" : x > 0 ? "inf" : "-inf";
  const sign = x < 0 || Object.is(x, -0) ? "-" : "";
  if (x === 0) return sign + "0";
  const [d, e] = significant(x, p);
  const digits = d.replace(/0+$/, "");
  if (e < -4 || e >= p) {
    const mant = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    return `${sign}${mant}e${e < 0 ? "-" : "+"}${String(Math.abs(e)).padStart(2, "0")}`;
  }
  if (e < 0) return `${sign}0.${"0".repeat(-e - 1)}${digits}`;
  return sign + digits.slice(0, e + 1).padEnd(e + 1, "0") + (digits.length > e + 1 ? "." + digits.slice(e + 1) : "");
}

/** repr(float) / str(float): shortest round-trip digits, Python's layout. */
export function reprFloat(x) {
  if (Number.isNaN(x)) return "nan";
  if (x === Infinity) return "inf";
  if (x === -Infinity) return "-inf";
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const s = x.toExponential();               // shortest digits: "-1.2345e-7"
  const neg = s[0] === "-";
  const body = neg ? s.slice(1) : s;
  const ei = body.indexOf("e");
  const digits = body.slice(0, ei).replace(".", "");
  const exp = Number(body.slice(ei + 1));
  let out;
  if (exp >= -5 && exp < 16) {
    // Python repr: fixed notation when -4 <= exp10 < 16 (exp is the exponent of d.ddd)
    if (exp < -4) out = null;
    else if (exp < 0) out = "0." + "0".repeat(-exp - 1) + digits;
    else if (digits.length <= exp + 1) out = digits + "0".repeat(exp + 1 - digits.length) + ".0";
    else out = digits.slice(0, exp + 1) + "." + digits.slice(exp + 1);
  }
  if (out == null) {
    const mant = digits.length > 1 ? digits[0] + "." + digits.slice(1) : digits;
    const ae = Math.abs(exp);
    out = mant + "e" + (exp < 0 ? "-" : "+") + (ae < 10 ? "0" + ae : String(ae));
  }
  return neg ? "-" + out : out;
}

/** math.fsum: the correctly rounded sum (Shewchuk partials, as CPython's mathmodule.c) */
export function fsum(xs) {
  const p = [];
  let special = 0.0, inf = 0.0;
  for (let x of xs) {
    x = Number(x);
    if (!Number.isFinite(x)) {
      if (Number.isNaN(x)) special = NaN;
      else inf += x;
      continue;
    }
    let i = 0;
    for (let j = 0; j < p.length; j++) {
      let y = p[j];
      if (Math.abs(x) < Math.abs(y)) { const t = x; x = y; y = t; }
      const hi = x + y;
      const lo = y - (hi - x);
      if (lo !== 0.0) p[i++] = lo;
      x = hi;
    }
    p.length = i;
    p.push(x);
  }
  if (Number.isNaN(special) || Number.isNaN(inf)) return NaN;
  if (inf !== 0.0) return inf;
  let n = p.length, hi = 0.0;
  if (n > 0) {
    hi = p[--n];
    let lo = 0.0;
    while (n > 0) {
      const x = hi;
      const y = p[--n];
      hi = x + y;
      const yr = hi - x;
      lo = y - yr;
      if (lo !== 0.0) break;
    }
    if (n > 0 && ((lo < 0.0 && p[n - 1] < 0.0) || (lo > 0.0 && p[n - 1] > 0.0))) {
      const y = lo * 2.0;
      const x = hi + y;
      const yr = x - hi;
      if (y === yr) hi = x;
    }
  }
  return hi;
}
