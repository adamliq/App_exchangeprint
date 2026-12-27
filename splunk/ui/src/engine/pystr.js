// Python str behaviours: code-point order and cuts, tuple comparison as Python compares tuples,
// and the small string helpers the engine uses.

/** Compare two strings by code point (Python's str order). JS `<` compares UTF-16 units,
 * which differs only when a surrogate meets a unit at or above U+E000. */
export function cmpStr(a, b) {
  if (a === b) return 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    let x = a.charCodeAt(i), y = b.charCodeAt(i);
    if (x !== y) {
      if (x >= 0xd800 && y >= 0xd800) {
        x = x >= 0xe000 ? x - 0x800 : x + 0x2000;
        y = y >= 0xe000 ? y - 0x800 : y + 0x2000;
      }
      return x < y ? -1 : 1;
    }
  }
  return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
}

/** Python comparison of two values of the same shape: numbers, booleans (as ints), strings
 * (code points), null (only equal to null), arrays as tuples. */
export function pyCmp(a, b) {
  if (a === b) return 0;
  const ta = typeof a, tb = typeof b;
  if (ta === "string" && tb === "string") return cmpStr(a, b);
  if ((ta === "number" || ta === "boolean" || ta === "bigint") && (tb === "number" || tb === "boolean" || tb === "bigint")) {
    const x = ta === "boolean" ? +a : a, y = tb === "boolean" ? +b : b;
    return x < y ? -1 : x > y ? 1 : 0;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
      const c = pyCmp(a[i], b[i]);
      if (c) return c;
    }
    return a.length - b.length;
  }
  if (a === null || a === undefined) return b === null || b === undefined ? 0 : -1;
  if (b === null || b === undefined) return 1;
  throw new TypeError(`pyCmp: cannot compare ${ta} and ${tb}`);
}

/** Stable sort (Array.prototype.sort is stable) of a copy by a key function, Python order. */
export function sortedBy(arr, key) {
  const dec = arr.map((v, i) => [key(v), i, v]);
  dec.sort((x, y) => pyCmp(x[0], y[0]) || x[1] - y[1]);
  return dec.map((d) => d[2]);
}

/** sorted() of strings or numbers (Python order). */
export function sorted(arr) {
  const out = Array.from(arr);
  if (out.length && typeof out[0] === "string") return out.sort(cmpStr);
  return out.sort(pyCmp);
}

/** str.strip() with Python's whitespace set (JS trim also removes U+FEFF, which Python keeps). */
const PY_WS = "[\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]";
const LSTRIP = new RegExp(`^${PY_WS}+`), RSTRIP = new RegExp(`${PY_WS}+$`);
export function pyStrip(s) {
  // fast path: both ends are printable ASCII (no Python whitespace is in 0x21-0x7e)
  const n = s.length;
  if (n === 0) return s;
  const a = s.charCodeAt(0), b = s.charCodeAt(n - 1);
  if (a > 0x20 && a < 0x7f && b > 0x20 && b < 0x7f) return s;
  return s.replace(LSTRIP, "").replace(RSTRIP, "");
}
export const pyLstrip = (s) => s.replace(LSTRIP, "");

/** s.rstrip(chars) / s.lstrip(chars) for a set of BMP characters */
export function rstripChars(s, chars) {
  let n = s.length;
  while (n > 0 && chars.includes(s[n - 1])) n--;
  return n === s.length ? s : s.slice(0, n);
}
export function lstripChars(s, chars) {
  let i = 0;
  while (i < s.length && chars.includes(s[i])) i++;
  return i ? s.slice(i) : s;
}
export const stripChars = (s, chars) => rstripChars(lstripChars(s, chars), chars);

const NON_ASCII = /[^\x00-\x7f]/;
export const isAscii = (s) => !NON_ASCII.test(s);

/** str.partition */
export function partition(s, sep) {
  const i = s.indexOf(sep);
  return i < 0 ? [s, "", ""] : [s.slice(0, i), sep, s.slice(i + sep.length)];
}

/** len() in code points */
export function cpLen(s) {
  let n = s.length;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) { n--; i++; }
    }
  }
  return n;
}

/** s[:n] in code points */
export function cpSlice(s, a, b) {
  let hasAstral = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00) { hasAstral = true; break; }
  }
  if (!hasAstral) return s.slice(a, b);
  const cps = Array.from(s);
  return cps.slice(a, b).join("");
}
