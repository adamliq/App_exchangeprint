// IP addresses and CIDR ranges as numbers: just enough to search and to check a typed value.

function parseV4(s) {
  const p = s.split(".");
  if (p.length !== 4 || !p.every((x) => /^(0|[1-9][0-9]{0,2})$/.test(x) && Number(x) < 256)) return null;
  return p.reduce((n, x) => n * 256n + BigInt(x), 0n);
}
function parseV6(s) {
  if (!s.includes(":") || !/^[0-9a-f:]+$/.test(s) || s.includes(":::")) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const words = halves.map((h) => (h ? h.split(":") : []));
  const missing = 8 - words[0].length - (words[1]?.length || 0);
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const all = [...words[0], ...Array(halves.length === 2 ? missing : 0).fill("0"), ...(words[1] || [])];
  if (!all.every((w) => /^[0-9a-f]{1,4}$/.test(w))) return null;
  return all.reduce((n, w) => n * 65536n + BigInt(parseInt(w, 16)), 0n);
}

/** "203.0.113.5", "203.0.113.0/24", "2001:db8::/64" → {v, bits, base, p}, or null. */
export function parseNet(text) {
  const m = /^([0-9a-f.:]+)(?:\/([0-9]{1,3}))?$/.exec(String(text ?? "").trim().toLowerCase());
  if (!m) return null;
  const v = m[1].includes(":") ? 6 : 4;
  const n = v === 6 ? parseV6(m[1]) : parseV4(m[1]);
  const bits = v === 6 ? 128 : 32;
  const p = m[2] === undefined ? bits : Number(m[2]);
  if (n === null || p > bits) return null;
  const drop = BigInt(bits - p);
  return { v, bits, base: (n >> drop) << drop, p };
}

/** Do two parsed ranges share any address? */
export function overlaps(a, b) {
  if (!a || !b || a.v !== b.v) return false;
  const drop = BigInt(a.bits - Math.min(a.p, b.p));
  return a.base >> drop === b.base >> drop;
}
