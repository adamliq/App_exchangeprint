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

/** What is wrong with the entries of a list of senders (addresses, domains, IP addresses, CIDR ranges):
 * [text, ...]. The engine takes everything that is no IP address for a domain, so a range with a dash or
 * a defanged address would be kept and never match. */
export function listProblems(entries) {
  return entries.flatMap((raw) => {
    const e = raw.trim().toLowerCase();
    const plain = e.replace(/\[\.\]|\(\.\)|\[dot\]/g, ".").replace(/\[:\]/g, ":").replace(/\[@\]|\[at\]/g, "@").replace(/^h(xx|tt)ps?:\/\//, "");
    if (/^[0-9a-f.:]+[-\u2013][0-9a-f.:]+$/.test(plain) && parseNet(plain.split(/[-\u2013]/)[0])) return [`${raw}: write a range as a network, for example 203.0.113.0/29`];
    if (/^h(xx|tt)ps?:\/\//.test(e)) return [`${raw}: a web address does not match mail. Enter only its domain, ${plain.split(/[/:?#]/)[0]}`];
    if (plain !== e) return [`${raw}: write it without the brackets, ${plain}`];
    if (e.indexOf("@", 1) > 0 || e[0] === "[" || e.includes(":") || /^[0-9./]+$/.test(e)) return [];      // the engine checks these itself
    if (!/^(@|\*\.)?[\p{L}\p{N}\p{M}_-]+(\.[\p{L}\p{N}\p{M}_-]+)*\.?$/u.test(e) || /^[0-9-]+(\.[0-9*x-]+){2,3}$/.test(e)) return [`${raw}: not an address, a domain, an IP address or a network`];
    return [];
  });
}
