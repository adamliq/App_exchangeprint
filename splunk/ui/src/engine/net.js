// IP addresses and networks as Python's ipaddress module reads them. An address is {v, n}: n is a
// Number for IPv4 and a BigInt for IPv6; a network has a `mask` as well.

/** ipaddress.ip_address(s), or null for a ValueError */
export function parseIp(s) {
  if (s.includes(":")) return parseV6(s);
  const n = parseV4(s);
  return n === null ? null : { v: 4, n };
}

/** ipaddress.IPv4Address: four decimal octets 0..255, no leading zeros, ASCII digits only */
export function parseV4(s) {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^[0-9]{1,3}$/.test(x) || (x.length > 1 && x[0] === "0") || Number(x) > 255) return null;
    n = n * 256 + Number(x);
  }
  return n;
}

export function parseV6(s) {
  const pct = s.indexOf("%");
  if (pct >= 0) {
    if (pct === s.length - 1 || s.includes("%", pct + 1)) return null;
    s = s.slice(0, pct);
  }
  if (!s || s.includes("/")) return null;
  let parts = s.split(":");
  if (parts.length < 3) return null;
  const last = parts[parts.length - 1];
  if (last.includes(".")) {
    const v4 = parseV4(last);
    if (v4 === null) return null;
    parts = [...parts.slice(0, -1), (v4 >>> 16).toString(16), (v4 & 0xffff).toString(16)];
  }
  if (parts.length > 9) return null;
  let skip = -1;
  for (let i = 1; i < parts.length - 1; i++) {
    if (!parts[i]) { if (skip >= 0) return null; skip = i; }
  }
  let lo = parts.length, hi = 0;
  if (skip >= 0) {
    lo = skip; hi = parts.length - skip - 1;
    if (!parts[0] && --lo) return null;                          // ':x' without '::'
    if (!parts[parts.length - 1] && --hi) return null;
    if (lo + hi > 7) return null;
  } else if (lo !== 8 || !parts[0] || !parts[7]) return null;
  const hex = [...parts.slice(0, lo), ...Array(8 - lo - hi).fill("0"), ...parts.slice(parts.length - hi)];
  let n = 0n;
  for (const h of hex) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
    n = (n << 16n) | BigInt(parseInt(h, 16));
  }
  return { v: 6, n };
}

export const v4str = (n) => [n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255].join(".");

/** str(IPv6Address): lower case, the first longest run (2 or more) of zero groups compressed */
export function v6str(n) {
  const h = [];
  for (let i = 7; i >= 0; i--) h.push(Number((n >> BigInt(16 * i)) & 0xffffn));
  let from = -1, best = 1;
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && h[j] === 0) j++;
    if (j - i > best) { best = j - i; from = i; }
    if (j > i) i = j;
  }
  const hs = h.map((x) => x.toString(16));
  return from < 0 ? hs.join(":") : `${hs.slice(0, from).join(":")}::${hs.slice(from + best).join(":")}`;
}

const v4Mask = (bits) => (bits ? (0xffffffff << (32 - bits)) >>> 0 : 0);
const v6Mask = (bits) => ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - bits)) - 1n);

/** The mask of the part after the slash: a prefix length, for IPv4 also a net or host mask. */
function maskOf(text, v) {
  if (/^[0-9]+$/.test(text)) {
    const bits = Number(text);
    if (bits <= (v === 4 ? 32 : 128)) return v === 4 ? v4Mask(bits) : v6Mask(bits);
    return null;
  }
  const n = v === 4 ? parseV4(text) : null;
  if (n === null) return null;
  for (const x of [n, (n ^ 0xffffffff) >>> 0]) {
    for (let bits = 0; bits <= 32; bits++) if (v4Mask(bits) === x) return x;
  }
  return null;
}

/** ipaddress.ip_network(text, strict=False), or null for a ValueError */
export function parseNetwork(text) {
  const parts = text.split("/");
  if (parts.length > 2) return null;
  const a = parseIp(parts[0]);
  if (!a) return null;
  const mask = maskOf(parts.length > 1 ? parts[1] : a.v === 4 ? "32" : "128", a.v);
  if (mask === null) return null;
  return { v: a.v, n: a.v === 4 ? (a.n & mask) >>> 0 : a.n & mask, mask };
}

/** the network of an IPv6 address with a /64 prefix, as text */
export const subnet6 = (ip) => v6str(parseV6(ip).n & v6Mask(64)) + "/64";

/** `a` (a parseIp result) lies in the network */
export const inNetwork = (a, net) =>
  a.v === net.v && (a.v === 4 ? (a.n & net.mask) >>> 0 : a.n & net.mask) === net.n;
