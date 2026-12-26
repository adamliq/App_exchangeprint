// Search: what a typed text means, and what the open report knows about it.
import { parseNet, overlaps } from "./ip.js";
import { splitEntity, sortRows } from "./report.js";

const DOMAIN = /^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
const arr = (x) => (Array.isArray(x) ? x : []);

/** {ok, kind: address|domain|ip|entity|campaign|text, value} or {ok: false, message} */
export function checkSearch(text) {
  const q = String(text ?? "").trim();
  if (!q) return { ok: false, message: "Type an address, a domain, an IP address or range, or words from a subject." };
  if (q.length > 320) return { ok: false, message: "That is too long to search for (320 characters at most)." };
  const low = q.toLowerCase();
  const [kind, id] = splitEntity(low);
  if (kind) return id ? { ok: true, kind: "entity", value: low } : { ok: false, message: `Type something after "${kind}:".` };
  if (/^k[0-9]{4,}$/.test(low)) return { ok: true, kind: "campaign", value: q.toUpperCase() };
  if (/^[0-9.]+(\/[0-9]*)?$/.test(low) || /^[0-9a-f:.]*:[0-9a-f:.]*(\/[0-9]*)?$/.test(low)) {
    return parseNet(low) ? { ok: true, kind: "ip", value: low } : { ok: false, message: "That looks like an IP address or range but is not a valid one." };
  }
  const addr = low.replace(/^<|>$/g, "");
  if (/^[^\s@]+@[^\s@]+$/.test(addr)) return { ok: true, kind: "address", value: addr };
  const dom = low.replace(/^@/, "");
  if (DOMAIN.test(dom)) return { ok: true, kind: "domain", value: dom };
  if (q.length < 3) return { ok: false, message: "Type at least 3 characters." };
  return { ok: true, kind: "text", value: low };
}

/** The sender key of an address: long digit and hexadecimal runs become "#" (DESIGN.md 5). */
export function senderKey(addr) {
  const at = addr.lastIndexOf("@");
  if (at < 0) return addr;
  const local = addr.slice(0, at).replace(/[0-9a-f]{5,}/g, (m) => (/[0-9]/.test(m) ? "#" : m)).replace(/[0-9]{3,}/g, "#");
  return local + addr.slice(at);
}

const inDomain = (addr, dom) => { const d = String(addr ?? "").split("@").pop(); return d === dom || d.endsWith(`.${dom}`); };

/** Everything the report holds on a query: {q, senders, domains, networks, mailboxes, sessions, campaigns, totals}. */
export function lookup(model, text) {
  const q = checkSearch(text);
  if (!q.ok) return { q };
  const r = model.r;
  let { kind, value } = q;
  let entity = null;
  if (kind === "entity") {
    entity = value;
    const [k, id] = splitEntity(value);
    [kind, value] = [{ snd: "address", rcp: "address", dom: "domain", net: "ip" }[k], id];
  }
  const net = kind === "ip" ? parseNet(value) : null;
  const key = kind === "address" ? senderKey(value) : value;
  const addrHit = (a) => (kind === "address" ? a === value || a === key : kind === "domain" ? inDomain(a, value) : kind === "text" && String(a ?? "").includes(value));
  const netHit = (n) => (net ? overlaps(net, parseNet(n)) : false);
  const subjHit = (list) => kind === "text" && arr(list).some((s) => String(s).toLowerCase().includes(value));
  const domHit = (d) => (kind === "domain" ? d === value || value.endsWith(`.${d}`) || String(d).endsWith(`.${value}`) : kind === "address" ? false : kind === "text" && String(d).includes(value));

  const byCampaign = kind === "campaign";
  const senders = arr(r.senders).filter((s) => (byCampaign ? arr(s.campaigns).includes(value) : addrHit(s.key) || arr(s.networks).some(netHit) || subjHit(s.subjects)));
  const domains = arr(r.domains).filter((s) => (byCampaign ? arr(s.campaigns).includes(value) : domHit(s.key) || arr(s.networks).some(netHit)));
  const networks = arr(r.networks).filter((s) => (byCampaign ? arr(s.campaigns).includes(value) : netHit(s.key) || arr(s.sender_domains).some(domHit)));
  const mailboxes = arr(r.mailboxes).filter((m) => (byCampaign ? arr(m.campaigns).includes(value) : addrHit(m.address) || arr(m.suspicious_senders).some(addrHit)));
  const entityHit = (e) => {
    if (e === entity) return true;
    const [k, id] = splitEntity(e);
    return k === "net" ? netHit(id) : k === "dom" ? domHit(id) : addrHit(id);
  };
  const sessions = r.results.filter((x) => {
    if (byCampaign) return x.campaign === value;
    if (entityHit(x.entity)) return true;
    const a = model.anomalyOf.get(x.session_id);
    return !!a && (arr(a.edges).some((e) => addrHit(e.sender) || addrHit(e.recipient) || subjHit([e.subject])) || (kind === "text" && String(a.display ?? "").toLowerCase().includes(value)));
  }).map((x) => model.sessionRow(x));
  const campaigns = [...new Set(sessions.map((s) => s.campaign).filter(Boolean))].sort();
  return { q, senders, domains, networks, mailboxes, campaigns, sessions: sortRows(sessions, { key: "risk", dir: "desc" }),
    maxRisk: sessions.reduce((m, s) => Math.max(m, s.risk ?? -1), -1) };
}
