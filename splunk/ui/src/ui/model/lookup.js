// Search: what a typed text means, and what the open report knows about it.
import { parseNet, overlaps } from "./ip.js";
import { splitEntity, sortRows } from "./report.js";
import { claimed, normNet, senderKey } from "../../engine/config.js";

export { senderKey };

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
  // several addresses or ranges, and the ways to write one that the engine takes too: a port, brackets, ::ffff:
  const nets = /^[0-9a-f:.,\s/[\]]+$/.test(low) && /[.:]/.test(low) ? low.split(/[\s,]+/).filter(Boolean).map((x) => (parseNet(x) ? x : normNet(x))) : [];
  if (nets.length && nets.every(parseNet)) return { ok: true, kind: "ip", value: nets.join(", ") };
  if (/^[0-9.]+(\/[0-9]*)?$/.test(low) || /^[0-9a-f:.]*:[0-9a-f:.]*(\/[0-9]*)?$/.test(low)) {
    return { ok: false, message: "That looks like an IP address or range but is not a valid one." };
  }
  const addr = low.replace(/^<|>$/g, "");
  if (/^[^\s@]+@[^\s@]+$/.test(addr)) return { ok: true, kind: "address", value: addr };
  const dom = low.replace(/^@/, "");
  if (DOMAIN.test(dom)) return { ok: true, kind: "domain", value: dom };
  if (q.length < 3) return { ok: false, message: "Type at least 3 characters." };
  return { ok: true, kind: "text", value: low };
}

const inDomain = (addr, dom) => { const d = String(addr ?? "").split("@").pop(); return d === dom || d.endsWith(`.${dom}`); };

/** Everything the report holds on a query: {q, ips (null in an older report), senders, domains, networks, mailboxes, sessions, campaigns,
 * received (suspicious mail to the mailbox searched for, or null), maxRisk,
 * whole: the search holds every address that the run is about, so all of the run is shown,
 * exactly: and no other address, so nothing that was searched for is missing,
 * uncertain: findings left out because their address list is cut and only their network matches,
 * byNetwork: sessions found by their network alone, in an older report that cannot tell}. */
export function lookup(model, text) {
  const q = checkSearch(text);
  if (!q.ok) return { q };
  const r = model.r;
  let { kind, value } = q;
  let entity = null;
  if (kind === "entity") {
    entity = value;
    const [k, id] = splitEntity(value);
    [kind, value] = [{ snd: "address", rcp: "address", dom: "domain", net: "ip", ip: "ip" }[k], id];
  }
  const nets = kind === "ip" ? value.split(", ").map(parseNet).filter(Boolean) : [], net = nets.length > 0;
  const covers = (a, b) => !!b && a.p <= b.p && overlaps(a, b), about = model.target?.cidrs || [];
  const whole = net && about.length > 0 && about.every((c) => nets.some((n) => covers(n, parseNet(c))));
  const exactly = whole && nets.every((n) => about.some((c) => covers(parseNet(c), n)));
  const key = kind === "address" ? senderKey(value) : value;
  // a rewritten (SRS) sender is also found by the address it claims to forward
  const addrHit = (a) => (kind === "address" ? a === value || a === key || [value, key].includes(claimed(String(a ?? ""))) : kind === "domain" ? inDomain(a, value) || inDomain(claimed(String(a ?? "")), value) : kind === "text" && String(a ?? "").includes(value));
  const netHit = (n) => nets.some((x) => overlaps(x, parseNet(n)));
  const subjHit = (list) => kind === "text" && arr(list).some((s) => String(s).toLowerCase().includes(value));
  const domHit = (d) => (kind === "domain" ? d === value || value.endsWith(`.${d}`) || String(d).endsWith(`.${value}`) : kind === "address" ? false : kind === "text" && String(d).includes(value));

  const byCampaign = kind === "campaign";
  // a row of Threat IPs names the sessions that really used the address; it lists 10 of its senders at most
  const ips = Array.isArray(r.ips) ? r.ips.filter((s) => (byCampaign ? arr(s.campaigns).includes(value) : net ? netHit(s.key)
    : [...arr(s.senders), ...arr(s.finding_senders)].some(addrHit) || arr(s.sender_domains).some(domHit) || subjHit(s.subjects))) : null;
  const viaIp = new Set(net ? arr(ips).flatMap((s) => [...arr(s.sessions), ...arr(s.uncredited)]) : []);
  const [ipSenders, ipDomains] = ["senders", "sender_domains"].map((k) => new Set(net ? arr(ips).flatMap((s) => arr(s[k])) : []));
  // One address is not its whole network. The list of addresses of a finding is cut at 16, so when none of them
  // matches, only the rows of Threat IPs can tell; a report without them falls back on the network.
  const single = nets.filter((n) => n.p > (n.v === 6 ? 64 : 24)), wide = nets.filter((n) => !single.includes(n));
  const exact = net && nets.every((n) => n.p === n.bits && ips?.some((s) => overlaps(n, parseNet(s.key))));
  const hits = (some, list) => arr(list).some((x) => some.some((n) => overlaps(n, parseNet(x))));
  const cutList = (x) => !x?.source_ips || (x.n_ips ?? 0) > x.source_ips.length;
  const listsIt = (x) => arr(x?.source_ips).some(netHit);
  const onNet = (list, x) => !listsIt(x) && cutList(x) && hits(single, list);
  const usedNet = (list, x) => net && (listsIt(x) || hits(wide, list) || (!ips && onNet(list, x)));
  let uncertain = 0;
  const byNetwork = new Set();
  const senders = arr(r.senders).filter((s) => whole || (byCampaign ? arr(s.campaigns).includes(value) : addrHit(s.key) || ipSenders.has(s.key) || usedNet(s.networks, s) || subjHit(s.subjects)));
  const domains = arr(r.domains).filter((s) => whole || (byCampaign ? arr(s.campaigns).includes(value) : domHit(s.key) || ipDomains.has(s.key) || usedNet(s.networks, s)));
  const networks = arr(r.networks).filter((s) => (byCampaign ? arr(s.campaigns).includes(value) : netHit(s.key) || arr(s.sender_domains).some(domHit)));
  const mailboxes = arr(r.mailboxes).filter((m) => whole || (byCampaign ? arr(m.campaigns).includes(value) : addrHit(m.address) || arr(m.suspicious_senders).some(addrHit)));
  // an anomaly lists at most 25 of its pairs, so a mailbox also counts what its own row names
  const boxes = kind === "address" ? mailboxes.filter((m) => addrHit(m.address)) : [];
  const wroteTo = new Set(boxes.flatMap((m) => arr(m.suspicious_senders)).map((s) => `snd:${s}`));
  const entityHit = (e) => {
    if (e === entity) return true;
    const [k, id] = splitEntity(e);
    return k === "net" ? netHit(id) : k === "dom" ? domHit(id) : addrHit(id);
  };
  const sessions = r.results.filter((x) => {
    if (whole) return true;
    if (byCampaign) return x.campaign === value;
    if (entityHit(x.entity)) return true;
    const a = model.anomalyOf.get(x.session_id);
    if (a && wroteTo.has(x.entity) && !a.suppressed && a.analysis?.verdict !== "benign") return true;
    if (a && viaIp.has(x.session_id)) return true;
    if (a && onNet(a.features?.nets, a.features)) {
      if (!ips) byNetwork.add(x.session_id);
      else if (!exact) uncertain++;
    }
    if (a && usedNet(a.features?.nets, a.features)) return true;
    return !!a && (arr(a.edges).some((e) => addrHit(e.sender) || addrHit(e.recipient) || subjHit([e.subject])) || (kind === "text" && String(a.display ?? "").toLowerCase().includes(value)));
  }).map((x) => model.sessionRow(x));
  const campaigns = [...new Set([...sessions.map((s) => s.campaign).filter(Boolean), ...boxes.flatMap((m) => arr(m.campaigns))])].sort();
  const received = boxes.length ? { delivered: boxes.reduce((n, m) => n + m.suspicious_delivered, 0), blocked: boxes.reduce((n, m) => n + m.suspicious_blocked, 0) } : null;
  return { q, whole, exactly, ips, senders, domains, networks, mailboxes, campaigns, received, uncertain, byNetwork: byNetwork.size, sessions: sortRows(sessions, { key: "risk", dir: "desc" }),
    maxRisk: sessions.reduce((m, s) => Math.max(m, s.risk ?? -1), -1) };
}
