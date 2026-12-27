// sessionize.py in the browser: messages -> entity views -> activity sessions.
//
// Every message is seen by its sender (`snd:`, the primary view) and by up to three kinds of copy:
// the external sender domain (`dom:`), the source network of inbound mail (`net:`) and each own
// mailbox that received it (`rcp:`). Each view is cut into sessions on its own.
//
// View: {entity, message, rcpts [[address, status, ts]]}: the rows of the message that it sees.
// Session: {session_id, entity, kind, start, end, views []}.
import { isFreemail, push, subnetOf } from "./config.js";
import { STRUCTURAL } from "./parser.js";
import { cmpStr, sorted } from "./pystr.js";

export const KINDS = ["snd", "dom", "net", "rcp"];
export const BOUNCE_ENTITY = "snd:<>";

/** `entity@YYYYMMDDTHHMMSSZ` (UTC, whole seconds, rounded down). */
export const sessionId = (entity, start) =>
  `${entity}@${new Date(Math.floor(start) * 1000).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z`;

/** The primary view first, then the copies. */
export function views(m) {
  const view = (entity, rcpts = m.rcpts) => ({ entity, message: m, rcpts });
  const out = [view(m.sender ? "snd:" + m.sender_key : BOUNCE_ENTITY)];
  if (m.sender && !m.own && m.sreg && !isFreemail(m.sreg)) out.push(view("dom:" + m.sreg));
  if (m.direction !== "inbound") return out;
  if (m.ipc === "public" && m.sender) out.push(view("net:" + subnetOf(m.ip)));
  for (const r of m.rcpts) if (!STRUCTURAL.has(r[1])) out.push(view("rcp:" + r[0], [r]));
  return out;
}

/** The size rules of the copy views (a primary session is always kept). */
function kept(s, cfg) {
  const several = (field) => s.views.some((v) => v.message[field] !== s.views[0].message[field]);
  if (s.kind === "dom") return several("sender_key");
  if (s.kind === "net") return several("sreg");
  return s.kind !== "rcp" || s.views.length >= cfg.min_events_rcp;
}

/** Cut each entity's messages when idle for more than `idle_gap` or longer than `max_session`.
 * Sessions come out ordered by (start, entity). `wanted(entity)`: leave out others. */
export function sessionize(messages, cfg, wanted = null) {
  const byEntity = new Map();
  for (const m of messages) for (const v of views(m)) push(byEntity, v.entity, v);
  const out = [];
  for (const entity of sorted(byEntity.keys())) {
    if (wanted && !wanted(entity)) continue;
    let cur = null;
    const seen = byEntity.get(entity)
      .sort((a, b) => a.message.ts - b.message.ts || cmpStr(a.message.key, b.message.key));
    for (const v of seen) {
      const ts = v.message.ts;
      if (!cur || ts - cur.end > cfg.idle_gap || ts - cur.start > cfg.max_session) {
        cur = { session_id: sessionId(entity, ts), entity, kind: entity.slice(0, 3), start: ts, end: ts, views: [] };
        out.push(cur);
      }
      cur.views.push(v);
      cur.end = ts;
    }
  }
  return out.filter((s) => kept(s, cfg)).sort((a, b) => a.start - b.start || cmpStr(a.entity, b.entity));
}
