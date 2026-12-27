// sending.py in the browser: how a session was sent (person, automated, bulk) and what Exchange did
// with it. Descriptions for the reader; the sending mode never changes a score.
import { whole } from "./jsonio.js";
import { STRUCTURAL } from "./parser.js";

const MIN_MESSAGES = 5;

/** `sent` for an own sender (not a forged one); else what happened to the rows: delivered (which may
 * mean Junk), partly_delivered, blocked (every row is final, and none was delivered) or none */
export function outcome(kind, own, status) {
  if (kind === "snd" && own) return "sent";
  const n = (s) => status.get(s) ?? 0;
  const blocked = n("spam") + n("quarantined");
  if (n("delivered")) return blocked || n("failed") ? "partly_delivered" : "delivered";
  let rows = 0;
  for (const [s, k] of status) if (!STRUCTURAL.has(s)) rows += k;
  return blocked && blocked + n("failed") === rows ? "blocked" : "none";
}

/** {mode: person | automated | bulk | mixed | unknown, reasons[]} of a session. `f` holds the
 * features of its fingerprint. */
export function sending(agg, timing, f) {
  const n = agg.messages, as = (mode, ...reasons) => ({ mode, reasons });
  if (agg.kind === "net" || agg.kind === "rcp") return as("unknown", "not one sender");
  if (n < MIN_MESSAGES) return as("unknown", `fewer than ${MIN_MESSAGES} messages`);
  const person = [], auto = [], bulk = [];
  if (f.reply_share >= 0.2) person.push(`${whole(f.reply_share * 100)}% replies or forwards`);
  if (f.n_tpls >= 3 && f.n_tpls >= 0.4 * n) person.push(`${f.n_tpls} different subjects in ${n} messages`);
  if (timing === "interactive" && agg.gap_cv !== null && agg.gap_cv >= 0.7) person.push("irregular gaps of minutes");
  if (timing === "periodic") auto.push("a fixed interval");
  if (timing === "machine") auto.push("gaps of seconds");
  if (f.tpl_top_share >= 0.8) auto.push("one repeated subject");
  if (f.reply_share === 0) auto.push("no replies");
  if (f.n_rcpts >= 20 && f.tpl_top_share >= 0.6) bulk.push(`mostly one subject, ${f.n_rcpts} recipients`);
  if (f.rcpts_per_msg >= 20) bulk.push(`${whole(f.rcpts_per_msg)} recipients per message`);
  if (bulk.length && person.length < 2) return as("bulk", ...bulk);
  if (person.length >= 2 && auto.length >= 2) return as("mixed", ...person, ...auto);
  if (person.length >= 2) return as("person", ...person);
  if (auto.length >= 2) return as("automated", ...auto);
  return as("unknown", "no clear signs");
}
