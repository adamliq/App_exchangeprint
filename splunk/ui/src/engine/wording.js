// wording.py in the browser: many wordings of one lure, and changes made after a block (DESIGN.md
// section 17). Behaviour only: nothing here says that AI was used, and words such as "ChatGPT" in a
// subject count for nothing.
import { isFreemail, localOf, push } from "./config.js";
import { BLOCKED } from "./parser.js";
import { cmpStr, sorted } from "./pystr.js";

// lure -> theme. Urgency alone is no theme.
const THEMES = { credential: "credential", bank_details: "money", giftcard: "money", payment: "money",
  payroll: "money", document: "document", delivery: "delivery" };
const RUN_GAP = 86400;             // seconds of silence that end a run of mail
const COMPARED = 300;              // messages of a run in which varied wording is looked for, the first ones
const COMPARISONS = 45000;         // of two subjects per run; after them a subject not seen before has no wording
const SAME_WORDS = 0.5;            // share of common words (Dice) that makes two subjects one wording
const FRAME_SHARE = 0.5;           // share of the subjects with one common pair of neighbouring words: mail merge
const THEME_SHARE = 0.5;           // share of the messages that name the theme
const NET_SHARE = 0.75;            // of a network's inbound mail that is about the theme
const LINK_RCPTS = 3;              // common mailboxes, and different recipient lists on both sides, that link a sender to a blocked one
const LOOK_BACK = 50;              // latest blocked senders per mailbox looked at for that
const BLOCKED_SHARE = 0.6;         // of the rows before a change
const PAUSE = 600;                 // seconds after which an old source with a new wording starts a new round
const PACE_WINDOW = 600;
const NAMES_MAX = 5;               // recipients of a message whose names are looked for in its subject
export const NAMED_MIN = 3;        // different names that make a run personalised
const ROUNDS = 8, SAMPLES = 6;

const NOT_NAME = /[^a-z]+/;
// scripts written without blanks: Thai to Myanmar, Khmer, kana, Han
const UNSPACED = /[\u0e00-\u109f\u1780-\u17ff\u3040-\u30ff\u3400-\u9fff]/;
const BLANKS = ["#", "@", "~"];

const bump = (map, key, n = 1) => { map.set(key, (map.get(key) ?? 0) + n); };
const total = (list, of) => list.reduce((n, x) => n + of(x), 0);
const range = (a, b) => Array.from({ length: b - a }, (_, i) => a + i);
const distinct = (list, of) => new Set(list.map(of)).size;
const isPublic = (m) => m.ipc === "public";
const themesOf = (m) => new Set(m.lures.filter((k) => k in THEMES).map((k) => THEMES[k]));

/** [words of a subject template that can carry a wording, the recipient names left out] */
export function wordsOf(tpl, rcpts = []) {
  const names = new Set();
  if (rcpts.length <= NAMES_MAX) {
    for (const r of rcpts) for (const w of localOf(r[0]).split(NOT_NAME)) if (w.length > 2) names.add(w);
  }
  const out = [], named = [];
  for (const w of tpl.split(" ")) {
    if (names.has(w)) named.push(w);
    else if (w && !BLANKS.includes(w)) {
      const chars = UNSPACED.test(w) ? [...w] : [];
      if (chars.length > 2) for (let i = 0; i < chars.length - 1; i++) out.push(chars[i] + chars[i + 1]);
      else out.push(w);
    }
  }
  return [out, named];
}

/** Half of the words in common, or a common beginning and end that make up half of the longer one. */
export function sameWording(a, b) {
  const x = new Set(a), y = new Set(b);
  let both = 0;
  for (const w of x) both += y.has(w);
  if (2 * both >= SAME_WORDS * (x.size + y.size)) return true;
  const n = Math.min(a.length, b.length);
  let head = 0, tail = 0;
  while (head < n && a[head] === b[head]) head++;
  while (tail < n - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  return 2 * (head + tail) >= Math.max(a.length, b.length);
}

/** One pair of neighbouring words, or one first word, stands in half of the texts. */
export function framed(texts) {
  const seen = new Map();
  for (const t of texts) for (const p of new Set(t.map((w, i) => `${i ? t[i - 1] : "^"} ${w}`))) bump(seen, p);
  let most = 0;
  for (const n of seen.values()) most = Math.max(most, n);
  return most >= FRAME_SHARE * texts.length;
}

/** The inbound mail of one sender without history. */
class Unit {
  constructor(m) {
    this.sreg = m.sreg;
    this.free = isFreemail(m.sreg);
    this.msgs = [];
    this.themes = new Map();
    this.rcpts = new Set();
    this.stopped = new Set();                      // mailboxes for which a copy was blocked
    this.first_block = this.last_block = null;
  }

  add(m) {
    this.msgs.push(m);
    for (const t of themesOf(m)) bump(this.themes, t);
    for (const [addr, st] of m.rcpts) {
      this.rcpts.add(addr);
      if (BLOCKED.has(st)) {
        this.stopped.add(addr);
        this.last_block = m.ts;
        this.first_block ??= m.ts;
      }
    }
  }

  /** Different recipient lists: any number of messages to one distribution list is one. */
  lists() {
    return distinct(this.msgs, (m) => sorted(new Set(m.rcpts.map((r) => r[0]))).join("\n"));
  }

  about() {
    return sorted([...this.themes].filter(([, n]) => n >= THEME_SHARE * this.msgs.length).map(([t]) => t));
  }
}

/** [senders without history, the inbound messages per public network] */
function unitsOf(messages, profiles, ctx, wroteTo) {
  const units = new Map(), perNet = new Map(), least = ctx.cfg.min_history;
  for (const m of messages) {
    if (m.direction !== "inbound" || !m.sender || m.bounce) continue;
    if (isPublic(m)) bump(perNet, m.net);
    if (ctx.target && m.reply) continue;           // perhaps an answer to mail that is not here
    if (!units.has(m.sender_key)) {
      const stranger = profiles.history(`snd:${m.sender_key}`) < least
        && (isFreemail(m.sreg) || profiles.history(`dom:${m.sreg}`) < least)
        && !wroteTo(m.sender, m.ts) && !profiles.wasContacted(m.sender);
      units.set(m.sender_key, stranger ? new Unit(m) : null);
    }
    units.get(m.sender_key)?.add(m);
  }
  return [[...units.values()].filter(Boolean), perNet];
}

/** [[linked units, what links them]]: one domain; one network that is new here and sends little else;
 * or the mailboxes that got a blocked copy, for senders on the same theme. Everybody who writes to one
 * distribution list has its mailboxes in common, so both sides must have chosen theirs. */
function groupsOf(units, perNet, profiles, ctx) {
  const parent = units.map((_, i) => i), why = [];
  const find = (i) => {
    while (parent[i] !== i) i = parent[i] = parent[parent[i]];
    return i;
  };
  const join = (i, j, basis) => {
    const a = find(i), b = find(j);
    if (a === b) return;
    parent[Math.max(a, b)] = Math.min(a, b);
    why.push([i, basis]);
  };
  const first = new Map(), on = new Map(), share = new Map();
  units.forEach((u, i) => {
    if (u.free) return;
    if (first.has(u.sreg)) join(first.get(u.sreg), i, "domain");
    else first.set(u.sreg, i);
  });
  units.forEach((u, i) => {
    if (u.free) return;
    const nets = new Map();
    for (const m of u.msgs) if (isPublic(m)) bump(nets, m.net);
    for (const t of u.about()) {
      for (const [net, n] of nets) {
        push(on, `${t} ${net}`, i);
        bump(share, `${t} ${net}`, n);
      }
    }
  });
  for (const [key, who] of on) {
    const net = key.slice(key.indexOf(" ") + 1);
    if (who.length > 1 && share.get(key) >= NET_SHARE * perNet.get(net) && !profiles.popularity("nets", net)) {
      for (const i of who.slice(1)) join(who[0], i, "network");
    }
  }
  const stopped = new Map();                       // "theme mailbox" -> units with a blocked copy
  units.forEach((u, i) => {                        // units come in the order of their first message
    for (const t of u.about()) {
      const common = new Map();
      for (const r of u.rcpts) for (const j of (stopped.get(`${t} ${r}`) ?? []).slice(-LOOK_BACK)) bump(common, j);
      for (const [j, n] of [...common].sort((a, b) => a[0] - b[0])) {
        const x = units[j], start = u.msgs[0].ts;
        if (n >= LINK_RCPTS && 2 * n >= Math.max(x.stopped.size, u.rcpts.size)
            && x.first_block < start && start <= x.last_block + ctx.cfg.after_block_window
            && Math.min(u.lists(), x.lists()) >= LINK_RCPTS) join(j, i, "recipients");
      }
      for (const r of u.stopped) push(stopped, `${t} ${r}`, i);
    }
  });
  const out = new Map();
  units.forEach((u, i) => {
    const r = find(i);
    if (!out.has(r)) out.set(r, [[], new Set()]);
    out.get(r)[0].push(u);
  });
  for (const [i, basis] of why) out.get(find(i))[1].add(basis);
  return [...out.values()].map(([us, b]) => [us, sorted(b)]);
}

/** The messages of a group in time order, cut where it is silent for a day. */
function runsOf(units) {
  const ms = units.length === 1 ? units[0].msgs
    : units.flatMap((u) => u.msgs).sort((a, b) => a.ts - b.ts || cmpStr(a.key, b.key));
  const runs = [[ms[0]]];
  for (const m of ms.slice(1)) {
    if (m.ts - runs.at(-1).at(-1).ts > RUN_GAP) runs.push([]);
    runs.at(-1).push(m);
  }
  return runs;
}

/** The subjects of a run, sorted into wordings. `of`: message key -> wording. `skipped`: messages without
 * one because the comparisons were used up. */
class Wordings {
  constructor(ms) {
    this.of = new Map();
    this.texts = new Map();                        // text -> [words, wording]
    this.leaders = [];
    this.names = new Set();
    this.skipped = 0;
    let left = COMPARISONS;
    for (const m of ms) {
      const [words, named] = wordsOf(m.tpl, m.rcpts);
      for (const w of named) this.names.add(w);
      if (!words.length) continue;
      const text = words.join(" ");
      if (!this.texts.has(text)) {
        if (left <= 0) {
          this.skipped++;
          continue;
        }
        let i = this.leaders.findIndex((x) => sameWording(x, words));
        if (i < 0) i = this.leaders.push(words) - 1;
        this.texts.set(text, [words, i]);
        left -= i + 1;
      }
      this.of.set(m.key, this.texts.get(text)[1]);
    }
  }
}

/** [the theme that at least half of the messages name, how many name it], or ["", 0]. */
function themeOf(ms) {
  const seen = new Map();
  for (const m of ms) for (const t of themesOf(m)) bump(seen, t);
  const best = [...seen].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0]))[0];
  return best && best[1] >= THEME_SHARE * ms.length ? best : ["", 0];
}

/** The first redacted subject of each wording. */
function samplesOf(ms, w) {
  const out = new Map();
  for (const m of ms) if (w.of.has(m.key) && m.subject && !out.has(w.of.get(m.key))) out.set(w.of.get(m.key), m.subject);
  return [...out.values()].slice(0, SAMPLES);
}

/** What both marks say about a run. */
const factsOf = (run, compared, [theme, themed], basis) => ({ theme, themed, linked_by: basis, first_sender: run[0].sender, messages: run.length,
  compared, recipients: new Set(run.flatMap((m) => m.rcpts.map((r) => r[0]))).size,
  senders: distinct(run, (m) => m.sender_key), domains: distinct(run, (m) => m.sreg),
  networks: distinct(run.filter(isPublic), (m) => m.net), delivered: total(run, (m) => m.n_ok), blocked: total(run, (m) => m.n_blocked) });

/** Most subjects of the run are worded differently, and without a common frame. */
function variedOf(run, basis, cfg, maxDistinct) {
  const ms = run.slice(0, COMPARED);
  if (run.length < cfg.varied_wordings || distinct(ms, (m) => m.tpl) < cfg.varied_wordings) return null;
  const w = new Wordings(ms), theme = themeOf(ms), n = w.leaders.length, facts = factsOf(run, ms.length, theme, basis);
  if (n < cfg.varied_wordings || n < cfg.varied_share * ms.length || facts.recipients < cfg.varied_recipients
      || framed([...w.texts.values()].map((x) => x[0])) || !theme[0] && facts.senders > 1) return null;
  if (basis.length === 1 && basis[0] === "domain" && 2 * facts.senders > run.length
      && facts.blocked < cfg.adapt_blocked) return null;           // the people of one firm, each with a letter or two
  const pace = maxDistinct(ms.filter((m) => w.of.has(m.key)).map((m) => [m.ts, w.of.get(m.key)]), PACE_WINDOW);
  return { ...facts, wordings: n, max_wordings_10m: pace, names: w.names.size, samples: samplesOf(ms, w) };
}

const CHANGES = ["wording", "sender", "domain", "network"];

/** [{at, changed, msgs}], `at` where in the run it begins: a round begins with a source (address and network) that is new to the run, and when
 * a known one comes back after a pause with a wording that is new. */
function roundsOf(ms, w) {
  const seen = Object.fromEntries(CHANGES.map((k) => [k, new Set()]));
  const rounds = [], last = new Map();
  let before = null;
  for (const [at, m] of ms.entries()) {
    const has = { wording: w.of.get(m.key) ?? null, sender: m.sender_key, domain: m.sreg, network: isPublic(m) ? m.net : null };
    const known = CHANGES.filter((k) => has[k] !== null), fresh = known.filter((k) => !seen[k].has(has[k]));
    const source = `${m.sender_key}\n${m.net}`;
    let r = last.get(source);
    if (!r || fresh.includes("wording") && before !== null && m.ts - before > PAUSE) {
      r = { at, changed: fresh, msgs: [] };
      last.set(source, r);
      rounds.push(r);
    }
    r.msgs.push(m);
    for (const k of known) seen[k].add(has[k]);
    before = m.ts;
  }
  return rounds;
}

const okOf = (ms) => total(ms, (m) => m.n_ok);
const blockedOf = (ms) => total(ms, (m) => m.n_blocked);

/** Most of the mail was blocked; then a source or the wording changed, the old ones fell silent, and
 * most of the mail was delivered. */
function adaptedOf(run, basis, cfg) {
  const theme = themeOf(run);
  if (!theme[0] || distinct(run, (m) => m.tpl) < 2) return null;     // one subject from many sources is `distributed`
  const w = new Wordings(run), rounds = roundsOf(run, w);
  const hits = [];                                 // [first, last] round from the last block to the one that decides
  const boxes = new Map();                         // mailboxes with a blocked copy, among run[lo..hi)
  let lo = 0, hi = 0, stopped = 0, through = 0;
  let silent = -Infinity, lastStop = -1;           // end of the earlier rounds; the last of them with a block
  const count = (m, sign) => {
    stopped += sign * m.n_blocked;
    through += sign * m.n_ok;
    for (const [a, st] of m.rcpts) {
      if (!BLOCKED.has(st)) continue;
      bump(boxes, a, sign);
      if (!boxes.get(a)) boxes.delete(a);
    }
  };
  rounds.forEach((r, i) => {
    const start = r.msgs[0].ts, got = okOf(r.msgs), held = blockedOf(r.msgs);
    while (hi < r.at) count(run[hi++], 1);                 // the mail before the round
    while (lo < hi && start - run[lo].ts > cfg.after_block_window) count(run[lo++], -1);
    if (r.changed.length && silent <= start && lastStop > (hits.at(-1)?.[1] ?? -1)        // else still the same way through
        && boxes.size >= cfg.adapt_blocked && stopped >= BLOCKED_SHARE * (stopped + through)
        && got >= cfg.adapt_blocked && got >= BLOCKED_SHARE * (got + held)) hits.push([lastStop + 1, i]);
    silent = Math.max(silent, r.msgs.at(-1).ts);
    if (held) lastStop = i;
  });
  if (!hits.length) return null;
  const fresh = hits.flatMap(([a, b]) => range(a, b + 1)), seen = new Set(fresh.filter((i) => rounds[i].msgs.some((m) => m.n_ok)));
  const start = hits[0][0], before = rounds.slice(0, start).flatMap((r) => r.msgs), after = rounds.slice(start).flatMap((r) => r.msgs);
  const earliest = (list) => list.reduce((t, m) => Math.min(t, m.ts), Infinity);
  // the first try, what got through, what was blocked just before, then the others as they come
  const listed = [...new Set([0, ...seen, ...hits.map(([a]) => a - 1), ...range(0, Math.min(ROUNDS, rounds.length))])].slice(0, ROUNDS);
  return { ...factsOf(run, run.length - w.skipped, theme, basis),
    changed: CHANGES.filter((k) => fresh.some((i) => rounds[i].changed.includes(k))),
    times: hits.length, n_rounds: rounds.length, blocked_before: blockedOf(before), delivered_after: okOf(after),
    first_block: earliest(before.filter((m) => m.n_blocked)), first_ok: earliest(after.filter((m) => m.n_ok)),
    rounds: listed.sort((a, b) => a - b).map((i) => roundDict(i, rounds[i], w, seen.has(i))) };
}

function roundDict(i, { msgs, changed }, w, adapted) {
  const m = msgs[0];
  return { n: i + 1, start: m.ts, end: msgs.at(-1).ts, sender: m.sender, network: isPublic(m) ? m.net : "", messages: msgs.length,
    delivered: okOf(msgs), blocked: blockedOf(msgs), wordings: new Set(msgs.filter((x) => w.of.has(x.key)).map((x) => w.of.get(x.key))).size,
    subject: msgs.find((x) => x.subject)?.subject ?? "", changed, adapted };
}

/** Put `varied` and `adapted` on the sessions whose mail they are about; on copies (dom:, net:) only when
 * they are about half of their mail. Nothing without subjects, nor while the first baseline is built. */
export function markWordings(aggs, messages, profiles, ctx, wroteTo, maxDistinct) {
  const cfg = ctx.cfg;
  if (cfg.subject_mode === "none" || !profiles.n_sessions && !ctx.cold) return;
  const [units, perNet] = unitsOf(messages, profiles, ctx, wroteTo);
  const hit = { varied: new Map(), adapted: new Map() };
  const put = (name, info, ms) => { if (info) for (const m of ms) hit[name].set(m.key, info); };
  for (const [group, basis] of groupsOf(units, perNet, profiles, ctx)) {
    for (const run of runsOf(group)) {
      put("varied", variedOf(run, basis, cfg, maxDistinct), run);
      if (!run.some((m) => m.n_blocked) || !run.some((m) => m.n_ok)) continue;
      put("adapted", adaptedOf(run, basis, cfg), run);
    }
    if (group.length > 1) for (const u of group) for (const part of runsOf([u])) {      // repeats of linked senders hide nobody
      if (!part.some((m) => hit.varied.has(m.key))) put("varied", variedOf(part, [], cfg, maxDistinct), part);
    }
  }
  for (const [name, byKey] of Object.entries(hit)) {
    if (!byKey.size) continue;
    for (const a of aggs) {
      if (a.kind === "rcp") continue;
      const got = a.msgs.map((v) => byKey.get(v.message.key)).filter(Boolean);
      if (got.length && (a.kind === "snd" || 2 * got.length >= a.messages)) a.marks[name] = { ...got[0] };
    }
  }
}

/** What the sessions of one linked group share (campaigns), or "". */
export function groupKey(a) {
  const m = a.marks.adapted ?? a.marks.varied;
  return m?.theme ? `${m.theme}|${m.first_sender}` : "";
}
