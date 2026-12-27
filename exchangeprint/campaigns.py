"""Campaigns: sessions that belong together across senders, networks and days, and the mail kill
chain (DESIGN.md section 8).

A candidate session (an attack or abuse match, or a flagged session with a real signal) is given a
small signature. Candidates that share a *band* (a pair or triple of signature parts) are linked,
and so are sessions that a mark ties together: a mailbox and the suspect it wrote to, the senders
of one distributed subject. Campaigns learned from earlier runs keep their band keys, so a campaign
can span days.

The kill chain is read from mail flow alone. Its stages are attempts or inferences, never
confirmed: a trace shows no sign-in, no click and no mailbox rule.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Mapping, Sequence

from .config import Config, is_freemail
from .parser import OK, tpl_words
from .wording import group_key

ATTACK_MIN = 0.6                 # pattern score of a candidate
SESSIONS_MAX = 200
ENTITIES_MAX = 50
RECIPIENTS_MAX = 5000            # remembered to count distinct recipients
EVENTS_MAX = 200                 # kill-chain evidence kept per campaign
OTHER = "(other)"

STAGES = ("recon", "attempt", "delivery", "engagement", "account_misuse", "internal_spread",
          "exfil_or_fraud")
LATE_STAGES = ("account_misuse", "internal_spread", "exfil_or_fraud")
BASIS = {"recon": "attempt", "attempt": "attempt"}          # every other stage: "inferred"
CAVEAT = ("Inferred from mail flow alone: a message trace shows no sign-in, no click and no mailbox "
          "rule. Check the mailbox before you act on it.")

LURED = frozenset({"credential_lure", "payment_lure", "lookalike_domain", "brand_lookalike",
                   "document_lure", "own_domain_spoof", "vip_lookalike", "threat_list",
                   "adaptive_retry", "polymorphic_lure"})
MISUSE = frozenset({"novel_source_net", "recipient_fanout", "volume_spike", "message_burst"})
SPREADING = frozenset({"internal_spread", "external_forwarding", "large_external_send"})


def misuse_of(signals: Mapping[str, int]) -> list[str]:
    """The signals (kind -> severity) of an own mailbox that suggest somebody else uses it. A rush
    of mail alone does not: a monthly invoice run looks like that. It counts beside a new network,
    recipients unknown to everybody here, an account lure, blocked or failed mail, or spreading."""
    beside = {"novel_source_net", "credential_lure", "delivery_failures", "internal_spread",
              "external_forwarding"} & signals.keys()
    if beside or any(signals.get(k, 0) >= 2 for k in ("novel_recipients", "blocked_mail")):
        return [k for k in signals if k in MISUSE]
    return []


def day_of(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d")


@dataclass
class Candidate:
    """A live session that can belong to a campaign."""
    agg: object                              # SessionAgg
    signals: dict[str, int]                  # kind -> severity
    pattern: str                             # top attack or abuse pattern, or ""
    family: str
    confidence: str
    flagged: bool
    key: str                                 # cluster key
    new_nets: Sequence[str] = ()             # networks new for this sender
    signature: dict[str, str] = field(default_factory=dict)
    links: list[str] = field(default_factory=list)      # band keys and explicit links


def signature(agg, signals: dict[str, int], pattern: str, usual) -> dict[str, str]:
    """{P, T, D, N, Z, R}, only the parts that say something. `usual(template)` is true for a
    subject that is common in the baseline."""
    top = min(signals, key=lambda k: -signals[k]) if signals else ""
    sig = {"P": pattern or f"anom:{top}"}
    if agg.kind == "rcp":
        return sig
    tpls = [(-n, t) for t, n in agg.tpls.items() if t and t != OTHER and not usual(t)]
    if tpls:
        sig["T"] = min(tpls)[1]
        kb, z = agg.size_max // 1024, 0
        while kb:
            kb, z = kb >> 1, z + 1
        sig["Z"] = str(z)
    if not agg.own and agg.kind != "net":
        doms = [(-n, d) for d, n in agg.sdoms.items() if d and d != OTHER]
        dom = min(doms)[1] if doms else ""
        if dom:                              # a freemail provider is not a sender
            sig["D"] = min(agg.senders) if is_freemail(dom) and agg.senders else dom
    if not agg.own or "novel_source_net" in signals or "own_domain_spoof" in signals:
        nets = [(-n, x) for x, n in agg.nets.items() if x != OTHER]
        if nets:
            sig["N"] = min(nets)[1]
    if "reply_to_suspect" in agg.marks:
        sig["R"] = "wrote_to_suspect"
    return sig


def band_keys(sig: dict[str, str]) -> list[str]:
    """The band keys of a signature. A band with a missing part is not formed."""
    bands = [("P", "T"), ("P", "D"), ("P", "N"), ("D", "N")]
    if tpl_words(sig.get("T", "")) >= 3:
        bands.insert(0, ("T", "Z"))
    return ["".join(b) + "|" + "|".join(sig[p] for p in b) for b in bands if all(p in sig for p in b)]


# ------------------------------------------------------------------------------ linking

def _delivered_to(agg, box: str, before: float) -> float | None:
    """When a session last delivered to the own mailbox `box` before a time."""
    ts = [v.message.ts for v in agg.msgs for a, s, _ in v.rcpts if a == box and s in OK]
    return max((t for t in ts if t < before), default=None)


def link(cands: Sequence[Candidate], usual, cfg: Config) -> None:
    """Fill in signature and links of every candidate."""
    for c in cands:
        c.signature = signature(c.agg, c.signals, c.pattern, usual)
        c.links = band_keys(c.signature)
        a = c.agg
        c.links.append("S|" + a.session_id)
        if a.kind == "snd" and a.own:
            c.links.append("M|" + a.entity)                  # one mailbox, several sessions
        if "distributed" in a.marks:
            c.links.append("DT|" + a.marks["distributed"]["template"])
        if group_key(a):
            c.links.append("AD|" + group_key(a))             # one linked group of senders
        reply = a.marks.get("reply_to_suspect")
        if reply:
            c.links.append("S|" + reply["suspect_session"])
    lured = [c for c in cands if not c.agg.own and c.agg.kind == "snd" and LURED & c.signals.keys()]
    # a misused mailbox and the last lure it received; a new network alone may be a journey
    for c in cands:
        a = c.agg
        if (a.kind != "snd" or not a.own or "reply_to_suspect" in a.marks
                or not (set(misuse_of(c.signals)) - {"novel_source_net"} or SPREADING & c.signals.keys())):
            continue
        box, best = a.entity[4:], None
        for x in lured:
            t = _delivered_to(x.agg, box, a.end)
            if t is not None and a.start - t <= cfg.chain_window and (
                    best is None or (-t, x.agg.session_id) < best):
                best = (-t, x.agg.session_id)
        if best:
            c.links.append("S|" + best[1])


def groups(cands: Sequence[Candidate], stored: Sequence[dict]) -> list[tuple[list[Candidate], list[dict]]]:
    """Union-find over shared links: [(live members, stored campaigns they join)], in the order of
    the earliest member."""
    parent = list(range(len(stored) + len(cands)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first: dict[str, int] = {}
    keys = [c["keys"] for c in stored] + [c.links for c in cands]
    for i, ks in enumerate(keys):
        for k in ks:
            j = find(first.setdefault(k, i))
            r = find(i)
            if j != r:
                parent[max(j, r)] = min(j, r)
    out: dict[int, tuple[list, list]] = {}
    for i, c in enumerate(cands):
        out.setdefault(find(len(stored) + i), ([], []))[0].append(c)
    for i, c in enumerate(stored):
        if find(i) in out:
            out[find(i)][1].append(c)
    return sorted(out.values(), key=lambda g: (g[0][0].agg.start, g[0][0].agg.entity))


def _qualifies(members: Sequence[Candidate]) -> bool:
    """A new campaign needs a flagged session, and two cluster keys (a source network is only a
    copy), two days, a link between sessions, or a high-confidence attack."""
    if not any(c.flagged for c in members):
        return False
    if len({c.key for c in members if c.agg.kind != "net"}) >= 2:
        return True
    if len({day_of(c.agg.start) for c in members}) >= 2:
        return True
    if any(c.family == "attack" and c.confidence == "high" for c in members):
        return True
    sids = {c.agg.session_id for c in members}
    return any(k[:2] == "S|" and k[2:] in sids - {c.agg.session_id} for c in members for k in c.links)


# ------------------------------------------------------------------------------ kill chain

def _first(agg, after: float = 0.0, pred=lambda m: True) -> float:
    """The first message of a session after a time (and satisfying pred), else its first."""
    ts = [v.message.ts for v in agg.msgs if pred(v.message)]
    return min((t for t in ts if t > after), default=min(ts, default=agg.start))


def _peak(agg, after: float, window: float, pred=lambda m: True) -> float:
    """When the busiest `window` seconds of a session begin, after a time if it goes on after it:
    that is when a burst or a fan-out happened."""
    ts = [v.message.ts for v in agg.msgs if pred(v.message)]
    ts = [t for t in ts if t > after] or ts
    best, start, first = 0, agg.start, 0
    for i, t in enumerate(ts):
        while t - ts[first] > window:
            first += 1
        if i - first + 1 > best:
            best, start = i - first + 1, ts[first]
    return start


def _outbound(m) -> bool:
    return m.direction == "outbound"


def _misuse_ts(c: Candidate, after: float, cfg: Config) -> float:
    """The first evidence of misuse: mail from the new network, or the start of the rush."""
    ts = []
    if c.new_nets:
        ts.append(_first(c.agg, after, lambda m: m.net in c.new_nets))
    if set(misuse_of(c.signals)) - {"novel_source_net"}:
        ts.append(_peak(c.agg, after, cfg.burst_window))
    return min(ts, default=c.agg.start)


def _exfil_ts(c: Candidate, kinds: Sequence[str], after: float, cfg: Config) -> float:
    """The first forwarded message, the start of the outside fan-out or the largest message."""
    a, ts = c.agg, []
    if "external_forwarding" in kinds:
        to = a.marks["forwarding"]["to"]
        ts.append(_first(a, after, lambda m: any(r[0] == to for r in m.rcpts)))
    if "recipient_fanout" in kinds:
        ts.append(_peak(a, after, 3600, _outbound))
    if "large_external_send" in kinds:
        top = max((v.message.size for v in a.msgs if _outbound(v.message)), default=0)
        ts.append(_first(a, after, lambda m: _outbound(m) and m.size == top))
    return min(ts)


def _spread_ts(agg, after: float) -> float:
    """The first copy of the subject that reached most own mailboxes."""
    tpl = min(agg.tpl_own_rcpts, key=lambda t: (-agg.tpl_own_rcpts[t], t), default="")
    return _first(agg, after, lambda m: m.direction == "internal" and m.tpl == tpl)


def _rows(n: int) -> str:
    return f"{n} row{'s' if n != 1 else ''}"


def stage_events(members: Sequence[Candidate], cfg: Config) -> list[dict]:
    """The kill-chain evidence of the members: [{stage, ts, session_id, what, suspect}], `suspect`
    being the session that an engagement answers."""
    ev: list[dict] = []

    def add(stage: str, c: Candidate, ts: float, what: str, suspect: str = "") -> None:
        ev.append({"stage": stage, "ts": ts, "session_id": c.agg.session_id, "what": what,
                   "suspect": suspect})

    engaged: dict[str, float] = {}
    for c in members:
        a = c.agg
        reply = a.marks.get("reply_to_suspect") if a.kind == "snd" and a.own else None
        if reply:
            ts = _first(a, pred=lambda m, to=reply["to"]: any(r[0] == to for r in m.rcpts))
            engaged[a.entity] = min(ts, engaged.get(a.entity, ts))
            add("engagement", c, ts, f"{a.display} wrote to {reply['to']}",
                reply["suspect_session"])
    for c in members:
        a = c.agg
        if a.kind != "snd":
            continue                         # copies show the same messages again
        if not a.own or "own_domain_spoof" in c.signals:
            if "recipient_harvest" in c.signals:
                add("recon", c, a.start, f"{a.n_failed_rcpts} recipients failed for {a.display}")
            if a.first_block is not None:
                n = a.status.get("spam", 0) + a.status.get("quarantined", 0)
                add("attempt", c, a.first_block, f"{_rows(n)} from {a.display} blocked")
            if a.first_ok is not None and (LURED & c.signals.keys() or c.flagged):
                add("delivery", c, a.first_ok, f"{_rows(a.status.get('delivered', 0))} from "
                    f"{a.display} delivered (may be in Junk)")
            continue
        after = engaged.get(a.entity, 0.0)
        misuse = misuse_of(c.signals)
        if misuse:
            add("account_misuse", c, _misuse_ts(c, after, cfg),
                f"{a.display}: {', '.join(misuse).replace('_', ' ')}")
        if "internal_spread" in c.signals:
            add("internal_spread", c, _spread_ts(a, after),
                f"{a.display} sent one subject to many colleagues")
        out = [k for k in ("external_forwarding", "large_external_send") if k in c.signals]
        if "recipient_fanout" in misuse and a.entity in engaged:
            out.append("recipient_fanout")
        if out:
            add("exfil_or_fraud", c, _exfil_ts(c, out, after, cfg),
                f"{a.display}: {', '.join(out).replace('_', ' ')} to external recipients")
    ev.sort(key=lambda e: (e["ts"], STAGES.index(e["stage"]), e["session_id"]))
    return ev[:EVENTS_MAX]


def kill_chain(events: Sequence[dict], cfg: Config) -> dict | None:
    """The chain of a campaign, or None with fewer than two stages. The delivery is that of the
    mail somebody answered, when there is an answer. Every later stage takes its earliest evidence
    after the stage it builds on; without any, its earliest."""
    if len({e["stage"] for e in events}) < 2:
        return None
    chosen: dict[str, dict] = {}
    for stage in STAGES:
        have = [e for e in events if e["stage"] == stage]
        if not have:
            continue
        if stage == "delivery":
            answered = {e["suspect"] for e in events if e["suspect"]}
            have = [e for e in have if e["session_id"] in answered] or have
        after = 0.0
        if stage == "engagement" and "delivery" in chosen:
            after = chosen["delivery"]["ts"]
        elif stage in LATE_STAGES and "engagement" in chosen:
            after = chosen["engagement"]["ts"]
        chosen[stage] = next((e for e in have if e["ts"] > after), have[0])
    full = False
    if "delivery" in chosen and "engagement" in chosen:
        t0, t1 = chosen["delivery"]["ts"], chosen["engagement"]["ts"]
        full = t0 < t1 and any(s in chosen and t1 < chosen[s]["ts"] <= t0 + cfg.chain_window
                                for s in LATE_STAGES)
    ts = [e["ts"] for e in chosen.values()]
    return {"stages": [{"stage": s, "ts": chosen[s]["ts"], "basis": BASIS.get(s, "inferred"),
                        "session_id": chosen[s]["session_id"], "what": chosen[s]["what"]}
                       for s in STAGES if s in chosen],
            "missing": [s for s in STAGES if s not in chosen], "full_chain": full,
            "elapsed_s": round(max(ts) - min(ts), 6), "caveat": CAVEAT}


# ------------------------------------------------------------------------------ campaigns

def _union(a: Iterable[str], b: Iterable[str], cap: int | None = None) -> list[str]:
    return sorted(set(a) | set(b))[:cap]


def _entity_of(sid: str) -> str:
    return sid[:sid.rindex("@")]


def _absorb(old: Sequence[dict], members: Sequence[Candidate], cid: str, cfg: Config) -> dict:
    """The campaign of these live members and the stored campaigns they join. Windows can overlap,
    and a window that begins in the middle of a session gives it another id: a live session that
    overlaps a stored one of the same entity is not new, and only its other messages count."""
    spans = {sid: tuple(x) for c in old for sid, x in c["spans"].items()}
    by_entity: dict[str, list[tuple[float, float]]] = {}
    for sid, x in spans.items():
        by_entity.setdefault(_entity_of(sid), []).append(x)

    def seen(entity: str, start: float, end: float) -> bool:
        return any(start <= hi and end >= lo for lo, hi in by_entity.get(entity, ()))

    new = [c for c in members if not seen(c.agg.entity, c.agg.start, c.agg.end)]
    prim = [c.agg for c in members if c.agg.kind == "snd"] or [c.agg for c in members]
    fresh = [m for a in prim for m in (v.message for v in a.msgs) if not seen(a.entity, m.ts, m.ts)]
    told = {(_entity_of(e["session_id"]), e["stage"]) for c in old for e in c["events"]}
    events = [e for c in old for e in c["events"]]
    for e in stage_events(members, cfg):
        entity = _entity_of(e["session_id"])
        if (entity, e["stage"]) not in told or not seen(entity, e["ts"], e["ts"]):
            events.append(e)
    for c in members:
        lo, hi = spans.get(c.agg.session_id, (c.agg.start, c.agg.end))
        spans[c.agg.session_id] = (min(lo, c.agg.start), max(hi, c.agg.end))
    patterns: dict[str, int] = {}
    for c in old:
        for p, n in c["patterns"].items():
            patterns[p] = patterns.get(p, 0) + n
    for c in new:
        if c.pattern:
            patterns[c.pattern] = patterns.get(c.pattern, 0) + 1

    def merged(name: str, values: Iterable[str], cap: int | None = None) -> list[str]:
        return _union((x for c in old for x in c[name]), values, cap)

    founder = members[0].signature
    return {
        "id": cid, "patterns": patterns, "signature": old[0]["signature"] if old else founder,
        "keys": merged("keys", (k for c in members for k in c.links)),
        "attack": any(c["attack"] for c in old) or any(
            c.family == "attack" and c.flagged and c.agg.kind != "net" for c in members),
        "first_seen": min([c["first_seen"] for c in old] + [c.agg.start for c in members]),
        "last_seen": max([c["last_seen"] for c in old] + [c.agg.end for c in members]),
        "days": merged("days", (day_of(c.agg.start) for c in new)),
        "sessions": sum(c["sessions"] for c in old) + len(new),
        "entities": merged("entities", (c.agg.entity for c in members)),
        "cluster_keys": merged("cluster_keys", (c.key for c in members if c.agg.kind != "net")),
        "sender_domains": merged("sender_domains", (d for a in prim if not a.own for d in a.sdoms
                                                    if d and d != OTHER)),
        "networks": merged("networks", (n for c in members if not c.agg.own or "N" in c.signature
                                        for n in c.agg.nets if n != OTHER)),
        "recipients": merged("recipients", (r[0] for a in prim for v in a.msgs
                                            if v.message.direction in ("inbound", "internal")
                                            for r in v.rcpts if r[1] in OK), RECIPIENTS_MAX),
        "delivered": sum(c["delivered"] for c in old) + sum(m.n_ok for m in fresh),
        "blocked": sum(c["blocked"] for c in old) + sum(m.n_blocked for m in fresh),
        "events": sorted(events, key=lambda e: (e["ts"], STAGES.index(e["stage"]),
                                                e["session_id"]))[:EVENTS_MAX],
        "spans": {sid: list(spans[sid]) for sid in sorted(spans)},
        "max_risk": max((c["max_risk"] for c in old), default=0)}


def _number(cid: str) -> int:
    return int(cid[1:])


def build(cands: Sequence[Candidate], stored: Sequence[dict], usual,
          cfg: Config) -> tuple[list[dict], dict[str, dict], list[dict]]:
    """(campaigns with live sessions, {session id: its campaign}, the stored list after this run).
    `cands` come in (start, entity) order. The stored campaigns are not changed; the caller
    keeps the third value only when it learns."""
    link(cands, usual, cfg)
    last = max((_number(c["id"]) for c in stored), default=0)
    live, member, gone = [], {}, set()
    for members, old in groups(cands, stored):
        if not old and not _qualifies(members):
            continue
        old = sorted(old, key=lambda c: _number(c["id"]))       # merged under the lowest number
        if not old:
            last += 1
        c = _absorb(old, members, old[0]["id"] if old else f"K{last:04d}", cfg)
        gone.update(x["id"] for x in old)
        live.append(c)
        for m in members:
            member[m.agg.session_id] = c
    after = [c for c in stored if c["id"] not in gone] + live
    return live, member, sorted(after, key=lambda c: _number(c["id"]))


def evict(stored: Sequence[dict], now: float, cfg: Config) -> list[dict]:
    return [c for c in stored if now - c["last_seen"] <= cfg.campaign_ttl_days * 86400]


def is_wide(c: dict) -> bool:
    """Two or more days or cluster keys."""
    return len(c["days"]) >= 2 or len(c["cluster_keys"]) >= 2


def report_dict(c: dict, live_ids: set, stored_ids: set, chain: dict | None) -> dict:
    """The report form: capped lists, this window's sessions first."""
    ids = [s for s in c["spans"] if s in live_ids]
    rest = [s for s in c["spans"] if s not in live_ids]
    return {"id": c["id"], "status": "active", "new": c["id"] not in stored_ids, "patterns": dict(c["patterns"]),
            "signature": dict(c["signature"]), "first_seen": c["first_seen"], "last_seen": c["last_seen"],
            "days": list(c["days"]), "sessions": c["sessions"], "entities": c["entities"][:ENTITIES_MAX],
            "n_entities": len(c["entities"]), "sender_domains": c["sender_domains"][:ENTITIES_MAX],
            "networks": c["networks"][:ENTITIES_MAX], "recipients_hit": len(c["recipients"]),
            "delivered": c["delivered"], "blocked": c["blocked"], "max_risk": c["max_risk"],
            "kill_chain": chain, "session_ids": (ids + rest)[:SESSIONS_MAX]}
