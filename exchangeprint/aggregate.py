"""Session -> SessionAgg: exact counts, capped counters, pace, edges; then the marks that need
more than one session (one template from many domains, delivered after a block, forwarding, a
reply to a suspect).

Caps cut evidence, never counts: a counter keeps its 256 busiest keys and folds the rest into
``(other)``, while the ``n_*`` fields are exact. Pace is measured over messages, never rows: one
message to 200 people is one event.
"""
from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Sequence

from .config import Context, domain_of, is_freemail, registrable
from .lexicons import STRONG_LURES
from .messages import Message
from .parser import BLOCKED, FAILED, OK, tpl_words
from .sessionize import Session, View, sessionize

if TYPE_CHECKING:  # pragma: no cover
    from .baseline import Profiles

OTHER = "(other)"
MAX_KEYS = 256
MAX_EDGES = 25
MAX_RELATED = 16
HOUR = 3600
MIN_PERIOD = 60.0           # seconds; a faster regular stream is a queue being emptied
ROUTINE_DAYS = 4            # a template on this many days of a first baseline is routine mail


@dataclass(slots=True)
class SessionAgg:
    """Counter values are messages unless stated; `status` counts rows."""
    session_id: str
    entity: str
    kind: str                       # snd | dom | net | rcp
    display: str
    own: bool                       # an own sender, or an own mailbox (rcp:)
    freemail: bool                  # the sender (snd:) uses a freemail domain
    start: float
    end: float
    messages: int = 0
    recipients: int = 0             # rows
    status: dict[str, int] = field(default_factory=dict)
    directions: dict[str, int] = field(default_factory=dict)
    senders: dict[str, int] = field(default_factory=dict)      # addresses
    sdoms: dict[str, int] = field(default_factory=dict)        # registrable
    rcpts: dict[str, int] = field(default_factory=dict)
    rdoms: dict[str, int] = field(default_factory=dict)        # registrable
    nets: dict[str, int] = field(default_factory=dict)         # usable networks only
    ips: dict[str, int] = field(default_factory=dict)          # usable addresses only
    tpls: dict[str, int] = field(default_factory=dict)
    subjects: dict[str, str] = field(default_factory=dict)     # template -> redacted sample
    lures: dict[str, int] = field(default_factory=dict)
    hours: list[int] = field(default_factory=list)             # UTC
    n_senders: int = 0              # exact distinct counts
    n_sdoms: int = 0
    n_rcpts: int = 0
    n_own_rcpts: int = 0
    n_ext_rcpts: int = 0
    n_failed_rcpts: int = 0
    n_rdoms: int = 0
    n_nets: int = 0
    n_tpls: int = 0
    bytes: int = 0
    size_max: int = 0
    bytes_ext: int = 0              # of messages an external recipient got
    ext_bytes: dict[str, int] = field(default_factory=dict)    # external recipient -> bytes
    tpl_own_rcpts: dict[str, int] = field(default_factory=dict)    # template -> own recipients
    tpl_lures: dict[str, list[str]] = field(default_factory=dict)
    max_10m: int = 0                # most messages in `burst_window`
    max_1h: int = 0                 # most messages in `bomb_window`
    max_rcpt_1h: int = 0            # own sender: external recipients; else own recipients
    gap_median: float | None = None
    gap_cv: float | None = None
    period_s: float | None = None
    reply_n: int = 0                # messages that claim to be a reply or a forward
    bounce_n: int = 0
    srs_n: int = 0
    groups_n: int = 0
    first_block: float | None = None
    first_ok: float | None = None
    ok: dict[str, list] = field(default_factory=dict)          # what delivered mail used
    edges: list[dict] = field(default_factory=list)
    marks: dict[str, dict] = field(default_factory=dict)
    related: list[str] = field(default_factory=list)
    known_contact: bool = False     # own mailboxes wrote to it earlier in this batch
    out_nets: list[str] = field(default_factory=list)   # of `nets`: it also wrote to outsiders from
    msgs: list[View] = field(default_factory=list, repr=False)      # never exported

    @property
    def address(self) -> str:
        """What the entity string names: an address, a domain or a network."""
        return self.entity[4:]


# -------------------------------------------------------------------------------- one session

def _cap(c: Counter) -> dict[str, int]:
    """The busiest MAX_KEYS keys (ties by name), the rest under OTHER, sorted by key."""
    if len(c) <= MAX_KEYS:
        return dict(sorted(c.items()))
    top = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))
    out = dict(sorted(top[:MAX_KEYS]))
    out[OTHER] = sum(n for _, n in top[MAX_KEYS:])
    return out


def max_in_window(times: Sequence[float], window: float) -> int:
    """Most events within `window` seconds; `times` ascending."""
    best = first = 0
    for i, t in enumerate(times):
        while t - times[first] > window:
            first += 1
        best = max(best, i - first + 1)
    return best


def max_distinct_in_window(events: Sequence[tuple[float, str]], window: float) -> int:
    """Most distinct keys within `window` seconds; `events` in time order."""
    best = first = 0
    live: Counter = Counter()
    for t, key in events:
        live[key] += 1
        while t - events[first][0] > window:
            old = events[first][1]
            live[old] -= 1
            if not live[old]:
                del live[old]
            first += 1
        best = max(best, len(live))
    return best


def _pace(a: SessionAgg, times: list[float], ctx: Context) -> None:
    cfg = ctx.cfg
    a.max_10m = max_in_window(times, cfg.burst_window)
    a.max_1h = max_in_window(times, cfg.bomb_window)
    n = len(times) - 1
    if n < 1:
        return
    gaps = [times[i + 1] - times[i] for i in range(n)]
    ordered = sorted(gaps)
    a.gap_median = round((ordered[(n - 1) // 2] + ordered[n // 2]) / 2, 6)
    mean = (times[-1] - times[0]) / n
    if n < 2 or mean <= 0:
        return
    var = 0.0
    for g in gaps:
        var += (g - mean) * (g - mean)
    a.gap_cv = round(math.sqrt(var / n) / mean, 6)
    if n >= cfg.beacon_min and mean >= MIN_PERIOD and a.gap_cv <= cfg.beacon_cv:
        a.period_s = round(mean, 6)


def _display(s: Session) -> str:
    """The one address behind a VERP-collapsed key, else the key itself."""
    if s.kind == "snd":
        seen = {v.message.sender for v in s.views}
        if len(seen) == 1:
            return min(seen) or "<>"
    return s.entity[4:]


def aggregate(s: Session, ctx: Context) -> SessionAgg:
    """Everything one session says about itself."""
    first = s.views[0].message
    a = SessionAgg(s.session_id, s.entity, s.kind, _display(s),
                   s.kind == "rcp" or s.kind == "snd" and first.own,
                   s.kind == "snd" and is_freemail(first.sdom), s.start, s.end)
    a.msgs = s.views
    a.messages = len(s.views)
    status, directions, senders, sdoms, rcpts, rdoms, nets, ips, tpls, lures, ext_bytes = (
        Counter() for _ in range(11))
    ok = {k: set() for k in ("rcpts", "rdoms", "nets", "tpls", "hours")}
    tpl_own: dict[str, set[str]] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    hours, own_rcpts, failed = set(), set(), set()
    pace_rcpts: list[tuple[float, str]] = []        # recipients on the other side of the border
    for v in s.views:
        m = v.message
        hour = int(m.ts // HOUR) % 24
        hours.add(hour)
        directions[m.direction] += 1
        senders[m.sender or "<>"] += 1
        if m.sreg:
            sdoms[m.sreg] += 1
        if m.ipc == "public":
            nets[m.net] += 1
            ips[m.ip] += 1
        if m.tpl:
            tpls[m.tpl] += 1
            a.subjects.setdefault(m.tpl, m.subject)
            a.tpl_lures.setdefault(m.tpl, list(m.lures))
        for k in m.lures:
            lures[k] += 1
        a.bytes += m.size
        a.size_max = max(a.size_max, m.size)
        a.reply_n += m.reply or m.forward
        a.bounce_n += m.bounce
        a.srs_n += m.srs
        a.groups_n += bool(m.groups)
        inside = m.direction in ("inbound", "internal")     # its recipients are ours
        got = blocked = False
        doms = set()
        for addr, st, _ in v.rcpts:
            a.recipients += 1
            status[st] += 1
            rcpts[addr] += 1
            dom = registrable(domain_of(addr))
            doms.add(dom)
            if inside:
                own_rcpts.add(addr)
                if m.tpl:
                    tpl_own.setdefault(m.tpl, set()).add(addr)
            if inside != a.own:
                pace_rcpts.append((m.ts, addr))
            if st in OK:
                got = True
                ok["rcpts"].add(addr)
                ok["rdoms"].add(dom)
                if not inside:
                    ext_bytes[addr] += m.size
            blocked = blocked or st in BLOCKED
            if st in FAILED:
                failed.add(addr)
            e = edges.get((m.sender, addr, m.tpl))
            if e is None:
                e = edges[m.sender, addr, m.tpl] = {
                    "sender": m.sender, "recipient": addr, "template": m.tpl,
                    "subject": m.subject, "status": Counter(), "messages": 0, "bytes": 0,
                    "first": m.ts, "last": m.ts}
            e["status"][st] += 1
            e["messages"] += 1
            e["bytes"] += m.size
            e["last"] = m.ts
        for d in doms:
            rdoms[d] += 1
        if blocked and a.first_block is None:
            a.first_block = m.ts
        if got:
            if a.first_ok is None:
                a.first_ok = m.ts
            if not inside:
                a.bytes_ext += m.size
            ok["hours"].add(hour)
            if m.ipc == "public":
                ok["nets"].add(m.net)
            if m.tpl:
                ok["tpls"].add(m.tpl)
    a.status, a.directions = dict(sorted(status.items())), dict(sorted(directions.items()))
    a.lures = dict(sorted(lures.items()))
    a.hours = sorted(hours)
    a.n_senders, a.n_sdoms, a.n_rcpts = len(senders), len(sdoms), len(rcpts)
    a.n_own_rcpts, a.n_ext_rcpts = len(own_rcpts), len(rcpts) - len(own_rcpts)
    a.n_failed_rcpts, a.n_rdoms = len(failed), len(rdoms)
    a.n_nets, a.n_tpls = len(nets), len(tpls)
    a.senders, a.sdoms, a.rcpts, a.rdoms = _cap(senders), _cap(sdoms), _cap(rcpts), _cap(rdoms)
    a.nets, a.ips, a.tpls, a.ext_bytes = _cap(nets), _cap(ips), _cap(tpls), _cap(ext_bytes)
    a.subjects = {t: a.subjects[t] for t in a.tpls if t != OTHER}
    a.tpl_lures = {t: a.tpl_lures[t] for t in a.tpls if t != OTHER}
    a.tpl_own_rcpts = {t: len(tpl_own[t]) for t in a.tpls if t in tpl_own}
    a.ok = {k: sorted(x) for k, x in ok.items()}
    _pace(a, [v.message.ts for v in s.views], ctx)
    a.max_rcpt_1h = max_distinct_in_window(pace_rcpts, HOUR)
    top = sorted(edges.values(), key=lambda e: (-e["messages"], e["sender"], e["recipient"],
                                                e["template"]))[:MAX_EDGES]
    a.edges = [{**e, "status": dict(sorted(e["status"].items()))} for e in top]
    return a


# --------------------------------------------------------------------------- the whole batch

def build(messages: Sequence[Message], ctx: Context, profiles: "Profiles") -> list[SessionAgg]:
    """Messages -> marked session aggregates, ordered by (start, entity). `profiles` is the
    history before this batch (empty for a first baseline)."""
    aggs = [aggregate(s, ctx) for s in sessionize(messages, ctx.cfg)]
    _relate(aggs)
    mark(aggs, messages, profiles, ctx)
    return aggs


def _relate(aggs: list[SessionAgg]) -> None:
    """`related`: a primary session's copies and a copy's primary sessions, by shared messages."""
    primary = {v.message.key: i for i, a in enumerate(aggs) if a.kind == "snd" for v in a.msgs}
    shared: list[Counter] = [Counter() for _ in aggs]
    for i, a in enumerate(aggs):
        if a.kind != "snd":
            for v in a.msgs:
                j = primary[v.message.key]
                shared[i][j] += 1
                shared[j][i] += 1
    for a, c in zip(aggs, shared):
        top = sorted(c.items(), key=lambda kv: (-kv[1], aggs[kv[0]].session_id))
        a.related = [aggs[j].session_id for j, _ in top[:MAX_RELATED]]


def mark(aggs: list[SessionAgg], messages: Sequence[Message], profiles: "Profiles",
         ctx: Context) -> None:
    """Fill `known_contact`, `out_nets` and `marks`. Judged within the batch; `profiles` only says what is
    usual."""
    _mark_contacts(aggs, messages)
    usual = _usual_templates(messages, profiles)
    _mark_distributed(aggs, messages, usual, ctx)
    _mark_after_block(aggs, messages, usual, profiles, ctx)
    _mark_forwarding(aggs, messages, ctx)
    _mark_replies(aggs, profiles, ctx)


def _usual_templates(messages: Sequence[Message], profiles: "Profiles"):
    """-> a test for templates that say nothing about a campaign: blank or one word, popular in
    the baseline or, when there is none yet, seen on ROUTINE_DAYS days of this batch."""
    days: dict[str, set[int]] = {}
    if not profiles.n_sessions:
        for m in messages:
            days.setdefault(m.tpl, set()).add(int(m.ts // 86400))

    def usual(tpl: str) -> bool:
        return (tpl_words(tpl) < 2 or len(days.get(tpl, ())) >= ROUTINE_DAYS
                or profiles.usual_template(tpl))
    return usual


def _mark_contacts(aggs: list[SessionAgg], messages: Sequence[Message]) -> None:
    first: dict[str, float] = {}        # external address or domain -> first own mail to it
    out_nets: set[tuple[str, str]] = set()      # (own sender, network)
    for m in messages:
        if m.direction == "outbound" and not m.bounce:
            out_nets.add((m.sender_key, m.net))
            for addr, _, _ in m.rcpts:
                first.setdefault(addr, m.ts)
                first.setdefault(registrable(domain_of(addr)), m.ts)
    for a in aggs:
        if a.own and a.kind == "snd":
            a.out_nets = [n for n in a.nets if (a.address, n) in out_nets]
        elif not a.own and a.kind in ("snd", "dom"):
            keys = [a.address]
            dom = registrable(domain_of(a.address))
            if dom and not is_freemail(dom):
                keys.append(dom)
            a.known_contact = any(first.get(k, a.start) < a.start for k in keys)


def _mark_distributed(aggs, messages, usual, ctx: Context) -> None:
    """One subject template sent in from many registrable domains within the window."""
    cfg = ctx.cfg
    by_tpl: dict[str, list[Message]] = {}
    for m in messages:
        if m.direction == "inbound" and not m.bounce and m.tpl:
            by_tpl.setdefault(m.tpl, []).append(m)
    hit: dict[str, dict] = {}           # message key -> mark
    for tpl in sorted(by_tpl):
        ms = by_tpl[tpl]
        if len({m.sreg for m in ms}) < cfg.distributed_domains or usual(tpl):
            continue
        n = max_distinct_in_window([(m.ts, m.sreg) for m in ms], cfg.distributed_window)
        if n < cfg.distributed_domains:
            continue
        nets = len({m.net for m in ms if m.ipc == "public"})
        info = {"template": tpl, "domains": n, "nets": nets}
        for m in ms:
            hit[m.key] = info
    for a in aggs:
        if a.kind != "rcp":
            found = [hit[v.message.key] for v in a.msgs if v.message.key in hit]
            if found:
                a.marks["distributed"] = dict(min(found, key=lambda d: (-d["domains"],
                                                                       d["template"])))


def _mark_after_block(aggs, messages, usual, profiles, ctx: Context) -> None:
    """Mail delivered after other mail of the same sender or template was blocked. An
    established sender whose template is known does not count: its mail is blocked now and then."""
    window = ctx.cfg.after_block_window
    by_sender: dict[str, float] = {}    # -> last block so far
    by_tpl: dict[str, float] = {}
    hit: dict[str, tuple[float, str]] = {}      # message key -> (time of the block, basis)
    for m in messages:
        if m.direction != "inbound" or m.bounce:
            continue
        if m.n_ok:
            for table, key, basis in ((by_sender, m.sender_key, "sender"),
                                      (by_tpl, m.tpl, "template")):
                t = table.get(key)
                if t is not None and m.ts - t <= window:
                    if not profiles.routine("snd:" + m.sender_key, m.tpl):
                        hit[m.key] = (t, basis)
                    break
        if m.n_blocked:
            by_sender[m.sender_key] = m.ts
            if m.tpl and not usual(m.tpl):
                by_tpl[m.tpl] = m.ts
    for a in aggs:
        if a.kind != "rcp":
            found = [(v.message.ts, *hit[v.message.key]) for v in a.msgs if v.message.key in hit]
            if found:
                a.marks["after_block"] = {
                    "first_block": min(t for _, t, _ in found), "first_ok": found[0][0],
                    "delivered": len(found), "basis": min(b for _, _, b in found)}


def _mark_forwarding(aggs, messages, ctx: Context) -> None:
    """An own mailbox that passes what it receives on to one external address within minutes.
    `share`: of the mail the mailbox received meanwhile."""
    cfg = ctx.cfg
    received: dict[str, list[Message]] = {}
    for m in messages:
        if m.direction in ("inbound", "internal"):
            for addr, st, _ in m.rcpts:
                if st in OK:
                    received.setdefault(addr, []).append(m)
    for a in aggs:
        if a.kind != "snd" or not a.own or not a.n_ext_rcpts:
            continue
        got = received.get(a.address, [])
        times = [m.ts for m in got]
        passed: dict[str, list[float]] = {}
        for v in a.msgs:
            m = v.message
            if m.direction != "outbound":
                continue
            near = got[bisect_left(times, m.ts - cfg.forward_window):bisect_right(times, m.ts)]
            for addr, _, _ in v.rcpts:
                if m.srs or any(x.sender != addr and (x.mid and x.mid == m.mid
                                                      or m.tpl and x.tpl == m.tpl) for x in near):
                    passed.setdefault(addr, []).append(m.ts)
        if not passed:
            continue
        to, sent = min(passed.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(sent) < cfg.forward_min:
            continue
        lo = bisect_left(times, sent[0] - cfg.forward_window)
        base = sum(m.sender != to for m in got[lo:bisect_right(times, sent[-1])])
        a.marks["forwarding"] = {"to": to, "count": len(sent),
                                 "share": round(min(1.0, len(sent) / max(1, base)), 6)}


def first_contact(a: SessionAgg, profiles: "Profiles") -> bool:
    """An external sender without history, that no own mailbox wrote to before."""
    if a.own or a.known_contact or a.address == "<>" or profiles.history(a.entity):
        return False
    return a.kind == "net" or not profiles.was_contacted(a.address)


def suspect(a: SessionAgg, profiles: "Profiles", ctx: Context) -> bool:
    """An external sender session whose mail nobody should answer unawares."""
    if a.kind != "snd" or a.own or a.address == "<>":
        return False
    dom = domain_of(a.address)
    if ctx.threat.match(a.display, dom, a.ips) or ctx.lookalike(dom):
        return True
    if profiles.history(a.entity) >= ctx.cfg.min_history:
        return False
    return (any(a.status.get(s) for s in BLOCKED) or bool(ctx.brand(dom))
            or first_contact(a, profiles) and any(k in a.lures for k in STRONG_LURES))


def _mark_replies(aggs, profiles, ctx: Context) -> None:
    """An own mailbox writes to a suspect (or its domain) that wrote to it before."""
    window = ctx.cfg.reply_window
    lured: dict[tuple[str, str], list[tuple[float, str]]] = {}  # (mailbox, address | domain)
    for a in aggs:
        if not suspect(a, profiles, ctx):
            continue
        for v in a.msgs:
            m = v.message
            for addr, st, _ in v.rcpts:
                if m.direction == "inbound" and st in OK:
                    hit = (m.ts, a.session_id)
                    lured.setdefault((addr, m.sender), []).append(hit)
                    if not is_freemail(m.sreg):
                        lured.setdefault((addr, m.sreg), []).append(hit)
    if not lured:
        return
    for hits in lured.values():
        hits.sort()
    for a in aggs:
        if a.kind == "snd" and a.own and a.n_ext_rcpts:
            found = _first_reply(a, lured, window)
            if found:
                a.marks["reply_to_suspect"] = found


def _first_reply(a: SessionAgg, lured, window: float) -> dict | None:
    for v in a.msgs:
        if v.message.direction != "outbound":
            continue
        ts = v.message.ts
        for addr, _, _ in v.rcpts:
            for key in (addr, registrable(domain_of(addr))):
                before = [h for h in lured.get((a.address, key), ()) if 0 < ts - h[0] <= window]
                if before:
                    t, sid = before[-1]
                    return {"to": addr, "suspect_session": sid, "delay_s": round(ts - t, 6)}
    return None
