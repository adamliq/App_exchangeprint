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

from . import wording
from .config import Context, claimed, domain_of, is_freemail, registrable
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
ALARMING = ("bank_details", "credential", "giftcard", "payroll")    # lures that need no second one
ROUTINE_DAYS = 4            # a template on this many days of a first baseline is routine mail


@dataclass(slots=True)
class SessionAgg:
    """Counter values are messages unless stated; `status` counts rows. A message to own and
    external recipients has two halves: it counts once, but in both its `directions`."""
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
    n_ips: int = 0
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
    times = [v.message.ts for v in s.views if not v.message.again]
    a.messages = len(times)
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
        if not m.again:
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
    a.n_nets, a.n_ips, a.n_tpls = len(nets), len(ips), len(tpls)
    a.senders, a.sdoms, a.rcpts, a.rdoms = _cap(senders), _cap(sdoms), _cap(rcpts), _cap(rdoms)
    a.nets, a.ips, a.tpls, a.ext_bytes = _cap(nets), _cap(ips), _cap(tpls), _cap(ext_bytes)
    a.subjects = {t: a.subjects[t] for t in a.tpls if t != OTHER}
    a.tpl_lures = {t: a.tpl_lures[t] for t in a.tpls if t != OTHER}
    a.tpl_own_rcpts = {t: len(tpl_own[t]) for t in a.tpls if t in tpl_own}
    a.ok = {k: sorted(x) for k, x in ok.items()}
    _pace(a, times, ctx)
    a.max_rcpt_1h = max_distinct_in_window(pace_rcpts, HOUR)
    top = sorted(edges.values(), key=lambda e: (-e["messages"], e["sender"], e["recipient"],
                                                e["template"]))[:MAX_EDGES]
    a.edges = [{**e, "status": dict(sorted(e["status"].items()))} for e in top]
    return a


# --------------------------------------------------------------------------- the whole batch

def build(messages: Sequence[Message], ctx: Context, profiles: "Profiles") -> list[SessionAgg]:
    """Messages -> marked session aggregates, ordered by (start, entity). `profiles` is the
    history before this batch (empty for a first baseline)."""
    aggs = [aggregate(s, ctx) for s in sessionize(messages, ctx.cfg, ctx.target and ctx.target.keep_entity)]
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
                if not v.message.again:
                    j = primary[v.message.key]
                    shared[i][j] += 1
                    shared[j][i] += 1
    for a, c in zip(aggs, shared):
        top = sorted(c.items(), key=lambda kv: (-kv[1], aggs[kv[0]].session_id))
        a.related = [aggs[j].session_id for j, _ in top[:MAX_RELATED]]


def mark(aggs: list[SessionAgg], messages: Sequence[Message], profiles: "Profiles",
         ctx: Context) -> None:
    """Fill `known_contact`, `out_nets` and `marks`. Judged within the batch; `profiles` only says what is
    usual. In a targeted run the mail of own mailboxes is not here, so nothing is said about it."""
    first = _mark_contacts(aggs, messages)
    usual = _usual_templates(messages, profiles, ctx)
    _mark_distributed(aggs, messages, usual, first, profiles, ctx)
    _mark_after_block(aggs, messages, usual, profiles, ctx)
    _mark_forged(aggs, messages, usual, profiles)
    wording.mark(aggs, messages, profiles, ctx, lambda who, ts: _wrote_to(first, who, ts), max_distinct_in_window)
    if ctx.target:
        return
    _mark_forwarding(aggs, messages, ctx)
    _mark_replies(aggs, profiles, ctx)


def _usual_templates(messages: Sequence[Message], profiles: "Profiles", ctx: Context):
    """-> a test for templates that say nothing about a campaign: blank or one word, popular in
    the baseline or, while the first one is built, seen on ROUTINE_DAYS days of this batch. A run
    without a baseline learns nothing from its batch: an attacker can repeat a subject for days."""
    days: dict[str, set[int]] = {}
    if not profiles.n_sessions and not ctx.cold:
        for m in messages:
            days.setdefault(m.tpl, set()).add(int(m.ts // 86400))

    def usual(tpl: str) -> bool:
        return (tpl_words(tpl) < 2 or len(days.get(tpl, ())) >= ROUTINE_DAYS
                or profiles.usual_template(tpl))
    return usual


def _mark_contacts(aggs: list[SessionAgg], messages: Sequence[Message]) -> dict[str, float]:
    """-> when an own mailbox first wrote to each external address and domain."""
    first: dict[str, float] = {}
    out_nets: set[tuple[str, str]] = set()      # (own sender, network)
    for m in messages:
        if m.direction == "outbound" and m.sender:
            out_nets.add((m.sender_key, m.net))
            for addr, _, _ in m.rcpts:
                first.setdefault(addr, m.ts)
                first.setdefault(registrable(domain_of(addr)), m.ts)
    for a in aggs:
        if a.own and a.kind == "snd":
            a.out_nets = [n for n in a.nets if (a.address, n) in out_nets]
        elif not a.own and a.kind in ("snd", "dom"):
            a.known_contact = _wrote_to(first, a.address, a.start)
    return first


def _wrote_to(first: dict[str, float], address: str, before: float) -> bool:
    """An own mailbox wrote to the address, or to its domain unless that is freemail."""
    dom = registrable(domain_of(address))
    return (first.get(address, before) < before
            or not is_freemail(dom) and first.get(dom, before) < before)


def _mark_distributed(aggs, messages, usual, first, profiles, ctx: Context) -> None:
    """One subject template sent in from many registrable domains within the window. Only
    strangers count: many people answer one mail of ours with one subject. That mail is not here in a
    targeted run, so no reply counts there."""
    cfg = ctx.cfg
    by_tpl: dict[str, list[Message]] = {}
    sent: dict[str, float] = {}         # template -> first own mail with it to the outside
    for m in messages:
        if m.direction == "outbound":
            sent.setdefault(m.tpl, m.ts)
        elif (m.direction == "inbound" and m.sender and not m.bounce and m.tpl
              and not (m.reply and (ctx.target or sent.get(m.tpl, m.ts) < m.ts))
              and profiles.history("snd:" + m.sender_key) < cfg.min_history
              and not _wrote_to(first, m.sender, m.ts) and not profiles.was_contacted(m.sender)):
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
        if m.direction != "inbound" or not m.sender:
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


FORGED_SENDERS = 3


def _mark_forged(aggs, messages, usual, profiles) -> None:
    """One new subject that several own addresses sent to colleagues from one public network that
    no own sender uses, neither before nor for mail to the outside now."""
    outside, by_net = set(), {}
    for m in messages:
        if not m.own or m.ipc != "public" or m.net in profiles.own_nets:
            continue
        if m.direction == "outbound":
            outside.add(m.net)
        elif not m.reply and not usual(m.tpl):
            by_net.setdefault((m.net, m.tpl), set()).add(m.sender)
    hit = {k: len(who) for k, who in by_net.items()
           if len(who) >= FORGED_SENDERS and k[0] not in outside}
    if not hit:
        return
    for a in aggs:
        if a.kind == "snd" and a.own:
            found = [(-hit[k], k) for v in a.msgs for k in ((v.message.net, v.message.tpl),) if k in hit]
            if found and profiles.warmed(a.start):
                n, (net, tpl) = min(found)
                a.marks["forged"] = {"net": net, "template": tpl, "senders": -n}


class _Received:
    """The delivered mail of one own mailbox, except its own copies, in time order."""

    def __init__(self) -> None:
        self.times: list[float] = []
        self.by_sender: dict[str, list[float]] = {}
        self.by_key: dict[str, list[tuple[float, str]]] = {}    # "m:<MessageId>" | "t:<template>"

    def add(self, m: Message) -> None:
        self.times.append(m.ts)
        self.by_sender.setdefault(m.sender, []).append(m.ts)
        for key in ("m:" + m.mid if m.mid else "", "t:" + m.tpl if m.tpl else ""):
            if key:
                self.by_key.setdefault(key, []).append((m.ts, m.sender))

    def before(self, key: str, ts: float, window: float, not_from) -> bool:
        """Mail with this key arrived within `window` before `ts`, from somebody else. Looks at
        the latest 50 only."""
        got = self.by_key.get(key, ())
        i = bisect_right(got, ts, key=lambda x: x[0])
        for t, sender in reversed(got[max(0, i - 50):i]):
            if ts - t > window:
                return False
            if sender not in not_from:
                return True
        return False

    def count(self, start: float, end: float, but: str) -> int:
        """Messages from `start` to `end`, those of the sender `but` left out."""
        return sum(sign * (bisect_right(x, end) - bisect_left(x, start))
                   for sign, x in ((1, self.times), (-1, self.by_sender.get(but, ()))))


def _mark_forwarding(aggs, messages, ctx: Context) -> None:
    """An own mailbox that passes what it receives on to one external address within minutes,
    counted over the whole batch: a quiet mailbox gets few messages a day. `exact`: the same
    MessageId, or a sender rewritten by Exchange for forwarding; the others share the subject and
    are not answers. `share`: of the mail the mailbox received meanwhile. The mark goes to the
    session that passed on most."""
    cfg = ctx.cfg
    received: dict[str, _Received] = {}
    everyone: dict[str, set[str]] = {}          # MessageId of own mail -> all its recipients
    for m in messages:
        if m.own and m.mid:
            everyone.setdefault(m.mid, set()).update(r[0] for r in m.rcpts)
        if m.direction in ("inbound", "internal"):
            for addr, st, _ in m.rcpts:
                if st in OK and addr != m.sender:
                    received.setdefault(addr, _Received()).add(m)
    passed: dict[str, dict[str, list[tuple[float, int, bool]]]] = {}    # mailbox -> target -> mail
    for i, a in enumerate(aggs):
        got = received.get(a.address)
        if a.kind != "snd" or not a.own or not a.n_ext_rcpts or not got:
            continue
        for v in a.msgs:
            m = v.message
            if m.direction != "outbound":
                continue
            to_all = everyone.get(m.mid) or {r[0] for r in v.rcpts}
            answer = m.reply and not m.forward
            for addr, _, _ in v.rcpts:
                exact = m.srs or bool(m.mid) and got.before("m:" + m.mid, m.ts, cfg.forward_window, (addr,))
                if exact or not answer and m.tpl and got.before("t:" + m.tpl, m.ts, cfg.forward_window,
                                                                to_all):
                    passed.setdefault(a.address, {}).setdefault(addr, []).append((m.ts, i, exact))
    for box in sorted(passed):
        to, sent = min(passed[box].items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(sent) < cfg.forward_min:
            continue
        base = received[box].count(sent[0][0] - cfg.forward_window, sent[-1][0], to)
        by_session = Counter(i for _, i, _ in sent)
        aggs[min(by_session, key=lambda i: (-by_session[i], i))].marks["forwarding"] = {
            "to": to, "count": len(sent), "exact": sum(e for _, _, e in sent),
            "share": round(min(1.0, len(sent) / max(1, base)), 6)}


# ----------------------------------------------------------------------- who can be trusted

def first_contact(a: SessionAgg, profiles: "Profiles") -> bool:
    """An external sender without history, that no own mailbox wrote to before."""
    if a.own or a.known_contact or a.address == "<>" or profiles.history(a.entity):
        return False
    return a.kind == "net" or not profiles.was_contacted(a.address)


def threat_basis(a: SessionAgg, ctx: Context) -> str | None:
    """What of the session is on the threat list. Every address counts, also behind a
    collapsed key or beyond the cap of `ips`; a forwarded sender counts under both its names. An own
    sender only by its public source addresses: its other mail comes through Microsoft's."""
    if not ctx.threat:
        return None
    seen = ("public",) if a.own else ("public", "microsoft")
    for sender in () if a.own else sorted({v.message.sender for v in a.msgs}):
        for x in (sender, claimed(sender)):
            basis = ctx.threat.match(x, domain_of(x), ())
            if basis:
                return basis
    return ctx.threat.match("", "", {v.message.ip for v in a.msgs if v.message.ipc in seen})


def imitation(a: SessionAgg, dom: str, profiles: "Profiles", ctx: Context) -> tuple[str, str, int] | None:
    """(imitated domain, how, severity 1-3) of an external sender domain. A domain the
    organisation has long exchanged mail with is severity 1 whatever its name: often a sister
    company. Names of correspondents are only compared with domains the baseline does not know, and
    count for more beside a lure or a claimed reply: many companies have similar names."""
    reg = registrable(dom)
    known = profiles.popularity("sdoms", reg)
    found = ctx.lookalike(dom)
    if found:
        old = known >= 3 or profiles.history(a.entity) >= ctx.cfg.min_history
        severity = 1 if old and reg in profiles.contacted else 2 if found[1] == "embedded" else 3
        return *found, severity
    found = None if known or reg in profiles.contacted else ctx.partner_lookalike(dom)
    if not found:
        return None
    lured = any(k in a.lures for k in STRONG_LURES)
    beside = a.reply_n > 0 or lured and found[1] != "same-name"
    return *found, (2 if found[1] == "confusable" else 1) + beside


def suspect(a: SessionAgg, profiles: "Profiles", ctx: Context) -> bool:
    """An external sender session whose mail nobody should answer unawares. A lone word about
    payment is no reason: that is what a first invoice looks like."""
    if a.kind != "snd" or a.own or a.address == "<>":
        return False
    dom = domain_of(a.address)
    like = imitation(a, dom, profiles, ctx)
    if like and like[2] >= 2 or threat_basis(a, ctx):
        return True
    if profiles.history(a.entity) >= ctx.cfg.min_history:
        return False
    if "adapted" in a.marks or a.marks.get("varied", {}).get("theme"):
        return True
    return (any(a.status.get(s) for s in BLOCKED) or bool(ctx.brand(dom))
            or first_contact(a, profiles) and (
                bool(ctx.vip(a.address))
                or any(len(ks) > 1 or ks and ks[0] in ALARMING for ks in a.tpl_lures.values())))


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
