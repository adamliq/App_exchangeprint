"""Recipient rows of one trace id -> Message, with its direction; own (accepted) domains."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Iterable, Sequence

from .config import (Config, domain_of, in_domains, ip_class, is_freemail, registrable, subnet_of)
from .parser import BLOCKED, FAILED, OK, STRUCTURAL, Row

# Inference of the own domains: a domain must cover this share of all rows, until this share is
# covered, at most this many domains.
OWN_MIN_SHARE, OWN_COVER, OWN_MAX = 0.05, 0.99, 20
TENANT_SUFFIXES = (".onmicrosoft.com", ".onmicrosoft.us")


@dataclass(slots=True)
class Message:
    key: str                # trace id (or its fallback); "/i" or "/x" when split
    mid: str                # Message-ID header
    org: str
    ts: float               # first received, epoch seconds
    sender: str             # "" for bounces; the forwarding mailbox for our own SRS mail
    sender_key: str         # VERP-collapsed (own and freemail senders: the address itself)
    sdom: str
    sreg: str               # registrable sender domain
    own: bool               # the sender's domain is one of ours
    bounce: bool
    srs: bool
    via: str                # forwarding domain of an SRS sender
    subject: str            # redacted
    tpl: str
    lures: tuple[str, ...]
    reply: bool
    forward: bool
    size: int
    ip: str
    net: str                # /24 or /64 of ip
    ipc: str                # none | private | microsoft | public
    direction: str          # inbound | outbound | internal | relay
    rcpts: list[tuple[str, str, float]] = field(default_factory=list)   # (address, status, ts)
    groups: list[str] = field(default_factory=list)                     # expanded addresses
    n_ok: int = 0
    n_blocked: int = 0
    n_failed: int = 0
    n_other: int = 0


# ----------------------------------------------------------------------------- own domains

def own_domains(rows: Sequence[Row], cfg: Config) -> dict:
    """{"domains": sorted list, "source": "configured" | "inferred"}. The tenant's own
    `*.onmicrosoft.com` name (the Organization of the rows) always belongs to it."""
    orgs = {r.org for r in rows if r.org}
    tenant = {o for o in orgs if o.endswith(TENANT_SUFFIXES)}
    if cfg.own_domains:
        return {"domains": sorted(tenant.union(cfg.own_domains)), "source": "configured"}
    pairs = Counter((domain_of(r.sender), domain_of(r.recipient)) for r in rows)
    candidates = orgs.union(rd for _, rd in pairs)
    candidates = {d for d in candidates if d and not is_freemail(d)}
    return {"domains": sorted(tenant.union(_cover(pairs, candidates, len(rows)))),
            "source": "inferred"}


def _cover(pairs: Counter, candidates: set[str], total: int) -> list[str]:
    """Greedy cover: the candidate that is the sender or recipient domain (or its parent) of
    most rows not yet covered; ties by name."""
    found: list[str] = []
    left = {p: (n, _parents(p[0], candidates) | _parents(p[1], candidates))
            for p, n in pairs.items()}
    remaining = total
    while remaining > (1 - OWN_COVER) * total and len(found) < OWN_MAX:
        count: Counter = Counter()
        for n, doms in left.values():
            for d in doms:
                count[d] += n
        if not count:
            break
        best, n = min(count.items(), key=lambda kv: (-kv[1], kv[0]))
        if n < OWN_MIN_SHARE * total:
            break
        found.append(best)
        remaining -= n
        left = {p: v for p, v in left.items() if best not in v[1]}
    return found


def _parents(domain: str, candidates: set[str]) -> set[str]:
    """The candidates that are `domain` or above it."""
    out = set()
    while domain:
        if domain in candidates:
            out.add(domain)
        i = domain.find(".")
        domain = domain[i + 1:] if i >= 0 else ""
    return out


# -------------------------------------------------------------------------------- messages

def _direction(own_sender: bool, bounce: bool, own_rcpt: bool) -> str:
    """A null sender says nothing: such mail is judged by its recipient alone."""
    if bounce:
        return "inbound" if own_rcpt else "outbound"
    if own_sender:
        return "internal" if own_rcpt else "outbound"
    return "inbound" if own_rcpt else "relay"


def _with_rcpts(m: Message, rcpts: list[tuple[str, str, float]], groups: list[str]) -> Message:
    """`m` with these recipients and the counts that follow from them."""
    m.rcpts, m.groups = rcpts, groups
    m.n_ok = sum(s in OK for _, s, _ in rcpts)
    m.n_blocked = sum(s in BLOCKED for _, s, _ in rcpts)
    m.n_failed = sum(s in FAILED for _, s, _ in rcpts)
    m.n_other = len(rcpts) - m.n_ok - m.n_blocked - m.n_failed
    return m


def _message(rows: list[Row], own: frozenset[str]) -> list[Message]:
    rows.sort(key=lambda r: (r.order(), r.recipient))
    r = rows[0]
    sender, via = r.sender, r.via
    if r.srs and r.via_addr and in_domains(r.via, own):
        sender = r.via_addr         # one of our mailboxes forwards: it is the one sending
    sdom = domain_of(sender)
    own_sender = in_domains(sdom, own)
    skey = sender if own_sender else r.sender_key
    rcpts = sorted((x.recipient, x.status, x.ts) for x in rows if x.status not in STRUCTURAL)
    if not rcpts:                   # nothing but structural rows: they are all there is
        rcpts = sorted((x.recipient, x.status, x.ts) for x in rows)
    groups = sorted(x.recipient for x in rows if x.status == "expanded")
    m = Message(r.key, r.mid, r.org, r.ts, sender, skey, sdom, registrable(sdom), own_sender,
                r.bounce, r.srs, via, r.subject, r.tpl, r.lures, r.reply, r.forward,
                max(x.size for x in rows), r.ip, subnet_of(r.ip), ip_class(r.ip), "")
    inside = [x for x in rcpts if in_domains(domain_of(x[0]), own)]
    outside = [x for x in rcpts if not in_domains(domain_of(x[0]), own)]
    if not inside or not outside:
        m.direction = _direction(own_sender, r.bounce, bool(inside))
        return [_with_rcpts(m, rcpts, groups)]
    out = []
    for suffix, part, is_own in (("/i", inside, True), ("/x", outside, False)):
        p = replace(m, key=m.key + suffix, direction=_direction(own_sender, r.bounce, is_own))
        out.append(_with_rcpts(p, part, [g for g in groups
                                         if in_domains(domain_of(g), own) == is_own]))
    return out


def build(rows: Iterable[Row], cfg: Config, own: Iterable[str]) -> list[Message]:
    """Messages sorted by (time, key). A message to own and external recipients becomes two, so
    that each has one direction."""
    own = frozenset(own)
    by_key: dict[str, list[Row]] = {}
    for r in rows:
        by_key.setdefault(r.key, []).append(r)
    out: list[Message] = []
    for group in by_key.values():
        out.extend(_message(group, own))
    out.sort(key=lambda m: (m.ts, m.key))
    return out
