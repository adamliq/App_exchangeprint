"""Recipient rows of one trace id -> Message, with its direction; own (accepted) domains."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Iterable, Sequence

from .config import (Config, domain_of, in_domains, ip_class, is_freemail, registrable, subnet_of)
from .parser import BLOCKED, FAILED, OK, STRUCTURAL, Row

# Inference of the own domains: the first one must be a party to this share of all messages; every
# other one to this many (and this share) that no own domain is a party to yet, opposite this many
# other domains; at most this many domains.
OWN_FIRST_SHARE, OWN_MESSAGES, OWN_SHARE, OWN_OPPOSITE, OWN_MAX = 0.05, 5, 0.0002, 3, 50
LONE_OWN = 5                    # one address: at most this many recipient domains are taken as own
TENANT_SUFFIXES = (".onmicrosoft.com", ".onmicrosoft.us")


@dataclass(slots=True)
class Message:
    key: str                # trace id (or its fallback); "/i" or "/x" when split
    again: bool             # the "/x" half: the same message, already counted as its "/i" half
    mid: str                # Message-ID header
    org: str
    ts: float               # first received, epoch seconds
    sender: str             # "" for the null sender; the forwarding mailbox for our own SRS mail
    sender_key: str         # VERP-collapsed (own and freemail senders: the address itself)
    sdom: str
    sreg: str               # registrable sender domain
    own: bool               # the sender's domain is one of ours
    bounce: bool            # a null sender, or a mail system's address (postmaster@...)
    srs: bool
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

def own_domains(rows: Sequence[Row], cfg: Config, lone: bool = False) -> dict:
    """{"domains": sorted list, "source": "configured" | "inferred"}. The tenant's own
    `*.onmicrosoft.com` name (the Organization of the rows) always belongs to it. `lone`: the rows
    are the mail of one source address, a poor base for this."""
    orgs = {r.org for r in rows if r.org}
    tenant = {o for o in orgs if o.endswith(TENANT_SUFFIXES)}
    if cfg.own_domains:
        return {"domains": sorted(tenant.union(cfg.own_domains)), "source": "configured"}
    found = _lone(rows, tenant) if lone else None
    if found:
        return {"domains": sorted(tenant.union(found)), "source": "inferred"}
    parties: dict[str, set[str]] = {}           # message -> the domains it names
    for r in rows:
        parties.setdefault(r.key, {domain_of(r.sender)}).add(domain_of(r.recipient))
    kinds = Counter(frozenset(d for d in p if d) for p in parties.values())
    return {"domains": sorted(tenant.union(_cover(kinds, orgs))), "source": "inferred"}


def _lone(rows: Sequence[Row], tenant: set[str]) -> set[str] | None:
    """The own domains behind the mail of one address: those that bear the tenant's name (among the
    recipients first: a look-alike sends), else the recipients', when they are few and none is free
    mail: an address that is investigated mostly writes to the organisation."""
    to = {d for d in (domain_of(r.recipient) for r in rows) if d}
    names = {t.split(".", 1)[0] for t in tenant}
    named = {d for d in to.union(domain_of(r.sender) for r in rows) if d and registrable(d).split(".", 1)[0] in names}
    if named:
        return named & to or named
    return None if any(map(is_freemail, to)) or len({registrable(d) for d in to}) > LONE_OWN else to


def _cover(kinds: Counter, orgs: set[str]) -> list[str]:
    """Every message of a tenant has an own domain among its parties. So the domain that is a
    party to most messages is own; then the one in most of the messages that are still
    unexplained, and so on. A correspondent's domain only ever stands opposite an own one, so it
    is never left over. Ties: more domains opposite it, then the name."""
    total = sum(kinds.values())
    candidates = orgs.union(d for k in kinds for d in k)
    candidates = {d for d in candidates if d and not is_freemail(d)}
    left = [(n, sorted({registrable(d) for d in k}),
             sorted({c for d in k for c in _parents(d, candidates)})) for k, n in kinds.items()]
    found: list[str] = []
    while len(found) < OWN_MAX:
        count: Counter = Counter()
        opposite: dict[str, set[str]] = {}
        for n, regs, doms in left:
            for d in doms:
                count[d] += n
                opposite.setdefault(d, set()).update(x for x in regs if x != registrable(d))
        least = max(OWN_MESSAGES, OWN_SHARE * total) if found else OWN_FIRST_SHARE * total
        good = [(-n, -len(opposite[d]), d) for d, n in count.items()
                if n >= least and (not found or len(opposite[d]) >= OWN_OPPOSITE)]
        if not good:
            break
        best = min(good)[2]
        found.append(best)
        left = [x for x in left if best not in x[2]]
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

def _direction(own_sender: bool, null: bool, own_rcpt: bool) -> str:
    """A null sender says nothing: such mail is judged by its recipient alone."""
    if null:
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
    sender, sdom = r.sender, domain_of(r.sender)
    own_sender = in_domains(sdom, own)
    if own_sender:
        # one of our mailboxes forwards: it is the one sending; our own mail system is nobody
        sender = "" if r.bounce else r.via_addr or sender
    if not sender:
        sdom, own_sender = "", False
    skey = sender if own_sender or not sender else r.sender_key
    rcpts = sorted((x.recipient, x.status, x.ts) for x in rows if x.status not in STRUCTURAL)
    if not rcpts:                   # nothing but structural rows: they are all there is
        rcpts = sorted((x.recipient, x.status, x.ts) for x in rows)
    groups = sorted(x.recipient for x in rows if x.status == "expanded")
    m = Message(r.key, False, r.mid, r.org, r.ts, sender, skey, sdom, registrable(sdom), own_sender,
                r.bounce, r.srs, r.subject, r.tpl, r.lures, r.reply, r.forward,
                max(x.size for x in rows), r.ip, subnet_of(r.ip), ip_class(r.ip), "")
    inside = [x for x in rcpts if in_domains(domain_of(x[0]), own)]
    outside = [x for x in rcpts if not in_domains(domain_of(x[0]), own)]
    if not inside or not outside:
        m.direction = _direction(own_sender, not sender, bool(inside))
        return [_with_rcpts(m, rcpts, groups)]
    out = []
    for suffix, part, is_own in (("/i", inside, True), ("/x", outside, False)):
        p = replace(m, key=m.key + suffix, again=not is_own,
                    direction=_direction(own_sender, not sender, is_own))
        out.append(_with_rcpts(p, part, groups if is_own else []))
    return out


def build(rows: Iterable[Row], cfg: Config, own: Iterable[str]) -> list[Message]:
    """Messages sorted by (time, key). A message to own and external recipients becomes two halves,
    so that each has one direction; `again` marks the second, which nothing counts as a message."""
    own = frozenset(own)
    by_key: dict[str, list[Row]] = {}
    for r in rows:
        by_key.setdefault(r.key, []).append(r)
    out: list[Message] = []
    for group in by_key.values():
        out.extend(_message(group, own))
    out.sort(key=lambda m: (m.ts, m.key))
    return out
