"""Messages -> entity views -> activity sessions.

Every message is seen by its sender (``snd:``, the primary view) and by up to three kinds of
copy: the external sender domain (``dom:``), the source network of inbound mail (``net:``) and
each own mailbox that received it (``rcp:``). Each view is cut into sessions on its own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from .config import Config, is_freemail, subnet_of
from .messages import Message
from .parser import STRUCTURAL

KINDS = ("snd", "dom", "net", "rcp")
BOUNCE_ENTITY = "snd:<>"


@dataclass(slots=True)
class View:
    """One entity's sight of one message. `rcpts` are the (address, status, ts) rows it sees."""
    entity: str
    message: Message
    rcpts: list[tuple[str, str, float]]


@dataclass(slots=True)
class Session:
    session_id: str
    entity: str
    kind: str
    start: float
    end: float
    views: list[View] = field(default_factory=list)


def session_id(entity: str, start: float) -> str:
    """`entity@YYYYMMDDTHHMMSSZ` (UTC, whole seconds, rounded down)."""
    return f"{entity}@{datetime.fromtimestamp(int(start), timezone.utc):%Y%m%dT%H%M%SZ}"


def views(m: Message) -> list[View]:
    """The primary view first, then the copies."""
    if not m.sender:
        out = [View(BOUNCE_ENTITY, m, m.rcpts)]
    else:
        out = [View("snd:" + m.sender_key, m, m.rcpts)]
        if not m.own and m.sreg and not is_freemail(m.sreg):
            out.append(View("dom:" + m.sreg, m, m.rcpts))
    if m.direction != "inbound":
        return out
    if m.ipc == "public" and m.sender:
        out.append(View("net:" + subnet_of(m.ip), m, m.rcpts))
    for r in m.rcpts:
        if r[1] not in STRUCTURAL:
            out.append(View("rcp:" + r[0], m, [r]))
    return out


def _kept(s: Session, cfg: Config) -> bool:
    """The size rules of the copy views (a primary session is always kept)."""
    if s.kind == "dom":
        return len({v.message.sender_key for v in s.views}) >= 2
    if s.kind == "net":
        return len({v.message.sreg for v in s.views}) >= 2
    if s.kind == "rcp":
        return len(s.views) >= cfg.min_events_rcp
    return True


def sessionize(messages: Iterable[Message], cfg: Config, wanted=None) -> list[Session]:
    """Cut each entity's messages when idle for more than `idle_gap` or longer than
    `max_session`. Sessions come out ordered by (start, entity). `wanted(entity)`: leave out others."""
    by_entity: dict[str, list[View]] = {}
    for m in messages:
        for v in views(m):
            by_entity.setdefault(v.entity, []).append(v)
    out: list[Session] = []
    for entity in sorted(filter(wanted, by_entity) if wanted else by_entity):
        cur: Session | None = None
        for v in sorted(by_entity[entity], key=lambda v: (v.message.ts, v.message.key)):
            ts = v.message.ts
            if cur is None or ts - cur.end > cfg.idle_gap or ts - cur.start > cfg.max_session:
                cur = Session(session_id(entity, ts), entity, entity[:3], ts, ts)
                out.append(cur)
            cur.views.append(v)
            cur.end = ts
    kept = [s for s in out if _kept(s, cfg)]
    kept.sort(key=lambda s: (s.start, s.entity))
    return kept
