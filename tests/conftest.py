"""Shared helpers: message trace records in the add-on's shape, and a small lab that runs them
through the engine core (no store, no detection)."""
from __future__ import annotations

import itertools
from collections import Counter
from datetime import datetime, timezone

import pytest

from exchangeprint import aggregate, baseline, fingerprint, messages, parser
from exchangeprint.config import Config, Context

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()      # a Tuesday
MIN, HOUR, DAY = 60, 3600, 86400
_serial = itertools.count(1)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")


def mail(ts: float, sender, rcpts, subject: str = "Weekly planning notes", status: str = "Delivered",
         ip="", size: int = 20_000, mid: str = "", tid: str = "") -> list[dict]:
    """The records of one message: one per recipient. `rcpts` is an address, or addresses, or
    (address, status) pairs. `ts` is seconds after T0."""
    n = next(_serial)
    out = []
    for r in [rcpts] if isinstance(rcpts, (str, tuple)) else rcpts:
        addr, st = r if isinstance(r, tuple) else (r, status)
        out.append({"Organization": "contoso.onmicrosoft.com", "MessageId": mid or f"<m{n}@mail.test>",
                    "Received": iso(T0 + ts), "SenderAddress": sender, "RecipientAddress": addr,
                    "Subject": subject, "Status": st, "ToIP": None, "FromIP": ip, "Size": size,
                    "MessageTraceId": tid or f"00000000-0000-0000-0000-{n:012d}", "Index": n})
    return out


def flat(*groups) -> list[dict]:
    return [r for g in groups for r in g]


class Lab:
    """baseline(records) then detect(records): fingerprints and aggregates by entity."""

    def __init__(self, **cfg) -> None:
        self.cfg = Config.from_dict({"own_domains": ["contoso.com"], **cfg})
        self.ctx = Context(self.cfg, self.cfg.own_domains)
        self.profiles = baseline.Profiles(self.cfg)
        self.aggs: list = []
        self.fps: list = []

    def rows(self, records):
        stats = Counter()
        rows = (parser.parse_record(r, self.cfg, stats) for r in records)
        return parser.dedupe([r for r in rows if r], stats)

    def messages(self, records):
        return messages.build(self.rows(records), self.cfg, self.ctx.own)

    def baseline(self, *groups) -> "Lab":
        self.aggs = aggregate.build(self.messages(flat(*groups)), self.ctx, self.profiles)
        self.fps = fingerprint.fingerprint_in_order(self.aggs, self.profiles, self.ctx)
        return self

    def detect(self, *groups) -> "Lab":
        self.aggs = aggregate.build(self.messages(flat(*groups)), self.ctx, self.profiles)
        self.fps = [fingerprint.fingerprint(a, self.profiles, self.ctx) for a in self.aggs]
        return self

    def agg(self, entity: str):
        found = [a for a in self.aggs if a.entity == entity]
        assert found, f"no session of {entity}: {sorted({a.entity for a in self.aggs})}"
        return found[-1]

    def fp(self, entity: str):
        return next(f for f in reversed(self.fps) if f.entity == entity)

    def signals(self, entity: str) -> dict[str, int]:
        """{signal kind: severity} of the entity's last session."""
        return {s.kind: s.severity for s in self.fp(entity).signals}


@pytest.fixture
def lab():
    return Lab
