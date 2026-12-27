"""What each entity usually does, and how common domains, templates and networks are.

Learned in order: every session is fingerprinted against the history before it and then added.
Only delivered mail teaches anything. A session with none leaves no history, so a sender that
is always blocked never becomes established. A set at `profile_set_cap` stops growing and is no
longer used for novelty.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .config import Config, domain_of, is_freemail, registrable
from .embed import token_hash

if TYPE_CHECKING:  # pragma: no cover
    from .aggregate import SessionAgg

POPULARITY_CAP = 64         # distinct entities counted per key
USUAL_ENTITIES = 5          # a template or network of this many entities is common property
SETS = ("rcpts", "rdoms", "nets", "tpls", "hours")
TABLES = ("sdoms", "tpls", "nets")
MAXIMA = ("max_messages", "max_rcpts", "max_own_rcpts", "max_bytes_ext", "max_10m", "max_1h")


class Profile:
    """History of one entity."""

    __slots__ = ("sessions", "first_seen", "last_seen", "sets", *MAXIMA)

    def __init__(self, first_seen: float) -> None:
        self.sessions = 0           # with delivered mail
        self.first_seen = self.last_seen = first_seen
        self.sets: dict[str, set] = {k: set() for k in SETS}
        for k in MAXIMA:
            setattr(self, k, 0)

    def to_dict(self) -> dict:
        d = {k: getattr(self, k) for k in ("sessions", "first_seen", "last_seen", *MAXIMA)}
        d["sets"] = {k: sorted(v) for k, v in self.sets.items() if v}
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Profile":
        p = cls(d["first_seen"])
        for k in ("sessions", "last_seen", *MAXIMA):
            setattr(p, k, d[k])
        for k, v in d["sets"].items():
            p.sets[k] = set(v)
        return p


class Profiles:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.n_sessions = 0                             # learned, of every kind
        self.window_start: float | None = None
        self.window_end: float | None = None
        self.entities: dict[str, Profile] = {}
        # table -> key -> hashes of the last POPULARITY_CAP sender entities (snd:) that used it,
        # the latest last (a dict as an ordered set)
        self.used: dict[str, dict[str, dict[int, None]]] = {t: {} for t in TABLES}
        self.contacted: dict[str, float] = {}           # external address or domain -> last time
        self.own_nets: dict[str, float] = {}            # networks own senders used -> last time

    # ------------------------------------------------------------------------------ reading
    def get(self, entity: str) -> Profile | None:
        return self.entities.get(entity)

    def history(self, entity: str) -> int:
        p = self.entities.get(entity)
        return p.sessions if p else 0

    def usable_set(self, entity: str, name: str) -> set | None:
        """The known values of `name`, or None when the set is full or there is no history."""
        p = self.entities.get(entity)
        if p is None or len(p.sets[name]) >= self.cfg.profile_set_cap:
            return None
        return p.sets[name]

    def warmed(self, ts: float) -> bool:
        """Enough baseline before `ts` to call something globally new."""
        return (self.window_start is not None
                and ts - self.window_start >= self.cfg.warmup_days * 86400)

    def popularity(self, table: str, key: str, exclude: str = "") -> int:
        """Distinct sender entities that used `key`, `exclude` left out; stops at 64."""
        who = self.used[table].get(key, ())
        return len(who) - (len(who) < POPULARITY_CAP and token_hash(exclude) in who)

    def usual_template(self, tpl: str) -> bool:
        return self.popularity("tpls", tpl) >= USUAL_ENTITIES

    def shared_net(self, net: str) -> bool:
        """A network many senders use (a mail service): new for one sender means little."""
        return self.popularity("nets", net) >= USUAL_ENTITIES

    def routine(self, entity: str, tpl: str) -> bool:
        """An established sender using a template it is known for."""
        p = self.entities.get(entity)
        return p is not None and p.sessions >= self.cfg.min_history and tpl in p.sets["tpls"]

    def was_contacted(self, address: str) -> bool:
        """Own mailboxes wrote to this address, or to its domain unless that is freemail."""
        dom = registrable(domain_of(address))
        return address in self.contacted or not is_freemail(dom) and dom in self.contacted

    # ----------------------------------------------------------------------------- learning
    def update(self, a: "SessionAgg") -> None:
        self.n_sessions += 1
        if self.window_start is None or a.start < self.window_start:
            self.window_start = a.start
        if self.window_end is None or a.end > self.window_end:
            self.window_end = a.end
        if a.first_ok is None:
            return
        p = self.entities.get(a.entity)
        if p is None:
            p = self.entities[a.entity] = Profile(a.start)
        p.sessions += 1
        p.last_seen = max(p.last_seen, a.end)
        for k, n in zip(MAXIMA, (a.messages, a.max_rcpt_1h, a.n_own_rcpts, a.bytes_ext, a.max_10m,
                                 a.max_1h)):
            setattr(p, k, max(getattr(p, k), n))
        for k in SETS if a.kind in ("snd", "dom") else ("hours",):
            self._grow(p.sets[k], a.ok[k])
        if a.kind == "snd":
            self._learn_global(a)

    def _grow(self, known: set, values: list) -> None:
        for v in values:
            if len(known) >= self.cfg.profile_set_cap:
                return
            known.add(v)

    def _learn_global(self, a: "SessionAgg") -> None:
        who = token_hash(a.entity)
        for table, keys in (("sdoms", a.sdoms), ("tpls", a.ok["tpls"]), ("nets", a.ok["nets"])):
            for key in keys:
                seen = self.used[table].setdefault(key, {})
                seen.pop(who, None)
                seen[who] = None
                if len(seen) > POPULARITY_CAP:
                    del seen[next(iter(seen))]
        if not a.own:
            return
        for net in a.ok["nets"]:
            self.own_nets[net] = max(a.end, self.own_nets.get(net, 0.0))
        if a.n_ext_rcpts:
            for v in a.msgs:
                if v.message.direction == "outbound":
                    for addr, st, ts in v.rcpts:
                        if st == "delivered":
                            self._contact(addr, ts)

    def _contact(self, addr: str, ts: float) -> None:
        dom = registrable(domain_of(addr))
        for key in (addr,) if is_freemail(dom) else (addr, dom):
            self.contacted[key] = max(ts, self.contacted.get(key, 0.0))

    def evict(self, now: float) -> None:
        """Forget entities, contacts and networks not seen for `profile_ttl_days`, and what only
        forgotten senders used."""
        limit = now - self.cfg.profile_ttl_days * 86400
        self.entities = {e: p for e, p in self.entities.items() if p.last_seen >= limit}
        self.contacted = {k: t for k, t in self.contacted.items() if t >= limit}
        self.own_nets = {k: t for k, t in self.own_nets.items() if t >= limit}
        alive = {token_hash(e) for e in self.entities}
        for table, keys in self.used.items():
            left = {k: {h: None for h in who if h in alive} for k, who in keys.items()}
            self.used[table] = {k: who for k, who in left.items() if who}

    # -------------------------------------------------------------------------------- state
    def to_dict(self) -> dict:
        """JSON form, keys and sets sorted, except the popularity tables ("used"): latest last."""
        return {"n_sessions": self.n_sessions, "window": [self.window_start, self.window_end],
                "entities": {e: self.entities[e].to_dict() for e in sorted(self.entities)},
                "used": {t: {k: list(self.used[t][k]) for k in sorted(self.used[t])}
                         for t in TABLES},
                "contacted": dict(sorted(self.contacted.items())),
                "own_nets": dict(sorted(self.own_nets.items()))}

    @classmethod
    def from_dict(cls, d: dict, cfg: Config) -> "Profiles":
        self = cls(cfg)
        self.n_sessions = d["n_sessions"]
        self.window_start, self.window_end = d["window"]
        self.entities = {e: Profile.from_dict(p) for e, p in d["entities"].items()}
        self.used = {t: {k: dict.fromkeys(v) for k, v in d["used"][t].items()} for t in TABLES}
        self.contacted = dict(d["contacted"])
        self.own_nets = dict(d["own_nets"])
        return self
