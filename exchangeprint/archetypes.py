"""Archetypes: the kinds of behaviour an organisation's mail has (DESIGN.md section 8).

The library only names what someone thought of. Archetypes group every baseline session by
similarity, with no labels, then compare how often each kind appears now: a kind that grows or
shrinks (drift), one that is gone (vanished: a report that stopped) or one that never existed
(emerging: a new tool, a new kind of lure).

The grouping is leader clustering, a single pass in (start, session id) order: a session joins the
most similar leader (cosine >= 0.6, ties to the older), or becomes a leader itself. It has no random
start, and a later run can continue it. The leaders live in the state; the 48 largest with at least
three sessions are the archetypes `A01`...
"""
from __future__ import annotations

import math
from typing import Iterable, Mapping, Sequence

from .embed import f32

JOIN_SIM = 0.6
MIN_SESSIONS = 3
MAX_ARCHETYPES = 48
LABEL_PREFIXES = ("sig:", "kind:", "dir:", "status:", "tpl:", "lure:", "tz:")
LABEL_TOKENS = 5
SAMPLES = 5
DRIFT_Z = 4.0
DRIFT_MIN = 20
VANISHED_MIN = 5.0             # expected sessions
VANISHED_SHARE = 0.1           # a stray look-alike session does not count as life
VANISHED_DAYS = 5              # present on this many of the last 7 baseline days
VANISHED_HOURS = 20.0          # a shorter live window proves nothing
EMERGING_SIM = 0.9
EMERGING_KEYS = 3


class SparseIndex:
    """Cosine of a sparse unit row against every row added so far, by an inverted index. Products
    are summed in ascending column order, as everywhere, so both engines get the same numbers."""

    def __init__(self) -> None:
        self.n = 0
        self.postings: dict[int, tuple[list[int], list[float]]] = {}

    def add(self, row: Mapping[int, float]) -> int:
        for c, v in row.items():
            rows, vals = self.postings.setdefault(c, ([], []))
            rows.append(self.n)
            vals.append(v)
        self.n += 1
        return self.n - 1

    def scores(self, row: Mapping[int, float]) -> list[float]:
        """The cosine of every row added so far, by index."""
        out = [0.0] * self.n
        for c in sorted(row):
            v = row[c]
            for i, w in zip(*self.postings.get(c, ((), ()))):
                out[i] += v * w
        return out

    def best(self, row: Mapping[int, float]) -> tuple[int, float]:
        """(index, cosine) of the most similar row, the older one on a tie; (-1, 0) for none."""
        scores = self.scores(row)
        sim = max(scores, default=0.0)
        return (scores.index(sim), sim) if sim > 0.0 else (-1, 0.0)


def label_of(tokens: Mapping[str, float]) -> list[str]:
    """The heaviest bounded-vocabulary tokens of a session."""
    toks = [(-w, t) for t, w in tokens.items() if t.startswith(LABEL_PREFIXES)]
    return [t for _, t in sorted(toks)[:LABEL_TOKENS]]


class Archetypes:
    """The leaders of the baseline and their daily populations."""

    def __init__(self) -> None:
        self.leaders: list[dict] = []        # sid, label, n, entities, cols, vals, days
        self.days: dict[str, int] = {}       # day -> all sessions
        self.index = SparseIndex()

    def learn(self, sid: str, entity: str, day: str, row: Mapping[int, float],
              tokens: Mapping[str, float]) -> None:
        """Add one session. Call in (start, session id) order."""
        self.days[day] = self.days.get(day, 0) + 1
        i, sim = self.index.best(row)
        if i < 0 or sim < JOIN_SIM:
            i = self.index.add(row)
            self.leaders.append({"sid": sid, "label": label_of(tokens), "n": 0, "entities": [],
                                 "cols": list(row), "vals": list(row.values()), "days": {}})
        a = self.leaders[i]
        a["n"] += 1
        a["days"][day] = a["days"].get(day, 0) + 1
        if entity not in a["entities"] and len(a["entities"]) < SAMPLES:
            a["entities"].append(entity)

    def evict(self, first_day: str) -> None:
        """Forget the days before `first_day` and the leaders that then have no session left."""
        self.days = {d: n for d, n in self.days.items() if d >= first_day}
        kept = []
        for a in self.leaders:
            a["days"] = {d: n for d, n in a["days"].items() if d >= first_day}
            a["n"] = sum(a["days"].values())
            if a["n"]:
                kept.append(a)
        if len(kept) < len(self.leaders):
            self.leaders = kept
            self.index = SparseIndex()
            for a in kept:
                self.index.add(dict(zip(a["cols"], a["vals"])))

    def names(self) -> dict[int, str]:
        """{leader index: "A01"...} of the archetypes, largest first, the older on a tie."""
        order = sorted((i for i, a in enumerate(self.leaders) if a["n"] >= MIN_SESSIONS),
                       key=lambda i: (-self.leaders[i]["n"], i))
        return {i: f"A{k:02d}" for k, i in enumerate(order[:MAX_ARCHETYPES], 1)}

    def assign(self, row: Mapping[int, float]) -> tuple[int, float]:
        """(leader index, similarity) of a live session; index -1 below JOIN_SIM."""
        i, sim = self.index.best(row)
        return (i, sim) if sim >= JOIN_SIM else (-1, sim)

    def to_dict(self) -> dict:
        """JSON form; nine significant digits are enough to restore a float32."""
        return {"leaders": [{**a, "vals": [float(f"{x:.9g}") for x in a["vals"]]} for a in self.leaders],
                "days": self.days}

    @classmethod
    def from_dict(cls, d: Mapping) -> "Archetypes":
        a = cls()
        a.leaders = [{**x, "vals": [f32(v) for v in x["vals"]]} for x in d["leaders"]]
        a.days = dict(d["days"])
        for x in a.leaders:
            a.index.add(dict(zip(x["cols"], x["vals"])))
        return a


def _usual_share(days: Iterable[tuple[float, int]]) -> float:
    """The median of daily shares [(share, sessions of the day)], each day weighing as much as it
    has sessions: neither the first days, when every sender is new, nor quiet weekends move it."""
    days = sorted(days)
    half, seen = sum(n for _, n in days) / 2, 0
    for share, n in days:
        seen += n
        if seen >= half:
            return share
    return 0.0


def population_report(arch: Archetypes, live: Sequence[tuple[int, str, str]],
                      hours: float) -> tuple[list, list, list]:
    """(archetypes, vanished, drift) of a live window of `hours`. `live` has one (leader index,
    day, cluster key) per live session. Expected = the usual daily share of the baseline times
    the live sessions; z = (observed - expected) / sqrt(expected + 1)."""
    base_days = sorted(arch.days)
    total = len(live)
    seen: dict[int, list] = {}
    for i, day, key in live:
        s = seen.setdefault(i, [0, {}, set()])
        s[0] += 1
        s[1][day] = s[1].get(day, 0) + 1
        s[2].add(key)
    rows, vanished, drift = [], [], []
    for i, name in arch.names().items():
        a = arch.leaders[i]
        counts = [a["days"].get(d, 0) for d in base_days]
        share = _usual_share([(n / arch.days[d], arch.days[d]) for d, n in zip(base_days, counts)])
        observed, by_day, keys = seen.get(i, (0, {}, set()))
        expected = share * total
        z = (observed - expected) / math.sqrt(expected + 1.0)
        status = "stable"
        if abs(z) >= DRIFT_Z and max(observed, expected) >= DRIFT_MIN:
            status = "drift_up" if z > 0 else "drift_down"
        if (observed <= VANISHED_SHARE * expected and expected >= VANISHED_MIN and hours >= VANISHED_HOURS
                and sum(1 for n in counts[-7:] if n) >= VANISHED_DAYS):
            status = "vanished"
        rows.append({
            "id": name, "label": list(a["label"]), "status": status, "size": a["n"],
            "live_sessions": observed, "live_keys": len(keys), "expected": round(expected, 3),
            "z": round(z, 3), "share_base": round(share, 6),
            "share_live": round(observed / total, 6) if total else 0.0,
            "sample_entities": list(a["entities"]),
            "days": [[d, n] for d, n in zip(base_days, counts)]
            + [[d, by_day[d]] for d in sorted(by_day) if d not in arch.days]})
        if status == "vanished":
            vanished.append({"id": name, "label": list(a["label"]), "expected": round(expected, 3),
                             "observed": observed, "sample_entities": list(a["entities"])})
        elif status != "stable":
            drift.append({"id": name, "status": status, "z": round(z, 3), "observed": observed,
                          "expected": round(expected, 3)})
    drift.sort(key=lambda d: (-abs(d["z"]), d["id"]))
    return rows, vanished, drift


def emerging(items: Iterable[Mapping]) -> list[dict]:
    """Groups among live sessions that resemble no leader, leader-clustered at 0.9 and seen from
    at least three cluster keys. An item has sid, entity, key, row, tokens, severity, pattern;
    items come in (start, session id) order."""
    index, groups = SparseIndex(), []
    for it in items:
        i, sim = index.best(it["row"])
        if i < 0 or sim < EMERGING_SIM:
            index.add(it["row"])
            groups.append([it])
        else:
            groups[i].append(it)
    out = []
    for g in groups:
        keys = {it["key"] for it in g}
        if len(keys) < EMERGING_KEYS:
            continue
        pats: dict[str, int] = {}
        for it in g:
            if it["pattern"]:
                pats[it["pattern"]] = pats.get(it["pattern"], 0) + 1
        entities = sorted({it["entity"] for it in g})
        out.append({"label": label_of(g[0]["tokens"]), "sessions": len(g), "cluster_keys": len(keys),
                    "entities": entities[:20], "n_entities": len(entities),
                    "top_pattern": min(pats, key=lambda p: (-pats[p], p)) if pats else None,
                    "max_severity": max(it["severity"] for it in g),
                    "session_ids": [it["sid"] for it in g][:50]})
    out.sort(key=lambda e: (-e["sessions"], e["session_ids"][0]))
    return [{"id": f"E{k}", **e} for k, e in enumerate(out, 1)]
