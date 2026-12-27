"""The engine: build a baseline, tune the threshold, detect (DESIGN.md sections 8-10).

Every batch goes the same way: rows -> messages -> sessions -> fingerprints -> vectors. A baseline
learns them in order. `detect` compares a live window with the finished baseline and never changes
the state, unless `learn` asks it to add the sessions that nothing flagged.

The state is one gzip JSON file that the browser engine reads and writes too.
"""
from __future__ import annotations

import math
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from . import __version__, allowlist, analyst, campaigns, catalogue, entities, target as targets
from .aggregate import SessionAgg, build as build_sessions
from .archetypes import Archetypes, SparseIndex, emerging, population_report
from .baseline import MAXIMA, TABLES, Profiles
from .config import Config, Context, domain_of, registrable
from .embed import HashingEmbedder, dot, f32, percentile
from .fingerprint import Fingerprint, fingerprint, fingerprint_in_order, known_sender, learn_stop_tokens
from .jsonio import read_gz_json, write_gz_json
from .library import LIBRARY
from .messages import build as build_messages, own_domains
from .parser import Row
from .patterns import build_view, library_version, match
from .progress import Progress
from .sending import outcome, sending
from .store import VectorStore

STATE_FILE = "state.json.gz"
STATE_FORMAT = 1
REPORT_SCHEMA = 1
NEIGHBOURS = 5
CLUSTER_ENTITIES = 50
CLUSTER_MAX = 3000               # different vectors compared with one another
TUNE_MIN_SESSIONS = 10
TUNE_FLOOR, TUNE_CEILING = 0.6, 0.8
LEARNED_GAP = 3600               # seconds without a row that a learned period may span
MAX_CONFIDENCE = {d.id: d.max_confidence for d in LIBRARY}
COMPLETENESS = ("sender", "subject", "size", "ip", "to_ip", "mid")


# ------------------------------------------------------------------------------- the state

class State:
    """Everything learned: configuration, profiles, vectors, archetypes and campaigns."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.own_domains: dict = {"domains": [], "source": "configured"}
        self.profiles = Profiles(cfg)
        self.store = VectorStore()
        self.stop_tokens: list[str] = []
        self.archetypes = Archetypes()
        self.campaigns: list[dict] = []
        self.results_until: float | None = None      # end of the last window learned
        self.learned: list[list[float]] = []         # periods whose rows were learned, in order

    def context(self) -> Context:
        """`partners`: the domains that wrote to the organisation and were written to."""
        sdoms, contacted = self.profiles.used["sdoms"], self.profiles.contacted
        return Context(self.cfg, self.own_domains["domains"], [d for d in contacted if d in sdoms])

    def has_learned(self, ts: float) -> bool:
        i = bisect_right(self.learned, ts, key=lambda x: x[0])
        return i > 0 and ts <= self.learned[i - 1][1]

    def cover(self, times: Iterable[float]) -> None:
        """Note the periods of these rows, joined with those already learned."""
        new: list[list[float]] = []
        for t in sorted(times):
            if new and t - new[-1][1] <= LEARNED_GAP:
                new[-1][1] = t
            else:
                new.append([t, t])
        out: list[list[float]] = []
        for lo, hi in sorted(self.learned + new):
            if out and lo - out[-1][1] <= LEARNED_GAP:
                out[-1][1] = max(out[-1][1], hi)
            else:
                out.append([lo, hi])
        self.learned = out

    def embedder(self) -> HashingEmbedder:
        return HashingEmbedder(self.store.dim, self.stop_tokens)

    @property
    def window(self) -> list:
        return [self.profiles.window_start, self.profiles.window_end]

    def to_json(self) -> dict:
        profiles = self.profiles.to_dict()
        arch = self.archetypes.to_dict()
        return {"exchangeprint_state": STATE_FORMAT, "version": __version__,
                "config": self.cfg.to_dict(), "own_domains": self.own_domains, "window": self.window,
                "popularity": profiles.pop("used"), "profiles": profiles,
                "stop_tokens": self.stop_tokens, "vectors": self.store.to_list(),
                "archetypes": arch["leaders"], "days": arch["days"], "campaigns": self.campaigns,
                "results_until": self.results_until, "learned": self.learned}

    @classmethod
    def from_json(cls, d) -> "State":
        """ValueError for anything that is not a state of this format."""
        if not isinstance(d, dict) or d.get("exchangeprint_state") != STATE_FORMAT:
            raise ValueError(f"not an exchangeprint state (format {STATE_FORMAT})")
        bad = _misfit(d, STATE_SHAPE)
        if bad:
            raise ValueError(f"damaged exchangeprint state ({bad})")
        try:
            s = cls(Config.from_dict(d["config"]))
            s.own_domains = d["own_domains"]
            s.profiles = Profiles.from_dict({**d["profiles"], "used": d["popularity"]}, s.cfg)
            s.stop_tokens = list(d["stop_tokens"])
            s.store = VectorStore.from_list(d["vectors"])
            s.archetypes = Archetypes.from_dict({"leaders": d["archetypes"], "days": d["days"]})
            s.campaigns = list(d["campaigns"])
            s.results_until = d["results_until"]
            s.learned = [list(x) for x in d["learned"]]
        except (KeyError, TypeError, AttributeError, IndexError, OverflowError, ValueError) as e:
            raise ValueError(f"damaged exchangeprint state ({type(e).__name__}: {e})") from None
        return s

    def save(self, path: str | Path) -> Path:
        """Write the state file; `path` is a directory or a file name ending in .gz."""
        path = _state_path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        write_gz_json(path, self.to_json())
        return path

    @classmethod
    def load(cls, path: str | Path) -> "State":
        return cls.from_json(read_gz_json(_state_path(path)))


NUMBER = (int, float)
_PROFILE = {"sessions": int, "first_seen": NUMBER, "last_seen": NUMBER, **{k: NUMBER for k in MAXIMA},
            "sets": {"*": list}}
_LEADER = {"sid": str, "label": [str], "n": int, "entities": [str], "cols": [int], "vals": [NUMBER],
           "days": {"*": int}}
_CAMPAIGN = {"id": str, "patterns": {"*": int}, "signature": {"*": str}, "keys": [str], "attack": bool,
             "first_seen": NUMBER, "last_seen": NUMBER, "days": [str], "sessions": int, "entities": [str],
             "cluster_keys": [str], "sender_domains": [str], "networks": [str], "recipients": [str],
             "delivered": int, "blocked": int, "max_risk": int, "spans": {"*": [NUMBER]},
             "events": [{"stage": str, "ts": NUMBER, "session_id": str, "what": str, "suspect": str}]}
STATE_SHAPE = {
    "config": dict, "own_domains": {"domains": [str], "source": str}, "window": [NUMBER],
    "popularity": {t: {"*": [int]} for t in TABLES},
    "profiles": {"n_sessions": int, "window": [NUMBER], "entities": {"*": _PROFILE},
                 "contacted": {"*": NUMBER}, "own_nets": {"*": NUMBER}},
    "stop_tokens": [str], "vectors": [list], "archetypes": [_LEADER], "days": {"*": int},
    "campaigns": [_CAMPAIGN], "results_until": NUMBER, "learned": [[NUMBER]]}


def _misfit(x, shape, where: str = "state") -> str:
    """Where a parsed state first differs from `shape`, or ''. A shape is a type, [shape of every
    element] or {key: shape}, with "*" for any key."""
    if isinstance(shape, dict):
        if not isinstance(x, dict):
            return f"{where}: expected an object"
        if "*" in shape:
            return next((bad for k in x if (bad := _misfit(x[k], shape["*"], f"{where}.{k}"))), "")
        return next((bad for k, s in shape.items() if (bad := _misfit(x[k], s, f"{where}.{k}")
                                                       if k in x else f"{where}.{k}: missing")), "")
    if isinstance(shape, list):
        if not isinstance(x, list):
            return f"{where}: expected a list"
        return next((bad for i, y in enumerate(x) if (bad := _misfit(y, shape[0], f"{where}[{i}]"))), "")
    if not isinstance(x, shape) or isinstance(x, bool) and shape is not bool:
        return f"{where}: unexpected {type(x).__name__}"
    return "" if not isinstance(x, float) or math.isfinite(x) else f"{where}: not a number"


def _state_path(path: str | Path) -> Path:
    path = Path(path)
    return path if path.name.endswith(".gz") else path / STATE_FILE


# ------------------------------------------------------------------------------- baseline

def build_baseline(rows: Sequence[Row], cfg: Config, state: State | None = None,
                   progress: Progress | None = None) -> State:
    """Learn a baseline, or extend `state` in place with the rows of periods it has not learned (its
    own configuration and own domains then stay as they are). ValueError when there is no session."""
    prog = progress or Progress()
    fresh = state is None
    if fresh:
        state = State(cfg)
        state.own_domains = own_domains(rows, cfg)
    ctx = state.context()
    prog.step("sessions")
    given = len(rows)
    rows = [r for r in rows if not state.has_learned(r.ts)]
    aggs = build_sessions(build_messages(rows, state.cfg, ctx.own), ctx, state.profiles)
    aggs = [a for a in aggs if a.session_id not in state.store.index]
    if not aggs:
        raise ValueError("no sessions: the files hold no usable message trace rows" if fresh else
                         f"no new sessions to add: {given - len(rows)} of {given} rows are from periods "
                         "already learned")
    state.cover(r.ts for r in rows)
    prog.step("fingerprint", len(aggs))
    fps = fingerprint_in_order(aggs, state.profiles, ctx)
    if fresh:
        state.stop_tokens = learn_stop_tokens([f.tokens for f in fps], state.cfg)
    prog.step("archetypes", len(aggs))
    embedder = state.embedder()
    first = _oldest_day(state)
    for i, (a, f) in enumerate(zip(aggs, fps)):
        if a.start >= first:
            _remember(state, a, f, embedder.embed_one(f.tokens))
        prog.tick(i + 1)
    _evict(state)
    state.results_until = state.profiles.window_end
    prog.finish()
    return state


def _remember(state: State, a: SessionAgg, fp: Fingerprint, row: Mapping[int, float]) -> None:
    real = any(not analyst.is_churn(s.kind, s.severity) for s in fp.signals)
    state.store.add(a.session_id, a.entity, a.start, row, real)
    state.archetypes.learn(a.session_id, a.entity, campaigns.day_of(a.start), row, fp.tokens)


def _oldest_day(state: State) -> float:
    """The start of the first day still kept, counted from the end of the window."""
    return (state.profiles.window_end // 86400 - state.cfg.profile_ttl_days) * 86400


def _evict(state: State) -> None:
    """Forget what is older than its time to live, counted from the end of the window. Vectors and
    archetypes go by whole days."""
    now = state.profiles.window_end
    first = _oldest_day(state)
    state.profiles.evict(now)
    old = [r for r in state.store.rows() if r[2] < first]
    if old:
        kept = VectorStore(state.store.dim)
        for r in state.store.rows():
            if r[2] >= first:
                kept.add(*r)
        state.store = kept
        state.archetypes.evict(campaigns.day_of(first))
    state.campaigns = campaigns.evict(state.campaigns, now, state.cfg)


# ----------------------------------------------------------------------------------- tune

def tune(state: State, apply: bool = False, progress: Progress | None = None) -> dict:
    """Leave-one-out nearest-neighbour scores of the baseline, and the outlier threshold they
    suggest: just below the score of one session in a thousand, from TUNE_FLOOR to TUNE_CEILING. A session with nothing
    but everyday change is never an outlier, so it counts as 1. The warm-up days, when everything is
    new, are left out."""
    n = len(state.store)
    if n < TUNE_MIN_SESSIONS:
        raise ValueError(f"tuning needs at least {TUNE_MIN_SESSIONS} baseline sessions, there are {n}")
    prog = progress or Progress()
    rows = list(state.store.rows())
    warm = state.window[0] + state.cfg.warmup_days * 86400
    rows = [r for r in rows if r[2] >= warm] or rows
    n = len(rows)
    count = min(n, state.cfg.tune_max_queries)
    prog.step("tune", count)
    scores = []
    for i in range(count):
        sid, _, _, row, real = rows[i * n // count]
        scores.append(state.store.search(row, 1, exclude=(sid,))[0][0][1] if real else 1.0)
        prog.tick(i + 1)
    p = {q: percentile(scores, q) for q in (0.1, 1, 5, 50)}
    fit = p[0.1] - 0.02
    suggested = min(TUNE_CEILING, max(TUNE_FLOOR, fit))
    out = {"sessions": len(state.store), "queries": count, "current": state.cfg.outlier_threshold,
           "suggested": round(suggested, 4), "limited": fit != suggested,
           "percentiles": {f"p{q}": round(v, 6) for q, v in p.items()}, "applied": apply}
    if apply:
        state.cfg.outlier_threshold = out["suggested"]
    prog.finish()
    return out


# --------------------------------------------------------------------------------- detect

def cluster_key(a: SessionAgg) -> str:
    """What counts as one source: the registrable domain of an external sender, else the entity.
    One domain with a hundred addresses is one source."""
    if a.kind in ("snd", "dom") and not a.own and a.address != "<>":
        return registrable(a.address if a.kind == "dom" else domain_of(a.address))
    return a.entity


class _Live:
    """One session of the live window and everything found out about it."""

    def __init__(self, a: SessionAgg, fp: Fingerprint, row: Mapping[int, float]) -> None:
        self.a, self.fp, self.row = a, fp, row
        self.key = cluster_key(a)
        self.severities = {s.kind: s.severity for s in fp.signals}
        self.types: list[str] = []
        self.hits: list = []
        self.own_best = None
        self.matches: list = []
        self.cluster: tuple[dict, float] | None = None
        self.suppressed: str | None = None
        self.archetype: tuple[str, float] | None = None
        self.campaign: dict | None = None
        self.outcome = outcome(a.kind, a.own and "own_domain_spoof" not in self.severities, a.status)
        self.sending = sending(a, fp.timing, fp.features)

    @property
    def nn(self) -> float:
        return self.hits[0][1] if self.hits else 0.0

    @property
    def top(self):
        return self.matches[0] if self.matches else None

    @property
    def malicious_top(self):
        """The best attack or abuse match, when that family leads."""
        return self.top if self.top and self.top.family != "benign" else None


def detect(rows: Sequence[Row], state: State, learn: bool = False, allow: Sequence[Mapping] | None = None,
           *, stats: Mapping[str, int] | None = None, progress: Progress | None = None,
           target: targets.Target | None = None, baseline: bool = True) -> dict:
    """The report on a live window. `allow` holds allow-list entries, `stats` the counters of the
    parser. The state changes only with `learn`: it then gains the campaigns and the sessions that
    were not flagged. `target`: only the mail of these source addresses (DESIGN.md section 16);
    then `baseline=False` compares with nothing and takes the configuration of an empty state."""
    if target and learn:
        raise ValueError("a targeted run never learns")
    if not baseline and (not target or len(state.store)):
        raise ValueError("a run without a baseline needs a target and an empty state")
    if baseline and not len(state.store):
        raise ValueError("the state holds no baseline")
    cold = not baseline
    prog = progress or Progress()
    if target:
        rows = [r for r in rows if target.keep(r)]
        if not rows:
            raise targets.NoTargetMail(target.report(stats or {}, against=None if cold else _against(rows, state)),
                                       targets.unusable(stats or {}))
    if cold:
        state = State(state.cfg)
        state.own_domains = own_domains(rows, state.cfg, lone=True)
    cfg, ctx = state.cfg, state.context()
    ctx.target, ctx.cold = target, cold
    prog.step("sessions")
    messages = build_messages(rows, cfg, ctx.own)
    aggs = build_sessions(messages, ctx, state.profiles)
    if not aggs:
        raise ValueError("no sessions: the files hold no usable message trace rows")

    prog.step("fingerprint", len(aggs))
    embedder = state.embedder()
    lives = []
    for a in aggs:
        fp = fingerprint(a, state.profiles, ctx)
        lives.append(_Live(a, fp, embedder.embed_one(fp.tokens)))
        if known_sender(a, fp.signals, ctx):
            lives[-1].suppressed = "known sender"
        prog.tick(len(lives))
    prog.step("neighbours", len(lives))
    for i, x in enumerate(() if cold else lives):
        x.hits, x.own_best = state.store.search(x.row, NEIGHBOURS, entity=x.a.entity,
                                                exclude=(x.a.session_id,))
        prog.tick(i + 1)
    prog.step("patterns", len(lives))
    for i, x in enumerate(lives):
        x.matches = match(LIBRARY, build_view(x.a, x.fp, state.profiles))
        x.types = _types(x, cfg, cold)
        prog.tick(i + 1)
    prog.step("clusters")
    clusters, not_compared = ([], 0) if target else _clusters(lives, cfg)
    prog.step("archetypes")
    kinds, vanished, drift, new_kinds = _archetypes(lives, state, target)
    prog.step("campaigns")
    found, stored = _campaigns(lives, state)
    chains = {c["id"]: campaigns.kill_chain(c["events"], cfg) for c in found}
    if target:
        for chain in filter(None, chains.values()):
            chain["not_evaluated"] = [s for s in chain["missing"] if s in targets.UNSEEN_STAGES]
            chain["missing"] = [s for s in chain["missing"] if s not in targets.UNSEEN_STAGES]

    prog.step("analyst")
    anomalies = [_anomaly(x, chains, cold) for x in lives if x.types]
    by_id = {c["id"]: c for c in found}
    for a in anomalies:
        c = by_id.get(a["campaign"])
        if c:
            c["max_risk"] = max(c["max_risk"], a["analysis"]["risk_score"])
    prog.step("tables")
    start, end = messages[0].ts, max(m.ts for m in messages)
    buckets = entities.Buckets(start, end)
    tables, totals = entities.sender_tables(messages, anomalies, state.profiles, buckets, target, cold)
    flagged = [(a, x.a) for a, x in zip(anomalies, (x for x in lives if x.types))]
    tables["ips"], ip_totals, totals["ips"] = entities.ip_table(messages, flagged, state.profiles, ctx, buckets)
    boxes, totals["mailboxes"] = entities.mailbox_table(messages, anomalies, state.profiles, buckets, target, cold)
    before = {c["id"] for c in state.campaigns}
    here = {x.a.session_id for x in lives}
    nn = [x.nn for x in lives]
    report = {
        "exchangeprint": __version__, "schema": REPORT_SCHEMA,
        "org": sorted({m.org for m in messages if m.org}), "own_domains": state.own_domains,
        "window": {"start": _iso(start), "end": _iso(end)}, "rows": len(rows),
        "messages": sum(not m.again for m in messages), "sessions": len(lives), "parse_stats": dict(stats or {}),
        "completeness": _completeness(rows),
        "thresholds": {"outlier": cfg.outlier_threshold, "cluster": cfg.cluster_threshold},
        "baseline": None if cold else {
            "sessions": len(state.store), "from": _iso(state.window[0]), "to": _iso(state.window[1]),
            "days": len(state.archetypes.days)},
        "score_distribution": {"p1": percentile(nn, 1), "p50": percentile(nn, 50)},
        "status": dict(Counter(s for m in messages for _, s, _ in m.rcpts)),
        "directions": dict(Counter(m.direction for m in messages)),
        "series": _series(messages, anomalies, buckets), "clusters": clusters,
        "cluster_skipped": not_compared,
        "anomalies": anomalies, "results": [_result(x, cold) for x in lives],
        "patterns": _pattern_counts(lives), "archetypes": kinds, "emerging": new_kinds,
        "vanished": vanished, "drift": drift,
        "campaigns": sorted((campaigns.report_dict(c, here, before, chains[c["id"]]) for c in found),
                            key=lambda c: (-c["max_risk"], c["id"])),
        **tables, "ip_totals": ip_totals, "mailboxes": boxes, "tables_total": totals}
    if target:
        _as_targeted(report, target, stats or {}, None if cold else _against(rows, state), aggs, {r.ip for r in rows})
    if learn:
        report["learned"] = _learn(lives, stored, state)
        state.cover(r.ts for r in rows)
    allowlist.apply(report, allow)
    prog.finish()
    return _rounded(report)


def _against(rows: Sequence[Row], state: State) -> dict[str, int]:
    """The rows of a targeted run before, within and after the period of the baseline."""
    lo, hi = state.window
    before, after = sum(r.ts < lo for r in rows), sum(r.ts > hi for r in rows)
    return {"before": before, "within": len(rows) - before - after, "after": after}


def _as_targeted(report: dict, target: targets.Target, stats: Mapping[str, int], against: Mapping | None,
                 aggs: Sequence[SessionAgg], ips: set[str]) -> None:
    """The target block, and None for what the choice of the rows decides or no baseline can tell."""
    report["target"] = target.report(stats, report["rows"], report["messages"], aggs, against,
                                     report["own_domains"]["source"], ips)
    report["parse_stats"] = targets.own_stats(stats)
    report["completeness"]["ip"] = None
    report["thresholds"]["cluster"] = None
    if against is None:
        report["thresholds"]["outlier"] = None
        report["score_distribution"] = {"p1": None, "p50": None}
        for c in report["campaigns"]:
            c["new"] = None


def _types(x: _Live, cfg: Config, cold: bool) -> list[str]:
    """OUTLIER (unlike the baseline, and more than everyday change) and PATTERN (a strong attack or
    abuse match, as sure as that pattern can be, and always a sender on the threat list, however
    ordinary its mail looks). Clusters and campaigns are added later."""
    out = []
    if not cold and x.nn < cfg.outlier_threshold and not all(
            analyst.is_churn(k, n) for k, n in x.severities.items()):
        out.append("OUTLIER")
    m = x.malicious_top
    if "threat_list" in x.severities or (
            m and m.score >= cfg.pattern_flag_score and m.confidence == MAX_CONFIDENCE[m.id]):
        out.append("PATTERN")
    return out


def _clusters(lives: Sequence[_Live], cfg: Config) -> tuple[list[dict], int]:
    """Near-identical sessions of several sources, each with a real signal: single linkage at the
    cluster threshold. Mail that is known to the baseline or was wholly blocked needs a strong
    signal: spam runs look alike every day. Adds CLUSTER to the members. The work grows with the
    square of the different vectors, so at most CLUSTER_MAX are compared, delivered mail and strong
    signals first; the second value is the number of sessions left out."""
    elig = [x for x in lives if not x.suppressed and (x.fp.max_severity >= 3 or x.fp.max_severity == 2
            and x.nn < cfg.cluster_max_nn and x.outcome != "blocked")]
    same: dict[tuple, list[int]] = {}                # equal vectors are compared once
    for i, x in enumerate(elig):
        same.setdefault(tuple(x.row.items()), []).append(i)
    kinds = sorted(same.values(), key=lambda k: (elig[k[0]].outcome == "blocked",
                                                 -elig[k[0]].fp.max_severity, k[0]))[:CLUSTER_MAX]
    kinds.sort()
    skipped = len(elig) - sum(map(len, kinds))
    index = SparseIndex()
    parent = list(range(len(kinds)))
    links = [len(k) - 1 for k in kinds]              # near-identical others of each member

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, members in enumerate(kinds):
        row = elig[members[0]].row
        for j, s in enumerate(index.scores(row)):
            if f32(s) >= cfg.cluster_threshold:
                links[i] += len(kinds[j])
                links[j] += len(members)
                a, b = find(i), find(j)
                parent[max(a, b)] = min(a, b)
        index.add(row)
    groups: dict[int, list[int]] = {}
    near = {}
    for i, members in enumerate(kinds):
        groups.setdefault(find(i), []).extend(members)
        near.update(dict.fromkeys(members, links[i]))
    out = []
    for ms in map(sorted, groups.values()):          # in the order of the earliest member
        keys = {elig[i].key for i in ms if elig[i].a.kind != "net"}
        if len(keys) < cfg.cluster_min_entities:
            continue
        c = min(ms, key=lambda i: (-near[i], i))
        sims = {i: 1.0 if i == c else dot(elig[i].row, elig[c].row) for i in ms}
        others = [s for i, s in sims.items() if i != c]
        names = sorted({elig[i].a.entity for i in ms})
        cluster = {"id": f"C{len(out) + 1}", "size": len(ms), "entities": names[:CLUSTER_ENTITIES],
                   "n_entities": len(names), "cluster_keys": len(keys), "centre": elig[c].a.session_id,
                   "min_similarity": min(others), "max_similarity": max(others)}
        out.append(cluster)
        for i in ms:
            elig[i].cluster = (cluster, sims[i])
            elig[i].types.append("CLUSTER")
    return out, skipped


def _archetypes(lives: Sequence[_Live], state: State, target=None):
    arch = state.archetypes
    names = arch.names()
    seen, strangers = [], []
    for x in lives:
        i, sim = arch.assign(x.row)
        if i in names:
            x.archetype = (names[i], sim)
        if i < 0:
            strangers.append({"sid": x.a.session_id, "entity": x.a.entity, "key": x.key, "row": x.row,
                              "tokens": x.fp.tokens, "severity": x.fp.max_severity,
                              "pattern": x.top.id if x.top else None})
        seen.append((i, campaigns.day_of(x.a.start), x.key))
    if target:                                       # the volumes of all mail are not known
        return [], [], [], []
    hours = (max(x.a.end for x in lives) - min(x.a.start for x in lives)) / 3600
    return *population_report(arch, seen, hours), emerging(strangers)


def new_nets(x: _Live) -> list[str]:
    """The networks its novel_source_net signal names."""
    return next((s.details for s in x.fp.signals if s.kind == "novel_source_net"), [])


def _campaigns(lives: Sequence[_Live], state: State) -> tuple[list[dict], list[dict]]:
    """(campaigns seen in this window, all stored ones after it). Adds CAMPAIGN to the members of
    a wide campaign with an attack pattern."""
    suspects = {x.a.marks["reply_to_suspect"]["suspect_session"] for x in lives
                if "reply_to_suspect" in x.a.marks and not x.suppressed}
    cands, by_sid = [], {}
    for x in lives:
        m = x.malicious_top
        if m and m.score < campaigns.ATTACK_MIN:
            m = None
        if x.suppressed or not (m or x.types and x.fp.max_severity >= 2
                                or x.a.session_id in suspects or "adapted" in x.a.marks):
            continue
        by_sid[x.a.session_id] = x
        cands.append(campaigns.Candidate(x.a, x.severities, m.id if m else "", m.family if m else "",
                                         m.confidence if m else "", bool(x.types), x.key,
                                         new_nets(x)))
    found, member, stored = campaigns.build(cands, state.campaigns, state.profiles.usual_template,
                                            state.cfg)
    for sid, c in member.items():
        by_sid[sid].campaign = c
        if c["attack"] and campaigns.is_wide(c):
            by_sid[sid].types.append("CAMPAIGN")
    return found, stored


def _learn(lives: Sequence[_Live], stored: list[dict], state: State) -> dict:
    """Add the sessions that nothing flagged and that start after the last learned window, and
    keep the campaigns."""
    since = state.results_until
    new = [x for x in lives if not x.types and not x.suppressed and x.a.start > since
           and x.a.session_id not in state.store.index]
    for x in new:
        state.profiles.update(x.a)
        _remember(state, x.a, x.fp, x.row)
    state.campaigns = stored
    state.results_until = max(since, max(x.a.end for x in lives))
    _evict(state)
    return {"sessions": len(new), "campaigns": len(state.campaigns),
            "results_until": _iso(state.results_until)}


# --------------------------------------------------------------------------- report pieces

def _anomaly(x: _Live, chains: Mapping[str, dict | None], cold: bool) -> dict:
    a, c = x.a, x.campaign
    ips = [ip for ip, _ in sorted(a.ips.items(), key=lambda kv: (-kv[1], kv[0])) if ip != campaigns.OTHER]
    out = {
        "session_id": a.session_id, "entity": a.entity, "display": a.display, "kind": a.kind,
        "own": a.own, "start": a.start, "end": a.end, "messages": a.messages,
        "recipients": a.recipients, "status": dict(a.status), "directions": dict(a.directions),
        "types": list(x.types), "nn_score": None if cold else x.nn, "nn_session": x.hits[0][0] if x.hits else None,
        "own_history_score": x.own_best[1] if x.own_best else None,
        "cluster": x.cluster[0] if x.cluster else None,
        "cluster_score": x.cluster[1] if x.cluster else None, "suppressed": x.suppressed,
        "signals": [{**s.to_dict(), "catalogue": list(catalogue.signal_ids(s.kind))}
                    for s in x.fp.signals],
        "fingerprint": x.fp.text,
        "features": {**x.fp.features, "nets": [n for n in a.nets if n != campaigns.OTHER],
                     "source_ips": ips[:entities.IPS_MAX], "n_ips": a.n_ips,
                     "no_ip": a.messages - sum(a.ips.values())},
        "edges": a.edges, "related": list(a.related), "marks": a.marks,
        "matched_patterns": [m.to_dict() for m in x.matches],
        "archetype": {"id": x.archetype[0], "sim": x.archetype[1]} if x.archetype else None,
        "timing": x.fp.timing, "outcome": x.outcome, "sending": x.sending,
        "campaign": c["id"] if c else None}
    out["analysis"] = analyst.analyse(out, c, chains[c["id"]] if c else None)
    out["cluster"] = x.cluster[0]["id"] if x.cluster else None
    return out


def _result(x: _Live, cold: bool) -> dict:
    a, m = x.a, x.top
    return {"session_id": a.session_id, "entity": a.entity, "kind": a.kind, "start": a.start,
            "end": a.end, "messages": a.messages, "recipients": a.recipients, "status": dict(a.status),
            "types": list(x.types), "nn_score": None if cold else x.nn, "nn_session": x.hits[0][0] if x.hits else None,
            "signals": [s.kind for s in x.fp.signals], "top_pattern": m.id if m else None,
            "pattern_score": m.score if m else None,
            "archetype": x.archetype[0] if x.archetype else None,
            "campaign": x.campaign["id"] if x.campaign else None, "outcome": x.outcome,
            "sending": x.sending["mode"],
            "neighbours": [{"session_id": s, "score": v} for s, v in x.hits]}


def _pattern_counts(lives: Sequence[_Live]) -> dict:
    """Sessions by their top pattern."""
    counts: dict[str, dict] = {}
    unmatched = 0
    for x in lives:
        if not x.top:
            unmatched += 1
            continue
        c = counts.setdefault(x.top.id, {"sessions": 0, "entities": set(), "anomalies": 0})
        c["sessions"] += 1
        c["entities"].add(x.a.entity)
        c["anomalies"] += bool(x.types)
    return {"library_version": library_version(LIBRARY), "library": [d.to_dict() for d in LIBRARY],
            "counts": {p: {**c, "entities": len(c["entities"])} for p, c in counts.items()},
            "unmatched": unmatched}


def _series(messages: Sequence, anomalies: Sequence[Mapping], b: entities.Buckets) -> dict:
    """Rows by status, messages by direction (one to own and external recipients has two) and flagged sessions by start, per bucket."""
    by_status: dict[str, list[int]] = {}
    by_direction: dict[str, list[int]] = {}
    flagged = b.zeros()
    for m in messages:
        i = b.of(m.ts)
        by_direction.setdefault(m.direction, b.zeros())[i] += 1
        for _, status, _ in m.rcpts:
            by_status.setdefault(status, b.zeros())[i] += 1
    for a in anomalies:
        flagged[b.of(a["start"])] += 1
    return {"unit": b.unit, "t0": b.t0, "buckets": b.n, "by_status": by_status,
            "by_direction": by_direction, "flagged": flagged}


def _completeness(rows: Sequence[Row]) -> dict[str, float]:
    """The share of rows that have each field: an empty ToIP or subject is a gap in the feed."""
    n = len(rows)
    return {f: sum(1 for r in rows if getattr(r, f) or f == "sender" and r.bounce) / n
            for f in COMPLETENESS}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rounded(x):
    """Floats to 6 decimals, containers copied: the report shares nothing with the state."""
    if isinstance(x, float):
        return round(x, 6)
    if isinstance(x, dict):
        return {k: _rounded(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_rounded(v) for v in x]
    return x
