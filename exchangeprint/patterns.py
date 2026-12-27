"""The known-pattern matcher (DESIGN.md section 8). The patterns themselves are in library.py.

An outlier score says a session is *different*; the library says *what it is*: a phishing
blast, a newsletter, a mailbox that forwards its mail. Every pattern is **data** (``PatternDef``
of plain strings and numbers), so the library is exported as JSON and the browser engine
evaluates the very same definitions.

The score of a match is ``rule = max(0, S - A) / T``:

    S = 1 + the weights of the supporting predicates that hold (+1 when the timing matches)
    T = 1 + the weights of all supporting predicates           (+1 when a timing is declared)
    A = the weights of the counter-predicates that hold

A pattern applies only when its kind matches, every ``require`` predicate holds and (when given)
one ``any_of`` predicate holds. The confidence is separate from the score: it needs coverage
(were the inputs observable at all?) and a margin over the best other family. Pattern ids are
never tokens, so editing the library never invalidates a stored baseline.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Sequence

from .catalogue import signal_ids
from .fingerprint import SIGNAL_KINDS
from .jsonio import whole
from .target import PAST_SIGNALS

FAMILIES = ("attack", "abuse", "benign")
FAMILY_ORDER = {f: i for i, f in enumerate(FAMILIES)}
CONFIDENCES = ("low", "medium", "high")
PRED_KINDS = ("sig", "f", "kind", "timing")
TIMINGS = ("any", "single", "periodic", "burst", "machine", "interactive", "steady")
ENTITY_KINDS = ("snd", "dom", "net", "rcp")
OPS = (">=", "<=", "==")
MIN_SCORE = 0.5           # weaker matches are not listed
TOP_K = 3
_ID = re.compile(r"^[a-z0-9_]+$")

FEATURES = (
    "messages", "recipients", "n_rcpts", "n_ext_rcpts", "n_own_rcpts", "n_senders", "n_sdoms",
    "n_nets", "n_tpls", "ok_share", "blocked_share", "failed_share", "tpl_top_share",
    "rcpts_per_msg", "max_10m", "max_1h", "bytes_ext", "size_max", "own", "freemail",
    "established", "history", "reply_share", "bounce_share", "group_share", "lures",
    "first_contact", "hours_span", "tpl_variety")

# Evidence a feature or signal needs. Without it the predicate is unobservable, which lowers the
# coverage (and so the confidence) instead of counting against the pattern.
# A feature that is None (a run without a baseline does not know it) and a signal of PAST_SIGNALS in
# such a run are left out altogether.
OBS_NET, OBS_SUBJECT = "net", "subject"
_NEEDS = {("f", "n_nets"): OBS_NET, ("sig", "novel_source_net"): OBS_NET,
          ("sig", "own_domain_spoof"): OBS_NET, ("f", "lures"): OBS_SUBJECT,
          ("f", "n_tpls"): OBS_SUBJECT, ("f", "tpl_top_share"): OBS_SUBJECT,
          ("f", "reply_share"): OBS_SUBJECT, ("sig", "credential_lure"): OBS_SUBJECT,
          ("sig", "payment_lure"): OBS_SUBJECT, ("sig", "document_lure"): OBS_SUBJECT,
          ("sig", "thread_claim"): OBS_SUBJECT, ("sig", "polymorphic_lure"): OBS_SUBJECT,
          ("sig", "adaptive_retry"): OBS_SUBJECT, ("sig", "varied_wording"): OBS_SUBJECT,
          ("sig", "distributed_template"): OBS_SUBJECT}


# What a run without a baseline says instead: these signals then rest on fixed limits alone.
COLD_TEXT = {"far more mail than usual": "a burst of mail",
             "much more data sent outside than usual": "a large amount of data sent outside",
             "a free-mail or new recipient": "a free-mail recipient",
             "unusual behaviour": "behaviour that ordinary mail does not show"}


def _jnum(x) -> float | int:
    x = float(x)
    return int(x) if x == int(x) else x


@dataclass(frozen=True)
class Pred:
    """One predicate. what: "sig" (arg "kind", "kind:tag", or several joined with "|": the first
    that holds; value = minimum severity), "f" (a FEATURES name), "kind" (arg "snd|dom") or
    "timing" (a timing_shape)."""
    what: str
    arg: str
    op: str = ">="         # f only
    value: float = 1.0     # f: threshold; sig: minimum severity
    weight: float = 1.0    # support and against only
    text: str = ""         # explanation; "{v:.0f}" or "{v:.0%}" shows the observed value

    def to_dict(self) -> dict:
        d: dict = {"what": self.what, "arg": self.arg}
        if self.op != ">=":
            d["op"] = self.op
        if self.value != 1.0:
            d["value"] = _jnum(self.value)
        if self.weight != 1.0:
            d["weight"] = _jnum(self.weight)
        if self.text:
            d["text"] = self.text
        return d

    def validate(self) -> None:
        if self.what not in PRED_KINDS or self.op not in OPS or self.weight <= 0:
            raise ValueError(f"bad predicate {self}")
        if self.what == "f" and self.arg not in FEATURES:
            raise ValueError(f"unknown feature {self.arg!r}")
        if self.what == "sig" and any(a.split(":", 1)[0] not in SIGNAL_KINDS
                                      for a in self.arg.split("|")):
            raise ValueError(f"unknown signal in {self.arg!r}")
        if self.what == "kind" and any(a not in ENTITY_KINDS for a in self.arg.split("|")):
            raise ValueError(f"unknown entity kind in {self.arg!r}")
        if self.what == "timing" and self.arg not in TIMINGS:
            raise ValueError(f"unknown timing {self.arg!r}")


@dataclass(frozen=True)
class PatternDef:
    id: str
    name: str
    family: str
    kinds: tuple[str, ...]
    require: tuple[Pred, ...] = ()
    any_of: tuple[Pred, ...] = ()
    support: tuple[Pred, ...] = ()
    against: tuple[Pred, ...] = ()
    timing: str = "any"
    mitre: tuple[str, ...] = ()
    catalogue: tuple[str, ...] = ()
    max_confidence: str = "high"
    note: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "family": self.family, "kinds": list(self.kinds),
                "require": [p.to_dict() for p in self.require],
                "any_of": [p.to_dict() for p in self.any_of],
                "support": [p.to_dict() for p in self.support],
                "against": [p.to_dict() for p in self.against],
                "timing": self.timing, "mitre": list(self.mitre), "catalogue": list(self.catalogue),
                "max_confidence": self.max_confidence, "note": self.note}

    def validate(self) -> None:
        if not _ID.match(self.id):
            raise ValueError(f"bad pattern id {self.id!r}")
        if (self.family not in FAMILIES or self.timing not in TIMINGS
                or self.max_confidence not in CONFIDENCES
                or not self.kinds or any(k not in ENTITY_KINDS for k in self.kinds)):
            raise ValueError(f"pattern {self.id}: bad family, timing, confidence or kinds")
        if not self.require and not self.any_of:
            raise ValueError(f"pattern {self.id}: needs a require or any_of predicate")
        for p in self.require + self.any_of + self.support + self.against:
            p.validate()


def library_version(defs: Sequence[PatternDef]) -> str:
    text = json.dumps([d.to_dict() for d in defs], sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


# ==================================================================================== the view

@dataclass
class PatternView:
    """What the matcher sees of a session."""
    kind: str
    feats: dict[str, float | None]             # None: not known, in a run without a baseline
    sigs: dict[str, int]                       # signal kind -> severity
    tags: set = field(default_factory=set)     # "kind:tag"
    timing: str = "steady"
    obs: set = field(default_factory=set)      # observable evidence (OBS_*)


def build_view(agg, fp, profiles) -> PatternView:
    """The view of one session: its SessionAgg and its Fingerprint. `tpl_variety` is the number of
    different subject templates per earlier session of the entity: people vary theirs, systems
    do not."""
    p = profiles.get(agg.entity)
    feats = {**fp.features, "tpl_variety": None if fp.features["history"] is None else round(
        len(p.sets["tpls"]) / p.sessions, 6) if p and p.sessions else 0.0}
    obs = set()
    if agg.n_nets:
        obs.add(OBS_NET)
    if agg.tpls or agg.lures:
        obs.add(OBS_SUBJECT)
    return PatternView(agg.kind, {k: feats[k] for k in FEATURES},
                       {s.kind: s.severity for s in fp.signals},
                       {f"{s.kind}:{t}" for s in fp.signals for t in s.tags}, fp.timing, obs)


# ================================================================================= the matcher

@dataclass
class PatternMatch:
    id: str
    name: str
    family: str
    score: float
    confidence: str
    coverage: float
    margin: float
    because: list[str]
    against: list[str]
    missing: list[str]
    mitre: list[str]
    catalogue: list[str]

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def _test(p: Pred, v: PatternView) -> tuple[bool, float]:
    """(holds, observed value) of one predicate."""
    if p.what == "f":
        x = v.feats[p.arg]
        if x is None:
            return False, 0
        return (x >= p.value if p.op == ">=" else x <= p.value if p.op == "<=" else x == p.value), x
    if p.what == "sig":
        for a in p.arg.split("|"):
            k, _, tag = a.partition(":")
            s = v.sigs.get(k, 0)
            if s >= max(1, p.value) and (not tag or a in v.tags):
                return True, s
        return False, 0
    if p.what == "kind":
        return v.kind in p.arg.split("|"), 0
    return v.timing == p.arg, 0


def _cold(v: PatternView) -> bool:
    return v.feats["history"] is None


def _text(p: Pred, x: float, v: PatternView) -> str:
    if p.text:
        text = COLD_TEXT.get(p.text, p.text) if _cold(v) else p.text
        return text.replace("{v:.0f}", whole(x)).replace("{v:.0%}", whole(x * 100) + "%")
    return f"{p.arg} {p.op} {_jnum(p.value)}" if p.what == "f" else p.arg.replace("_", " ")


def _unknown(p: Pred, v: PatternView) -> bool:
    """It asks about the past in a run without a baseline."""
    if p.what == "sig":
        return _cold(v) and all(a.split(":", 1)[0] in PAST_SIGNALS for a in p.arg.split("|"))
    return p.what == "f" and v.feats[p.arg] is None


def _observable(p: Pred, v: PatternView) -> bool:
    needs = {_NEEDS.get((p.what, a.split(":", 1)[0])) for a in p.arg.split("|")}
    return None in needs or bool(needs & v.obs)


def evaluate(d: PatternDef, v: PatternView):
    """(score, coverage, because, against, missing), or None when the pattern does not apply."""
    if v.kind not in d.kinds:
        return None
    because: list[tuple[float, str]] = []
    for p in d.require:
        ok, x = _test(p, v)
        if not ok:
            return None
        because.append((100.0, _text(p, x, v)))
    if d.any_of:
        hit = next(((p, x) for p in d.any_of for ok, x in (_test(p, v),) if ok), None)
        if hit is None:
            return None
        because.append((99.0, _text(*hit, v)))
    seen = total = 0.0
    for p in d.require + d.any_of + d.support:
        if _unknown(p, v):
            continue
        total += p.weight
        if _observable(p, v):
            seen += p.weight
    s = t = 1.0
    missing = []
    for p in sorted(d.support, key=lambda p: -p.weight):
        ok, x = _test(p, v)
        t += 0 if _unknown(p, v) else p.weight
        if ok:
            s += p.weight
            because.append((p.weight, _text(p, x, v)))
        elif not _unknown(p, v) and _observable(p, v) and len(missing) < 3:
            missing.append(("not " if p.what == "f" else "no ") + _text(p, x, v))
    if d.timing != "any":
        t += 1.0
        if v.timing == d.timing:
            s += 1.0
            because.append((0.5, f"{v.timing} timing"))
    a = 0.0
    against = []
    for p in d.against:
        ok, x = _test(p, v)
        if ok:
            a += p.weight
            against.append(_text(p, x, v))
    because.sort(key=lambda b: -b[0])                    # stable: ties keep the library order
    return (round(max(0.0, s - a) / t, 3), round(seen / total, 3),
            [b for _, b in because[:6]], against, missing)


def _ids(d: PatternDef, v: PatternView) -> list[str]:
    """The catalogue ids of a match. A pattern that asks for little more than one of several signals, and
    whose ids are theirs, brings only those of the signals that are there: the others say what was not seen."""
    either = {k: signal_ids(k) for p in d.any_of if p.what == "sig" for k in (a.split(":", 1)[0] for a in p.arg.split("|"))}
    if len(d.require) > 1 or not set(d.catalogue) <= {i for ids in either.values() for i in ids}:
        return list(d.catalogue)
    there = {i for k, ids in either.items() if k in v.sigs for i in ids}
    return [i for i in d.catalogue if i in there]


def match(defs: Sequence[PatternDef], v: PatternView, keep_all: bool = False) -> list[PatternMatch]:
    """The best TOP_K matches with score >= MIN_SCORE by (-score, family, id); every applicable
    pattern with keep_all (explain)."""
    res = []
    for d in defs:
        r = evaluate(d, v)
        if r is not None and (keep_all or r[0] >= MIN_SCORE):
            res.append((d, r))
    res.sort(key=lambda t: (-t[1][0], FAMILY_ORDER[t[0].family], t[0].id))
    best: dict[str, float] = {}
    for d, r in res:
        best[d.family] = max(best.get(d.family, 0.0), r[0])
    out = []
    for d, (score, cov, because, against, missing) in res if keep_all else res[:TOP_K]:
        margin = round(score - max((s for f, s in best.items() if f != d.family), default=0.0), 3)
        if score >= 0.75 and cov >= 0.8 and margin >= 0.1:
            conf = "high"
        elif score >= 0.6 and cov >= 0.5:
            conf = "medium"
        else:
            conf = "low"
        if CONFIDENCES.index(conf) > CONFIDENCES.index(d.max_confidence):
            conf = d.max_confidence
        out.append(PatternMatch(d.id, d.name, d.family, score, conf, cov, margin, because, against,
                                missing, list(d.mitre), _ids(d, v)))
    return out
