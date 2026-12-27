"""SessionAgg + history -> Fingerprint: Key Signals first, then weighted tokens and text.

A signal is one plain statement about a session, with a pillar (structure, pace, novelty) and a
severity from 1 to 3. Signals weigh far more than ordinary tokens in the vector, so sessions that
misbehave alike land together. An entity's own address and domain are never tokens, or senders
that rotate addresses would never look alike.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from .aggregate import OTHER, SessionAgg, first_contact, imitation, threat_basis
from .baseline import Profiles
from .config import Config, Context, domain_of, is_freemail, is_official, registrable
from .lexicons import MONEY_LURES, STRONG_LURES
from .parser import BLOCKED, FAILED, OK
from .wording import NAMED_MIN

# Report order within a severity.
SIGNAL_KINDS = (
    "threat_list", "lookalike_domain", "brand_lookalike", "own_domain_spoof", "vip_lookalike",
    "recipient_harvest", "adaptive_retry", "polymorphic_lure", "delivered_after_block", "distributed_template",
    "inbound_flood",
    "external_forwarding", "reply_to_suspect", "internal_spread", "recipient_fanout",
    "blocked_mail", "delivery_failures", "bounce_flood", "large_external_send",
    "credential_lure", "payment_lure", "document_lure", "thread_claim", "varied_wording", "message_burst", "volume_spike",
    "novel_source_net", "novel_recipients", "novel_template", "unusual_hour", "new_domain",
    "new_sender", "periodic_send")
_ORDER = {k: i for i, k in enumerate(SIGNAL_KINDS)}

LN2 = 0.6931471805599453
WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}
MAX_TAGS = 10
MAX_DETAILS = 5
TOP_VALUES = 8
FEW_TEMPLATES = 8           # a sender with more known templates (or more than one for every two
                            # sessions) varies its subjects anyway
STABLE_NETS = 8             # a sender with more known networks moves about anyway
HOUR_SESSIONS = 5
BOUNCES_MIN = 20
STRANGERS_MIN = 10          # recipient domains that nobody here ever wrote to
DOCUMENT_RCPTS = 5
FAST_WORDINGS = 8           # different wordings within ten minutes
ABOUT = {"credential": "accounts or sign-in", "money": "money", "document": "a document or message to open",
         "delivery": "a delivery"}
SPREAD_LURES = frozenset((*STRONG_LURES, "document"))
# Learned stop-lists never stop these: they carry the direction of the vector.
NEVER_STOP_PREFIXES = ("sig:", "pillar:", "kind:", "lure:")


@dataclass
class Signal:
    pillar: str        # "novelty" | "pace" | "structure"
    kind: str          # one of SIGNAL_KINDS
    severity: int      # 1 (weak) .. 3 (strong)
    text: str
    tags: list[str] = field(default_factory=list)      # become tokens; lower case, no blanks
    details: list[str] = field(default_factory=list)   # display only

    def to_dict(self) -> dict:
        return {"pillar": self.pillar, "kind": self.kind, "severity": self.severity,
                "text": self.text, "tags": list(self.tags), "details": list(self.details)}


@dataclass
class Fingerprint:
    session_id: str
    entity: str
    signals: list[Signal]
    tokens: dict[str, float]
    text: str
    features: dict          # see features_of
    timing: str             # see timing_shape

    @property
    def max_severity(self) -> int:
        return max((s.severity for s in self.signals), default=0)


PAST_FEATURES = ("established", "history", "first_contact")     # None without a baseline


# -------------------------------------------------------------------------- small helpers

def _level(x: int) -> int:
    """floor(log2(x + 1)) of a whole number."""
    return (x + 1).bit_length() - 1 if x > 0 else 0


def lnq(x: int) -> float:
    """ln(1 + qn(x)), qn(x) the largest 2^j - 1 <= x: counts of the same size weigh the same."""
    return _level(x) * LN2


def _top(c: dict[str, int], n: int = TOP_VALUES) -> list[str]:
    """The busiest keys, OTHER left out; ties by name."""
    return [k for k, _ in sorted(((k, v) for k, v in c.items() if k != OTHER),
                                 key=lambda kv: (-kv[1], kv[0]))[:n]]


def _rows(a: SessionAgg, statuses: Iterable[str]) -> int:
    return sum(a.status.get(s, 0) for s in statuses)


def _percent(part: int, whole: int) -> int:
    """Whole per cent, rounded down."""
    return part * 100 // whole if whole else 0


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _ago(seconds: float) -> str:
    s = int(seconds)
    if s < 120:
        return f"{s} s"
    return f"{s // 60} min" if s < 7200 else f"{s // 3600} h"


def _mb(n: int) -> str:
    return f"{n // 1048576} MB"


def novel_nets(entity: str, nets: Iterable[str], profiles: Profiles) -> list[str]:
    """Those of `nets` that an entity with few known networks has not used, shared ones left out:
    what `novel_source_net` is about."""
    known = profiles.usable_set(entity, "nets")
    if not known or len(known) > STABLE_NETS:
        return []
    return [n for n in nets if n not in known and not profiles.shared_net(n)]


def foreign_nets(a: SessionAgg, nets: Iterable[str], profiles: Profiles) -> list[str]:
    """Those of `nets` that no own sender used before, nor this one for outside mail now: what
    `own_domain_spoof` is about."""
    return [n for n in nets if n != OTHER and n not in profiles.own_nets and n not in a.out_nets]


def timing_shape(a: SessionAgg) -> str:
    """single | periodic | burst | machine | interactive | steady; the first that fits."""
    if a.messages <= 1:
        return "single"
    if a.period_s is not None:
        return "periodic"
    if a.max_10m >= 30:
        return "burst"
    if a.gap_median < 5 and a.messages >= 10:
        return "machine"
    return "interactive" if 30 <= a.gap_median <= 3600 else "steady"


# -------------------------------------------------------------------------------- signals

class _Checks:
    """The signal checks of one session. Each method adds what it finds to `out`."""

    def __init__(self, a: SessionAgg, profiles: Profiles, ctx: Context) -> None:
        self.a, self.profiles, self.ctx, self.cfg = a, profiles, ctx, ctx.cfg
        self.p = profiles.get(a.entity)
        self.history = self.p.sessions if self.p else 0
        self.established = self.history >= self.cfg.min_history
        self.first_contact = first_contact(a, profiles)
        self.domain = a.address if a.kind == "dom" else domain_of(a.address)
        self.external = not a.own and a.address != "<>"
        self.strong = [k for k in STRONG_LURES if k in a.lures]
        self.blocked = _rows(a, BLOCKED)
        self.failed = _rows(a, FAILED)
        self.delivered = _rows(a, OK)
        self.trusted = self.external and self._has_history()
        self.out: list[Signal] = []

    def add(self, pillar: str, kind: str, severity: int, text: str, tags=(), details=()) -> None:
        self.out.append(Signal(pillar, kind, severity, text, list(tags),
                               list(details)[:MAX_DETAILS]))

    def has(self, *kinds: str) -> bool:
        return any(s.kind in kinds for s in self.out)

    def run(self) -> list[Signal]:
        if self.a.kind == "rcp":
            self.mailbox()
        elif self.a.address == "<>":
            self.bounces()
        else:
            if self.external:
                self.identity()
                self.inbound()
                self.subject_claims()
            else:
                self.own_sender()
            self.outcome()
            self.pace()
            self.novelty()
            if self.a.own:
                self.spread()           # reads recipient_fanout and novel_source_net
        return sorted(self.out, key=lambda s: (-s.severity, _ORDER[s.kind]))

    # ---- who it claims to be
    def identity(self) -> None:
        a, ctx = self.a, self.ctx
        domains = [self.domain] if self.domain else _top(a.sdoms, len(a.sdoms))
        basis = threat_basis(a, ctx)
        if basis:
            self.add("structure", "threat_list", 3, f"the sender's {basis} is on the threat list", [basis])
        found = [(d, imitation(a, d, self.profiles, ctx)) for d in domains]
        found = sorted((-f[2], d, f[0], f[1]) for d, f in found if f)
        if found:
            sev, d, target, how = found[0]
            say = {"same-name": "uses the name of", "confusable": "is spelt to look like",
                   "near": "is one or two letters away from", "embedded": "contains the name of"}
            known = " (but the organisation has long exchanged mail with it)" if ctx.lookalike(d) else ""
            self.add("structure", "lookalike_domain", -sev,
                     f"{d} {say[how]} {target}{known if sev == -1 else ''}", [how, target],
                     [f[1] for f in found])
        brands = sorted((ctx.brand(d), d) for d in domains if ctx.brand(d))
        if brands:
            self.add("structure", "brand_lookalike", 2,
                     f"{brands[0][1]} carries the brand name {brands[0][0]} but is not a known "
                     "domain of that brand", [brands[0][0]], [d for _, d in brands])
        if a.kind == "snd":
            vip = ctx.vip(a.address)
            if vip:
                self.add("structure", "vip_lookalike", 2,
                         "the address uses the name of a VIP at an external domain",
                         ["freemail" if a.freemail else "domain"], [vip])

    # ---- what an external sender does
    def inbound(self) -> None:
        a, cfg = self.a, self.cfg
        if (a.n_failed_rcpts >= cfg.harvest_recipients
                and self.failed >= cfg.harvest_share * a.recipients):
            self.add("structure", "recipient_harvest", 3,
                     f"{a.n_failed_rcpts} different recipients failed "
                     f"({_percent(self.failed, a.recipients)}% of all rows)")
        m = a.marks.get("after_block")
        if m:
            imitated = any(s.severity > 1 and s.kind in ("lookalike_domain", "brand_lookalike", "vip_lookalike")
                           for s in self.out)
            # filters stop a part of ordinary bulk mail, and a known sender's mail now and then
            fresh = not self.established and a.kind != "net"
            severity = 3 if not self.established and (self.strong or imitated) else 2 if imitated or fresh else 1
            what = "from this sender" if m["basis"] == "sender" else "with the same subject"
            self.add("structure", "delivered_after_block", severity,
                     f"{_plural(m['delivered'], 'message')} delivered (may be in Junk) after mail "
                     f"{what} was blocked", [m["basis"]])
        m = a.marks.get("distributed")
        if m:
            nets = f" and {_plural(m['nets'], 'network')}" if m["nets"] else ""
            self.add("structure", "distributed_template",
                     3 if self.strong and not self.trusted or self.blocked and self.delivered else 2,
                     f"one subject came from {m['domains']} sender domains{nets}", (),
                     [a.subjects.get(m["template"], "")] if a.subjects.get(m["template"]) else ())
        self._wordings()
        usual = self.p.max_own_rcpts if self.established else 0
        if a.n_own_rcpts >= max(cfg.fanout_inbound, cfg.volume_factor * usual):
            self.add("pace", "recipient_fanout", 2,
                     f"wrote to {a.n_own_rcpts} own mailboxes (most before: {usual})" if usual else
                     f"wrote to {a.n_own_rcpts} own mailboxes" if self.ctx.cold else
                     f"a sender without history wrote to {a.n_own_rcpts} own mailboxes", ["inbound"])

    def _wordings(self) -> None:
        """Many wordings of one lure, and a change after a block (wording.py). What sent them is not
        known: the same is done with templates and by hand."""
        m = self.a.marks.get("adapted")
        if m:
            who = f"{m['senders']} linked senders: " if m["senders"] > 1 else ""
            *most, last = m["changed"]
            many = len(m["changed"]) > 1 or m["times"] > 1
            about, all_of = ABOUT[m["theme"]], m["themed"] == m["messages"]
            self.add("structure", "adaptive_retry", 3 if many else 2,
                     f"{who}after {_plural(m['blocked_before'], 'blocked row')} the {', '.join(most) + ' and ' if most else ''}{last} changed, and "
                     f"{_plural(m['delivered_after'], 'row')}{f' about {about}' if all_of else ''} got through (may be in Junk)"
                     + ("" if all_of else f"; {m['themed']} of {_plural(m['messages'], 'message')} are about {about}"),
                     [*m["changed"], m["theme"]], [r["subject"] for r in m["rounds"] if r["adapted"] and r["subject"]])
        m = self.a.marks.get("varied")
        if not m:
            return
        what = f"{m['wordings']} different wordings in {_plural(m['compared'], 'message')}"
        who = f" from {m['senders']} linked senders" if m["senders"] > 1 else ""
        tags = [t for t, on in (("fast", m["max_wordings_10m"] >= FAST_WORDINGS), ("personalised", m["names"] >= NAMED_MIN),
                                ("group", m["senders"] > 1)) if on]
        if not m["theme"]:
            self.add("structure", "varied_wording", 1, what + ", without a common frame; no known lure theme", tags, m["samples"])
            return
        imitated = any(s.severity > 1 and s.kind in ("lookalike_domain", "brand_lookalike", "vip_lookalike") for s in self.out)
        strong = m["blocked"] and m["delivered"] or imitated    # not several domains: customers of one billing host look like that
        some = "" if m["themed"] == m["compared"] else f", {m['themed']} of them"
        self.add("structure", "polymorphic_lure", 3 if strong else 2,
                 f"{what}{some} about {ABOUT[m['theme']]}{who}, to {_plural(m['recipients'], 'mailbox', 'mailboxes')}",
                 [m["theme"], *tags], m["samples"])

    def subject_claims(self) -> None:
        a = self.a
        self._lures(1 if self.trusted else 2)
        self._document_lure()
        if a.kind == "snd" and a.reply_n and self.first_contact and not self.ctx.cold:
            if self.ctx.target:             # whether it answers anything is not known
                self.add("structure", "thread_claim", 1, "written as a reply or forward, from an address that "
                         "is not in the baseline (mail to it in this window is not part of a targeted run)")
            else:
                self.add("structure", "thread_claim", 2 if self.strong else 1,
                         "written as a reply or forward, from an address never seen and never "
                         "written to")

    def _has_history(self) -> bool:
        """An established sender, or one that an own mailbox wrote to."""
        a = self.a
        return self.established or a.kind != "net" and (
            a.known_contact or self.profiles.was_contacted(a.address))

    def _new_blast(self, wanted: Sequence[str]) -> bool:
        """An established sender writes to far more mailboxes than ever, with a lure in a subject
        it never used: what a hijacked account does."""
        a = self.a
        known = self.p.sets["tpls"] if self.p and a.kind != "net" else ()
        return self.established and self.has("recipient_fanout") and any(
            t not in known and not self.profiles.usual_template(t) and any(k in wanted for k in ks)
            for t, ks in a.tpl_lures.items())

    def _lures(self, severity: int) -> None:
        """Lures about accounts and money. A trusted sender's count for more in a sudden blast, and
        when they announce new bank details."""
        a = self.a
        if "credential" in a.lures:
            self.add("structure", "credential_lure",
                     2 if self.external and self._new_blast(("credential",)) else severity,
                     f"{_plural(a.lures['credential'], 'message')} with a subject about passwords, "
                     "accounts or sign-in", ["credential"], self._samples(("credential",)))
        money = [k for k in MONEY_LURES if k in a.lures]
        if money:
            names = {"bank_details": "bank details", "giftcard": "gift cards", "payment": "payments",
                     "payroll": "pay"}
            raised = self.external and ("bank_details" in money or self._new_blast(MONEY_LURES))
            self.add("structure", "payment_lure", 2 if raised else severity,
                     "subjects about " + " and ".join(names[k] for k in money), money,
                     self._samples(money))

    def _document_lure(self) -> None:
        """Subjects about shared documents, voicemail or parcels, or that press for action, and name
        neither an account nor money."""
        a = self.a
        weak = [ks for ks in a.tpl_lures.values() if ks and not any(k in STRONG_LURES for k in ks)]
        if not weak or a.kind == "rcp":
            return
        kinds = sorted({k for ks in weak for k in ks})
        severity = 1
        if self.trusted:
            severity += self._new_blast(kinds)
        elif not is_official(self.domain):
            severity += a.n_own_rcpts >= DOCUMENT_RCPTS or any(len(ks) > 1 for ks in weak)
        names = {"delivery": "a delivery", "document": "a document or message to open",
                 "urgency": "something urgent"}
        self.add("structure", "document_lure", severity,
                 "subjects about " + " and ".join(names[k] for k in kinds), kinds,
                 [a.subjects[t] for t in _top(a.tpls, len(a.tpls))
                  if a.subjects.get(t) and a.tpl_lures[t] in weak])

    def _samples(self, wanted: Sequence[str]) -> list[str]:
        """Redacted subjects that hold one of the lures, busiest first."""
        a = self.a
        return [a.subjects[t] for t in _top(a.tpls, len(a.tpls))
                if a.subjects.get(t) and any(k in a.tpl_lures[t] for k in wanted)]

    # ---- what an own sender does
    def own_sender(self) -> None:
        a, cfg, profiles = self.a, self.cfg, self.profiles
        self._listed_source("with this own sender address")
        self._spoof()
        self._lures(1)
        m = a.marks.get("forwarding")
        if m and (m["exact"] >= cfg.forward_min or m["share"] >= 0.5):
            free = is_freemail(domain_of(m["to"]))
            fresh = not profiles.was_contacted(m["to"])
            self.add("structure", "external_forwarding", 3 if free or fresh else 2,
                     f"{_plural(m['count'], 'received message')} passed on to {m['to']} within "
                     f"{_ago(cfg.forward_window)}", [t for t, on in (("freemail", free),
                                                                     ("new", fresh)) if on])
        m = a.marks.get("reply_to_suspect")
        if m:
            self.add("structure", "reply_to_suspect", 2,
                     f"wrote to {m['to']} {_ago(m['delay_s'])} after receiving suspect mail from it")
        self._large_send()

    def _listed_source(self, what: str) -> None:
        """An own or null sender names nobody hostile, but its mail can come from a listed address."""
        basis = threat_basis(self.a, self.ctx)
        if basis:
            self.add("structure", "threat_list", 3,
                     f"mail {what} came from an address on the threat list", [basis])

    def _spoof(self) -> None:
        """Mail between own addresses that came in from a public network own senders do not use.
        A network from which this sender also wrote to outsiders is a sender really inside."""
        a = self.a
        m = a.marks.get("forged")
        if m:
            self.add("structure", "own_domain_spoof", 3,
                     f"{m['senders']} own addresses sent one new subject to colleagues from {m['net']}, a "
                     "network own senders have not used; spoofing suspected", ["many"], [m["net"]])
            return
        if "internal" not in a.directions or "outbound" in a.directions:
            return
        nets = foreign_nets(a, a.nets, self.profiles)
        if not nets or not self.profiles.warmed(a.start):
            return
        # a colleague who works from a new place now and then writes about an invoice as well
        lured = self.strong and (not self.established or "credential" in a.lures
                                 or any(len(ks) > 1 for ks in a.tpl_lures.values()))
        self.add("structure", "own_domain_spoof", 3 if lured or self.blocked else 2,
                 f"claims an own address but came from {nets[0]}, a network own senders have not "
                 "used; spoofing suspected", (), nets)

    def _large_send(self) -> None:
        a, cfg, profiles = self.a, self.cfg, self.profiles
        usual = self.p.max_bytes_ext if self.p else 0
        if a.bytes_ext < max(cfg.large_send_bytes, cfg.volume_factor * usual):
            return
        fresh = {r: n for r, n in a.ext_bytes.items() if r != OTHER
                 and (is_freemail(domain_of(r)) or not self.ctx.cold and not profiles.was_contacted(r))}
        if sum(fresh.values()) < cfg.large_send_bytes:
            return
        top = _top(fresh)
        self.add("structure", "large_external_send", 2,
                 f"{_mb(a.bytes_ext)} sent outside, mostly to {top[0]}",
                 ["freemail" if is_freemail(domain_of(top[0])) else "new"],
                 [f"{r}: {_mb(fresh[r])}" for r in top])

    def spread(self) -> None:
        """One new subject to many own mailboxes."""
        if self.ctx.cold:                   # whether it is new is not known
            return
        a, cfg = self.a, self.cfg
        known = self.p.sets["tpls"] if self.p else ()
        floor = max(cfg.fanout_inbound, 2 * self.p.max_own_rcpts if self.p else 0)
        found = []
        for t, n in a.tpl_own_rcpts.items():
            if n >= floor and t not in known and not self.profiles.usual_template(t):
                lured = any(k in SPREAD_LURES for k in a.tpl_lures[t])
                if lured or self.has("recipient_fanout", "novel_source_net"):
                    found.append((3 if lured else 2, n, t))
        if found:
            sev, n, t = min(found, key=lambda f: (-f[0], -f[1], f[2]))
            self.add("structure", "internal_spread", sev,
                     f"one new subject went to {n} own mailboxes", (),
                     [a.subjects[t]] if a.subjects[t] else ())

    # ---- what Exchange did with it
    def outcome(self) -> None:
        a, cfg, n = self.a, self.cfg, self.blocked
        if n:
            strong = n >= 5 and not self.established or n >= 2 and 2 * n >= a.recipients
            self.add("structure", "blocked_mail", 2 if strong else 1,
                     f"Exchange filtered or quarantined {n} of {_plural(a.recipients, 'row')}",
                     [s for s in ("quarantined", "spam") if a.status.get(s)])
        if self.failed >= cfg.failure_min and self.failed >= cfg.failure_share * a.recipients:
            self.add("structure", "delivery_failures", 2,
                     f"{self.failed} of {a.recipients} rows failed")

    # ---- how fast
    def pace(self) -> None:
        a, cfg, p = self.a, self.cfg, self.p
        if a.own:
            usual = p.max_rcpts if p else 0
            if a.max_rcpt_1h >= max(cfg.fanout_external, cfg.volume_factor * usual):
                self.add("pace", "recipient_fanout",
                         3 if a.max_rcpt_1h >= 4 * cfg.fanout_external else 2,
                         f"{a.max_rcpt_1h} different external recipients within an hour"
                         + ("" if self.ctx.cold else f" (most before: {usual})"), ["outbound"])
        if a.max_10m >= cfg.burst_messages and not (self.established and a.max_10m < 2 * p.max_10m):
            self.add("pace", "message_burst", 2,
                     f"{a.max_10m} messages within {_ago(cfg.burst_window)}")
        if (self.established and a.messages >= cfg.volume_min
                and a.messages >= cfg.volume_factor * p.max_messages):
            self.add("pace", "volume_spike", 2,
                     f"{a.messages} messages (most in an earlier session: {p.max_messages})")
        if a.period_s is not None:
            self.add("pace", "periodic_send", 1, f"a message about every {_ago(a.period_s)}")

    # ---- what is new
    def novelty(self) -> None:
        a, cfg, profiles = self.a, self.cfg, self.profiles
        if self.ctx.cold:
            return
        if not self.established:
            self.add("novelty", "new_sender", 1,
                     ("not in the baseline" if self.ctx.target else "never seen before") if not self.history else
                     f"only {_plural(self.history, 'earlier session')}")
        else:
            self._entity_novelty()
        if a.own and a.n_ext_rcpts:
            self._new_recipients()
        if (self.external and self.domain and not is_freemail(registrable(self.domain))
                and profiles.warmed(a.start)
                and not profiles.popularity("sdoms", registrable(self.domain))):
            self.add("novelty", "new_domain", 1, f"nobody at {registrable(self.domain)} wrote before")

    def _entity_novelty(self) -> None:
        a, profiles = self.a, self.profiles
        if a.kind in ("snd", "dom"):
            new = novel_nets(a.entity, _top(a.nets, len(a.nets)), profiles)
            if new:
                self.add("novelty", "novel_source_net", 2,
                         f"an established sender now sends from {new[0]}", (), new)
            tpls = profiles.usable_set(a.entity, "tpls")
            if tpls and len(tpls) <= FEW_TEMPLATES and 2 * len(tpls) <= self.history:
                new = [t for t in _top(a.tpls, len(a.tpls)) if t not in tpls]
                if new:
                    self.add("novelty", "novel_template", 1,
                             f"{_plural(len(new), 'subject')} not used before by a sender that "
                             "varies little", (), [a.subjects[t] for t in new if a.subjects[t]])
        hours = self.p.sets["hours"]
        if hours and self.history >= HOUR_SESSIONS:
            new = [h for h in a.hours
                   if all(min((h - k) % 24, (k - h) % 24) > 1 for k in hours)]
            if new:
                self.add("novelty", "unusual_hour", 1, f"active at {new[0]:02d}:00 UTC, away from "
                         "its known hours")

    def _new_recipients(self) -> None:
        """Recipient domains new to this sender. Many that are new to everybody here are a sign of
        misuse; customers of the organisation are not."""
        a, profiles = self.a, self.profiles
        outside = [d for d in _top(a.rdoms, len(a.rdoms)) if not self.ctx.is_own(d)]
        strangers = [d for d in outside if d not in profiles.contacted and not is_freemail(d)]
        if (len(strangers) >= STRANGERS_MIN and 2 * len(strangers) >= len(outside)
                and profiles.warmed(a.start)):
            self.add("novelty", "novel_recipients", 2,
                     f"{len(strangers)} recipient domains that nobody here ever wrote to", ("strangers",),
                     strangers)
            return
        doms = profiles.usable_set(a.entity, "rdoms") if self.established else None
        new = [d for d in outside if d not in doms] if doms is not None else ()
        if len(new) >= 3:
            self.add("novelty", "novel_recipients", 1, f"{len(new)} recipient domains it never wrote to",
                     (), new)

    # ---- mailboxes and bounces
    def mailbox(self) -> None:
        a, cfg = self.a, self.cfg
        usual = self.p.max_1h if self.p else 0
        if (a.max_1h >= max(cfg.bomb_messages, cfg.volume_factor * usual)
                and a.n_sdoms >= cfg.bomb_domains):
            self.add("pace", "inbound_flood", 3,
                     f"{a.max_1h} messages within {_ago(cfg.bomb_window)} from {a.n_sdoms} sender "
                     f"domains (most before: {usual})")
        if a.bounce_n >= max(BOUNCES_MIN, 2 * usual):
            self.add("pace", "bounce_flood", 2, f"{a.bounce_n} bounces to one mailbox")

    def bounces(self) -> None:
        top = _top({r: n for r, n in self.a.rcpts.items() if self.ctx.is_own(domain_of(r))}, 1)
        self._listed_source("without a sender")
        if top and self.a.rcpts[top[0]] >= BOUNCES_MIN:
            self.add("pace", "bounce_flood", 2, f"{self.a.rcpts[top[0]]} bounces to {top[0]}")


# ------------------------------------------------------------------------------- features

def features_of(a: SessionAgg, history: int, contact: bool, cfg: Config) -> dict:
    """What the pattern library's predicates read (DESIGN section 8). Shares are of rows, except
    `tpl_top_share`, `reply_share`, `bounce_share` and `group_share` (of messages). `lures` is the
    number of distinct lures; which ones is in the signals' tags."""
    rows, msgs = a.recipients or 1, a.messages or 1

    def share(n: int, of: int) -> float:
        return round(n / of, 6)

    return {
        "messages": a.messages, "recipients": a.recipients, "n_rcpts": a.n_rcpts,
        "n_ext_rcpts": a.n_ext_rcpts, "n_own_rcpts": a.n_own_rcpts, "n_senders": a.n_senders,
        "n_sdoms": a.n_sdoms, "n_nets": a.n_nets, "n_tpls": a.n_tpls,
        "ok_share": share(_rows(a, OK), rows), "blocked_share": share(_rows(a, BLOCKED), rows),
        "failed_share": share(_rows(a, FAILED), rows),
        "tpl_top_share": share(max((n for t, n in a.tpls.items() if t != OTHER), default=0), msgs),
        "rcpts_per_msg": share(a.recipients, msgs), "max_10m": a.max_10m, "max_1h": a.max_1h,
        "bytes_ext": a.bytes_ext, "size_max": a.size_max, "own": int(a.own),
        "freemail": int(a.freemail), "established": int(history >= cfg.min_history),
        "history": history, "reply_share": share(a.reply_n, msgs),
        "bounce_share": share(a.bounce_n, msgs), "group_share": share(a.groups_n, msgs),
        "lures": len(a.lures), "first_contact": int(contact),
        "hours_span": round((a.end - a.start) / 3600, 6)}


# --------------------------------------------------------------------------------- tokens

def tokens_of(a: SessionAgg, signals: Sequence[Signal], timing: str, ctx: Context) -> dict:
    """Weighted token bag. Weights of a repeated token add up."""
    t: Counter = Counter()
    for s in signals:
        w = WEIGHT[s.severity]
        t["sig:" + s.kind] += w
        t["pillar:" + s.pillar] += w / 2
        for tag in s.tags[:MAX_TAGS]:
            t[f"sig:{s.kind}:{tag}"] += w / 2
    t["kind:" + a.kind] += 2.0
    for d in a.directions:
        t["dir:" + d] += 1.0
    for s, n in a.status.items():
        t["status:" + s] += 0.5 + 0.5 * lnq(n)
    for k in _top(a.tpls):
        t["tpl:" + k] += 1.0 + lnq(a.tpls[k])
    for k in a.lures:
        t["lure:" + k] += 1.0
    t["tz:" + timing] += 0.5
    t[f"own:{int(a.own)}"] += 1.0
    t[f"free:{int(a.freemail)}"] += 0.5
    if a.own and a.kind == "snd":
        for d in _top({d: n for d, n in a.rdoms.items() if not ctx.is_own(d)}):
            t["rdom:" + d] += 0.5
    if a.kind in ("net", "rcp"):
        for d in _top(a.sdoms):
            t["sdom:" + d] += 0.5
    for name, x in (("messages", a.messages), ("rcpts", a.n_rcpts), ("size_kb", a.size_max // 1024),
                    ("max_1h", a.max_1h)):
        t[f"b:{name}:{_level(x)}"] += 1.0
    return dict(sorted(t.items()))


def learn_stop_tokens(bags: Sequence[dict], cfg: Config) -> list[str]:
    """Tokens in more than `stop_df` of the baseline's token bags, sorted. None below
    `stop_min_sessions` sessions."""
    if len(bags) < cfg.stop_min_sessions:
        return []
    df = Counter(t for bag in bags for t in bag)
    limit = cfg.stop_df * len(bags)
    return sorted(t for t, n in df.items() if n > limit and not t.startswith(NEVER_STOP_PREFIXES))


# ----------------------------------------------------------------------------------- text

def _text(a: SessionAgg, signals: Sequence[Signal], timing: str) -> str:
    """'Key Signals: ... . Session Summary: ...' for the reader and the analyst."""
    keys = " | ".join(s.text for s in signals) or "none"
    status = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in a.status.items())
    parts = [f"{_plural(a.messages, 'message')} from {a.display}" if a.kind != "rcp" else
             f"{_plural(a.messages, 'message')} to {a.display}",
             f"{_plural(a.n_rcpts, 'recipient')} ({a.n_own_rcpts} own, {a.n_ext_rcpts} external)",
             f"rows: {status}", f"timing: {timing}"]
    subjects = [a.subjects[t] for t in _top(a.tpls, 3) if a.subjects[t]]
    if subjects:
        parts.append("subjects: " + " / ".join(subjects))
    return f"Key Signals: {keys} . Session Summary: {'; '.join(parts)}"


# ------------------------------------------------------------------------------------ API

def fingerprint(a: SessionAgg, profiles: Profiles, ctx: Context) -> Fingerprint:
    """Pure: neither the session nor the profiles change."""
    c = _Checks(a, profiles, ctx)
    signals = c.run()
    timing = timing_shape(a)
    features = features_of(a, c.history, c.first_contact, ctx.cfg)
    if ctx.cold:
        features.update(dict.fromkeys(PAST_FEATURES))
    return Fingerprint(a.session_id, a.entity, signals, tokens_of(a, signals, timing, ctx),
                       _text(a, signals, timing), features, timing)


def fingerprint_in_order(aggs: Sequence[SessionAgg], profiles: Profiles,
                         ctx: Context) -> list[Fingerprint]:
    """Baseline: each session, in (start, entity) order, against the history before it; then the
    profiles learn it."""
    out = []
    for a in sorted(aggs, key=lambda a: (a.start, a.entity)):
        out.append(fingerprint(a, profiles, ctx))
        profiles.update(a)
    return out


DOUBTS = frozenset({"threat_list", "novel_source_net", "own_domain_spoof"})


def known_sender(a: SessionAgg, signals: Sequence[Signal], ctx: Context) -> bool:
    """Every message is from a known sender (`suppressed`). A sender address is only a claim, so
    an address or domain entry does not count when something speaks against it; a network does."""
    if not ctx.known or a.kind == "rcp" or a.address == "<>":
        return False
    ms = [v.message for v in a.msgs]
    if all(ctx.known.match("", "", (m.ip,)) for m in ms):
        return True
    return (all(ctx.known.match(m.sender, m.sdom, (m.ip,)) for m in ms)
            and not any(s.kind in DOUBTS for s in signals))
