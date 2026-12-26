"""The Threat senders tables (addresses, domains, source networks) and the Mailboxes table of a
report (DESIGN.md section 9).

Built from the messages, so every sender counts, and joined with the finished anomalies. Counts
of `messages` are messages (one to own and external recipients counts once); `delivered`, `blocked`, `failed` and `other` are recipient rows.
Delivered mail may be in Junk.
"""
from __future__ import annotations

from collections import Counter
from typing import Callable, Mapping, Sequence

from .allowlist import rollup_keys
from .analyst import VERDICTS
from .campaigns import MISUSE, STAGES, misuse_of
from .parser import BLOCKED, OK, STRUCTURAL

ROWS_MAX = 500                   # quiet rows listed beside every flagged one
SAMPLES = 10
SUBJECTS = 5
IPS_MAX = 16
MISUSE_KINDS = MISUSE | {"internal_spread", "external_forwarding", "large_external_send",
                         "reply_to_suspect", "novel_recipients"}


class Buckets:
    """The time buckets of a report: hours when the window touches at most two UTC days, else
    days."""

    def __init__(self, start: float, end: float) -> None:
        self.unit = "hour" if end // 86400 - start // 86400 <= 1 else "day"
        self.size = 3600 if self.unit == "hour" else 86400
        self.t0 = int(start // self.size) * self.size
        self.n = int((end - self.t0) // self.size) + 1

    def of(self, ts: float) -> int:
        return min(self.n - 1, max(0, int((ts - self.t0) // self.size)))

    def zeros(self) -> list[int]:
        return [0] * self.n


def _top(c: Counter, n: int) -> list[str]:
    """The n most frequent keys, ties by name."""
    return [k for k, _ in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


class _Sender:
    __slots__ = ("key", "own", "first", "last", "messages", "rcpts", "delivered", "blocked", "failed",
                 "other", "bytes", "lures", "subjects", "doms", "nets", "ips", "series")

    def __init__(self, key: str, own: bool, ts: float, b: Buckets) -> None:
        self.key, self.own, self.first, self.last = key, own, ts, ts
        self.messages = self.delivered = self.blocked = self.failed = self.other = self.bytes = 0
        self.rcpts: set[str] = set()
        self.lures, self.subjects, self.doms = Counter(), Counter(), Counter()
        self.nets, self.ips = Counter(), Counter()
        self.series = b.zeros()

    def add(self, m, b: Buckets) -> None:
        self.first, self.last = min(self.first, m.ts), max(self.last, m.ts)
        self.delivered += m.n_ok
        self.blocked += m.n_blocked
        self.failed += m.n_failed
        self.other += m.n_other
        self.rcpts.update(r[0] for r in m.rcpts)
        if m.again:
            return
        self.messages += 1
        self.bytes += m.size
        self.lures.update(m.lures)
        if m.subject:
            self.subjects[m.subject] += 1
        if m.sreg:
            self.doms[m.sreg] += 1
        if m.ipc == "public":
            self.nets[m.net] += 1
            self.ips[m.ip] += 1
        self.series[b.of(m.ts)] += 1


def _finding_index(anomalies: Sequence[Mapping]) -> dict[tuple[str, str], list[Mapping]]:
    out: dict[tuple[str, str], list[Mapping]] = {}
    for a in anomalies:
        for k in rollup_keys(a):
            out.setdefault(k, []).append(a)
    return out


def _sender_row(kind: str, s: _Sender, found: Sequence[Mapping], new: bool) -> dict:
    risks = [a["analysis"]["risk_score"] for a in found]
    top = max(risks, default=None)
    return {
        "key": s.key, "kind": kind, "own": s.own, "first_seen": s.first, "last_seen": s.last,
        "messages": s.messages, "recipients": len(s.rcpts), "delivered": s.delivered,
        "blocked": s.blocked, "failed": s.failed, "other": s.other, "bytes": s.bytes,
        "lures": dict(sorted(s.lures.items())), "subjects": _top(s.subjects, SUBJECTS),
        "sender_domains": _top(s.doms, SAMPLES), "networks": _top(s.nets, SAMPLES),
        "source_ips": _top(s.ips, IPS_MAX), "n_ips": len(s.ips),
        "no_ip": s.messages - sum(s.ips.values()), "new": new,
        "delivered_after_block": sum(a["marks"].get("after_block", {}).get("delivered", 0)
                                     for a in found if a["kind"] == found[0]["kind"]),
        "anomalies": len(found), "types": sorted({t for a in found for t in a["types"]}),
        "patterns": sorted({a["matched_patterns"][0]["id"] for a in found if a["matched_patterns"]}),
        "campaigns": sorted({a["campaign"] for a in found if a["campaign"]}),
        "mitre": sorted({t for a in found for t in a["analysis"]["attack_techniques"]}),
        "max_risk": top,
        "verdict": max((a["analysis"]["verdict"] for a in found), key=VERDICTS.index, default=None),
        "series": s.series}


def _cut(rows: list, flagged: Callable, busy: Callable) -> list:
    """Every flagged row and the ROWS_MAX busiest others."""
    rest = sorted((r for r in rows if not flagged(r)), key=busy)[:ROWS_MAX]
    return [r for r in rows if flagged(r)] + rest


def sender_tables(messages: Sequence, anomalies: Sequence[Mapping], profiles,
                  b: Buckets) -> tuple[dict[str, list], dict[str, int]]:
    """({senders, domains, networks}, their full sizes), unsorted (allowlist.apply sorts). Own
    mailboxes are listed as senders only; networks are those of inbound mail."""
    tables: dict[str, dict[str, _Sender]] = {"senders": {}, "domains": {}, "networks": {}}

    def add(table: str, key: str, own: bool, m) -> None:
        s = tables[table].get(key)
        if s is None:
            s = tables[table][key] = _Sender(key, own, m.ts, b)
        s.add(m, b)

    for m in messages:
        add("senders", m.sender_key or "<>", m.own, m)
        if not m.own and m.sreg:
            add("domains", m.sreg, False, m)
        if m.direction == "inbound" and m.ipc == "public" and m.sender:
            add("networks", m.net, False, m)
    found = _finding_index(anomalies)
    is_new = {
        "senders": lambda k: not profiles.history("snd:" + k),
        "domains": lambda k: not profiles.popularity("sdoms", k),
        "networks": lambda k: not profiles.popularity("nets", k)}
    kinds = {"senders": "address", "domains": "domain", "networks": "network"}
    out, total = {}, {}
    for t, rows in tables.items():
        total[t] = len(rows)
        kept = _cut(list(rows.values()), lambda s, t=t: (t, s.key) in found,
                    lambda s: (-s.messages, s.key))
        out[t] = [_sender_row(kinds[t], s, found.get((t, s.key), ()), is_new[t](s.key)) for s in kept]
    return out, total


# ------------------------------------------------------------------------------ mailboxes

def _stage(row: Mapping, own: Sequence[Mapping]) -> str | None:
    """The furthest kill-chain stage this mailbox reached."""
    kinds = {s["kind"] for a in own for s in a["signals"]}
    misuse = {k for a in own for k in misuse_of({s["kind"]: s["severity"] for s in a["signals"]})}
    reached = []
    if row["suspicious_blocked"]:
        reached.append("attempt")
    if row["suspicious_delivered"]:
        reached.append("delivery")
    if row["engaged"]:
        reached.append("engagement")
    if misuse:
        reached.append("account_misuse")
    if "internal_spread" in kinds:
        reached.append("internal_spread")
    if kinds & {"external_forwarding", "large_external_send"} or (
            row["engaged"] and "recipient_fanout" in misuse):
        reached.append("exfil_or_fraud")
    return max(reached, key=STAGES.index, default=None)


def mailbox_table(messages: Sequence, anomalies: Sequence[Mapping], profiles,
                  b: Buckets) -> tuple[list[dict], int]:
    """(rows, full size) of the own mailboxes with inbound or outbound mail. Suspicious mail is
    mail of an external sender with an unsuppressed anomaly that is not benign."""
    bad = {a["entity"][4:]: a for a in anomalies
           if a["kind"] == "snd" and not a["own"] and not a["suppressed"] and a["entity"] != "snd:<>"
           and a["analysis"]["verdict"] != VERDICTS[0]}
    boxes: dict[str, dict] = {}

    def box(addr: str) -> dict:
        r = boxes.get(addr)
        if r is None:
            r = boxes[addr] = {"address": addr, "inbound": 0, "delivered": 0, "blocked": 0,
                               "external_senders": set(), "first_contact": 0, "suspicious_delivered": 0,
                               "suspicious_blocked": 0, "suspicious_senders": Counter(), "outbound": 0,
                               "external_recipients": set(), "series": b.zeros()}
        return r

    known: dict[str, bool] = {}
    for m in messages:
        if m.direction == "outbound" and m.sender:
            r = box(m.sender)
            r["outbound"] += 1
            r["external_recipients"].update(x[0] for x in m.rcpts)
            r["series"][b.of(m.ts)] += 1
        elif m.direction == "inbound":
            sender = m.sender_key or "<>"
            if sender not in known:
                known[sender] = bool(profiles.history("snd:" + sender))
            for addr, status, _ in m.rcpts:
                if status in STRUCTURAL:
                    continue
                r = box(addr)
                ok, blocked = status in OK, status in BLOCKED
                r["inbound"] += 1
                r["delivered"] += ok
                r["blocked"] += blocked
                r["external_senders"].add(sender)
                r["first_contact"] += not known[sender]
                r["series"][b.of(m.ts)] += 1
                if sender in bad:
                    r["suspicious_delivered"] += ok
                    r["suspicious_blocked"] += blocked
                    if ok or blocked:
                        r["suspicious_senders"][sender] += 1
    own_found: dict[str, list] = {}
    for a in anomalies:
        if a["own"] and not a["suppressed"]:
            own_found.setdefault(a["entity"][4:], []).append(a)
    rows = _cut(list(boxes.values()), lambda r: r["address"] in own_found or r["suspicious_senders"],
                lambda r: (-r["inbound"], -r["outbound"], r["address"]))
    out = []
    for r in rows:
        own = own_found.get(r["address"], [])
        kinds = {s["kind"] for a in own if a["kind"] == "snd" for s in a["signals"]}
        senders = r["suspicious_senders"]
        r = {**r, "external_senders": len(r["external_senders"]),
             "external_recipients": len(r["external_recipients"]),
             "suspicious_senders": _top(senders, SAMPLES),
             "campaigns": sorted({a["campaign"] for a in own + [bad[s] for s in senders] if a["campaign"]}),
             "engaged": "reply_to_suspect" in kinds, "misuse": sorted(kinds & MISUSE_KINDS),
             "max_risk": max((a["analysis"]["risk_score"] for a in own), default=None)}
        r["stage"] = _stage(r, own)
        out.append(r)
    out.sort(key=lambda r: (-(-1 if r["max_risk"] is None else r["max_risk"]), -r["suspicious_delivered"],
                            -r["inbound"], r["address"]))
    return out, len(boxes)
